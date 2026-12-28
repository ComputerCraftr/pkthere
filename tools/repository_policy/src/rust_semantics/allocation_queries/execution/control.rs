//! Conservative continuation through standard macros and value-only matches.
use super::{Environment, Execution, FunctionRecord, Value};
use syn::parse::Parser;
use syn::visit::Visit;

pub(super) fn has_guard(pattern: &syn::Pat) -> bool {
    struct Guard(bool);
    impl<'ast> Visit<'ast> for Guard {
        fn visit_pat_guard(&mut self, _: &'ast syn::PatGuard) {
            self.0 = true;
        }
    }
    let mut guard = Guard(false);
    guard.visit_pat(pattern);
    guard.0
}

impl Execution<'_, '_> {
    pub(super) fn macro_path(
        &self,
        function: &FunctionRecord,
        expression: &syn::Macro,
        environment: &Environment,
    ) -> Option<Vec<String>> {
        if expression.path.leading_colon.is_none()
            && expression.path.segments.first().is_some_and(|segment| {
                environment.get(&segment.ident.to_string()).is_some()
                    || function
                        .qualifier_bindings
                        .contains(&segment.ident.to_string())
            })
        {
            return None;
        }
        self.bindings.standard_path(function, &expression.path)
    }

    pub(super) fn macro_expression(
        &mut self,
        function: &FunctionRecord,
        expression: &syn::Macro,
        environment: &mut Environment,
        measured: bool,
    ) -> Value {
        let path = self.macro_path(function, expression, environment);
        let path = path
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if matches!(path.as_slice(), ["std", "vec"]) {
            // List elements execute eagerly, in order. The repeat form has
            // distinct Clone semantics and is deliberately not inferred here.
            let Ok(items) =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(expression.tokens.clone())
            else {
                environment.stopped = true;
                return Value::Unknown;
            };
            for item in items {
                self.expression(function, &item, environment, measured);
                if self.halted || environment.stopped {
                    break;
                }
            }
            return Value::Unknown;
        }
        if matches!(path.as_slice(), ["std" | "core", "matches"]) {
            let parse = |input: syn::parse::ParseStream<'_>| {
                let value = input.parse::<syn::Expr>()?;
                input.parse::<syn::Token![,]>()?;
                let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
                if has_guard(&pattern) {
                    return Err(input.error("unresolved matches guard"));
                }
                if input.peek(syn::Token![,]) {
                    input.parse::<syn::Token![,]>()?;
                }
                if !input.is_empty() {
                    return Err(input.error("unresolved matches guard"));
                }
                Ok((value, pattern))
            };
            if let Ok((value, pattern)) = parse.parse2(expression.tokens.clone()) {
                match self.expression(function, &value, environment, measured) {
                    Value::EnumVariant { owner, variant } => {
                        let mut selected = false;
                        let patterns: Vec<_> = match &pattern {
                            syn::Pat::Or(or) => or.cases.iter().collect(),
                            pattern => vec![pattern],
                        };
                        for case in patterns {
                            let syn::Pat::Path(path) = case else {
                                environment.stopped = true;
                                return Value::Unknown;
                            };
                            let Some(Value::EnumVariant {
                                owner: candidate,
                                variant: name,
                            }) = self.enum_variant_value(function, &path.path)
                            else {
                                environment.stopped = true;
                                return Value::Unknown;
                            };
                            if owner != candidate {
                                environment.stopped = true;
                                return Value::Unknown;
                            }
                            selected |= name == variant;
                        }
                        return Value::Boolean(selected);
                    }
                    Value::Unknown => {}
                    _ => environment.stopped = true,
                }
            } else {
                environment.stopped = true;
            }
        } else {
            self.assertion(function, expression, environment, measured);
        }
        Value::Unknown
    }

    /// Some(true): normal value completion is possible without an escaping
    /// control expression; Some(false): known divergence; None: unresolved.
    /// No arm is executed and no arm-local allocation evidence is credited.
    pub(super) fn arm_continuation(
        &self,
        function: &FunctionRecord,
        expression: &syn::Expr,
        environment: &Environment,
    ) -> Option<bool> {
        let mut pending = vec![(expression, false)];
        while let Some((expression, within_tuple)) = pending.pop() {
            let outcome = match expression {
                syn::Expr::Path(_) | syn::Expr::Lit(_) => Some(true),
                syn::Expr::Paren(value) => {
                    pending.push((&value.expr, within_tuple));
                    continue;
                }
                syn::Expr::Group(value) => {
                    pending.push((&value.expr, within_tuple));
                    continue;
                }
                syn::Expr::Reference(value) => {
                    pending.push((&value.expr, within_tuple));
                    continue;
                }
                syn::Expr::Field(value) => {
                    pending.push((&value.base, within_tuple));
                    continue;
                }
                syn::Expr::Tuple(value) => {
                    pending.extend(value.elems.iter().rev().map(|value| (value, true)));
                    continue;
                }
                syn::Expr::Block(value) => match value.block.stmts.as_slice() {
                    [syn::Stmt::Expr(value, None)] => {
                        pending.push((value, within_tuple));
                        continue;
                    }
                    [syn::Stmt::Macro(value)] => {
                        self.divergent_macro(function, &value.mac, environment)
                    }
                    _ => None,
                },
                syn::Expr::Macro(value) => self.divergent_macro(function, &value.mac, environment),
                _ => None,
            };
            if outcome != Some(true) {
                // The prior tuple rule required every component to complete;
                // it never credited a divergent element as whole-arm evidence.
                return if within_tuple { None } else { outcome };
            }
        }
        Some(true)
    }

    fn divergent_macro(
        &self,
        function: &FunctionRecord,
        expression: &syn::Macro,
        environment: &Environment,
    ) -> Option<bool> {
        self.macro_path(function, expression, environment)
            .and_then(|path| {
                matches!(
                    path.iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    [
                        "std" | "core",
                        "panic" | "todo" | "unimplemented" | "unreachable"
                    ]
                )
                .then_some(false)
            })
    }
}
