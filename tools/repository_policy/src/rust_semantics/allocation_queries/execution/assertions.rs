//! Resolve assertions and correlate zero counts with their measurement scopes.
use super::{Environment, Execution, FunctionRecord, Value};

impl Execution<'_, '_> {
    pub(super) fn assertion(
        &mut self,
        function: &FunctionRecord,
        assertion: &syn::Macro,
        environment: &mut Environment,
        measured: bool,
    ) {
        use syn::parse::Parser;
        let Some(path) = self.macro_path(function, assertion, environment) else {
            environment.stopped = true;
            return;
        };
        if matches!(
            path.iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice(),
            [
                "std" | "core",
                "panic" | "todo" | "unimplemented" | "unreachable"
            ]
        ) {
            self.halted = true;
            return;
        }
        let Ok(arguments) =
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                .parse2(assertion.tokens.clone())
        else {
            environment.stopped = true;
            return;
        };
        let names = path.iter().map(String::as_str).collect::<Vec<_>>();
        let pair = match names.as_slice() {
            ["std" | "core", "assert_eq" | "assert_ne"] if arguments.len() >= 2 => {
                Some((&arguments[0], &arguments[1]))
            }
            ["std" | "core", "assert"] if !arguments.is_empty() => match &arguments[0] {
                syn::Expr::Binary(binary) if matches!(binary.op, syn::BinOp::Eq(_)) => {
                    Some((binary.left.as_ref(), binary.right.as_ref()))
                }
                _ => None,
            },
            _ => {
                environment.stopped = true;
                return;
            }
        };
        if let Some((left, right)) = pair {
            let left = self.expression(function, left, environment, measured);
            let right = self.expression(function, right, environment, measured);
            if !self.halted && !environment.stopped {
                self.check_comparison(left, right, names.last() != Some(&"assert_ne"));
            }
        } else if let Some(argument) = arguments.first() {
            // Non-equality assertions are not zero-count evidence, but their
            // condition executes. Formatting arguments execute only on failure.
            if matches!(
                self.expression(function, argument, environment, measured),
                Value::Boolean(false)
            ) {
                self.halted = true;
            }
        }
    }

    // Equality of tuples proves each corresponding component equal. Inequality
    // of aggregates does not identify which component differs. Commit inferred
    // zeroes only after checking the entire comparison for contradictions.
    fn check_comparison(&mut self, left: Value, right: Value, equals: bool) {
        let mut pending = vec![(left, right)];
        let mut zeroes = Vec::new();
        while let Some(pair) = pending.pop() {
            match pair {
                (Value::Tuple(left), Value::Tuple(right))
                    if equals && left.len() == right.len() =>
                {
                    pending.extend(left.into_iter().zip(right));
                }
                (Value::Count(scope), Value::Integer(0))
                | (Value::Integer(0), Value::Count(scope))
                    if equals =>
                {
                    zeroes.push(scope)
                }
                (Value::Integer(left), Value::Integer(right)) if (left == right) != equals => {
                    self.halted = true;
                    return;
                }
                (Value::Boolean(left), Value::Boolean(right)) if (left == right) != equals => {
                    self.halted = true;
                    return;
                }
                _ => {}
            }
        }
        for scope in zeroes {
            self.measurement.scopes[scope].asserted_zero = true;
        }
    }
}
