use crate::RustSemanticIndex;
use std::collections::BTreeSet;
use syn::visit::Visit;

pub(crate) fn workspace_capacity_authority_violations(
    index: &RustSemanticIndex,
    authority_types: &BTreeSet<&str>,
) -> Vec<String> {
    let mut violations = Vec::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        let mut collector = CapacityCollector::new(authority_types);
        collector.visit_file(source.syntax());
        violations.extend(
            collector
                .violations
                .into_iter()
                .map(|violation| format!("{}: {violation}", source.relative().display())),
        );
    }
    violations.sort();
    violations.dedup();
    violations
}

struct CapacityCollector<'types> {
    violations: Vec<String>,
    function: Option<FunctionCapacityContext>,
    authority_types: &'types BTreeSet<&'types str>,
}

#[derive(Clone)]
struct FunctionCapacityContext {
    identity: String,
    primitive_capacity_parameters: Vec<String>,
    workspace_capacity_parameters: Vec<String>,
}

fn type_is_usize(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path) if path.qself.is_none() && path.path.is_ident("usize"))
}

fn type_identifiers(ty: &syn::Type) -> BTreeSet<String> {
    struct Identifiers(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Identifiers {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            self.0.insert(segment.ident.to_string());
            syn::visit::visit_path_segment(self, segment);
        }
    }
    let mut identifiers = Identifiers(BTreeSet::new());
    identifiers.visit_type(ty);
    identifiers.0
}

fn signature_context(
    identity: String,
    signature: &syn::Signature,
    authority_types: &BTreeSet<&str>,
) -> FunctionCapacityContext {
    let mut primitive_capacity_parameters = Vec::new();
    let mut workspace_capacity_parameters = Vec::new();
    for input in &signature.inputs {
        let syn::FnArg::Typed(input) = input else {
            continue;
        };
        if let syn::Pat::Ident(identifier) = input.pat.as_ref() {
            let parameter = identifier.ident.to_string();
            if type_is_usize(&input.ty) {
                primitive_capacity_parameters.push(parameter.clone());
            }
            if type_identifiers(&input.ty)
                .iter()
                .any(|name| authority_types.contains(name.as_str()))
            {
                workspace_capacity_parameters.push(parameter);
            }
        }
    }
    FunctionCapacityContext {
        identity,
        primitive_capacity_parameters,
        workspace_capacity_parameters,
    }
}

fn expression_uses_parameter(expression: &syn::Expr, parameters: &[String]) -> bool {
    struct ParameterUse<'a> {
        parameters: &'a [String],
        found: bool,
    }
    impl<'ast> syn::visit::Visit<'ast> for ParameterUse<'_> {
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            self.found |= path
                .path
                .get_ident()
                .is_some_and(|identifier| self.parameters.contains(&identifier.to_string()));
            syn::visit::visit_expr_path(self, path);
        }
    }
    let mut usage = ParameterUse {
        parameters,
        found: false,
    };
    usage.visit_expr(expression);
    usage.found
}

fn expression_uses_runtime_len(expression: &syn::Expr) -> bool {
    struct RuntimeLen(bool);
    impl<'ast> syn::visit::Visit<'ast> for RuntimeLen {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.0 |= call.method == "len";
            syn::visit::visit_expr_method_call(self, call);
        }
    }
    let mut usage = RuntimeLen(false);
    usage.visit_expr(expression);
    usage.0
}

impl CapacityCollector<'_> {
    fn new<'types>(authority_types: &'types BTreeSet<&'types str>) -> CapacityCollector<'types> {
        CapacityCollector {
            violations: Vec::new(),
            function: None,
            authority_types,
        }
    }

    fn inspect_capacity(&mut self, argument: &syn::Expr, operation: &str) {
        let Some(function) = &self.function else {
            return;
        };
        let raw_capacity =
            expression_uses_parameter(argument, &function.primitive_capacity_parameters)
                || expression_uses_runtime_len(argument);
        let uses_workspace_authority =
            expression_uses_parameter(argument, &function.workspace_capacity_parameters);
        if raw_capacity && !uses_workspace_authority {
            self.violations.push(format!(
                "{} performs {operation} from a runtime capacity without classified workspace authority",
                function.identity
            ));
        }
    }

    fn visit_function(&mut self, signature: &syn::Signature, block: &syn::Block) {
        let prior = self.function.replace(signature_context(
            signature.ident.to_string(),
            signature,
            self.authority_types,
        ));
        self.visit_block(block);
        self.function = prior;
    }
}

impl<'ast> syn::visit::Visit<'ast> for CapacityCollector<'_> {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.visit_function(&function.sig, &function.block);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        let prior = self.function.replace(signature_context(
            function.sig.ident.to_string(),
            &function.sig,
            self.authority_types,
        ));
        self.visit_block(&function.block);
        self.function = prior;
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && path
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "with_capacity")
            && let Some(argument) = call.args.first()
        {
            self.inspect_capacity(argument, "bounded allocation");
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if matches!(
            call.method.to_string().as_str(),
            "reserve_exact" | "try_reserve_exact"
        ) && let Some(argument) = call.args.first()
        {
            self.inspect_capacity(argument, "bounded reservation");
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

#[cfg(test)]
mod tests {
    use super::CapacityCollector;
    use std::collections::BTreeSet;
    use syn::visit::Visit as _;

    #[test]
    fn renamed_public_capacity_and_nested_len_require_workspace_authority() {
        let syntax = syn::parse_file(
            r#"
            pub(crate) fn renamed_v91(count: usize) { let _ = Vec::<u8>::with_capacity(count); }
            fn nested_v92(values: &[u8]) { let _ = Vec::<u8>::with_capacity(values.len()); }
            fn governed_v93(capacity: RuntimeWorkspaceCapacityV1, values: &[u8]) {
                let _ = Vec::<u8>::with_capacity(values.len().min(capacity.get()));
            }
            "#,
        )
        .expect("workspace authority fixture parses");
        let authority_types = BTreeSet::from(["RuntimeWorkspaceCapacityV1"]);
        let mut collector = CapacityCollector::new(&authority_types);
        collector.visit_file(&syntax);
        assert_eq!(collector.violations.len(), 2);
    }
}
