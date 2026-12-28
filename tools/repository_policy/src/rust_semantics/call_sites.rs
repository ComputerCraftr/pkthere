use std::collections::BTreeSet;
use syn::visit::Visit;

/// Returns exact AST call sites paired with their enclosing function.
///
/// The result deliberately does not infer receiver types. Policies using it
/// must select lifecycle method names that are unique in governed production
/// source, then separately enforce the defining owner and signature.
pub fn call_sites(syntax: &syn::File, targets: &BTreeSet<&str>) -> BTreeSet<(String, String)> {
    call_sites_with_owner(syntax, targets)
        .into_iter()
        .map(|(_, target, function)| (target, function))
        .collect()
}

/// Returns exact AST call sites with their enclosing implementation owner.
/// Free functions use `<free>` as the owner identity.
pub fn call_sites_with_owner(
    syntax: &syn::File,
    targets: &BTreeSet<&str>,
) -> BTreeSet<(String, String, String)> {
    collect_call_sites(syntax, targets)
        .into_iter()
        .map(|site| (site.owner, site.target, site.function))
        .collect()
}

/// Returns calls to one exact qualified associated function, paired with the
/// enclosing implementation owner and function. This distinguishes
/// `ExpectedType::new()` from unrelated constructors named `new` without
/// falling back to source-text matching.
pub fn qualified_call_sites_with_owner(
    syntax: &syn::File,
    called_owner: &str,
    called_function: &str,
) -> BTreeSet<(String, String)> {
    collect_call_sites(syntax, &BTreeSet::from([called_function]))
        .into_iter()
        .filter(|site| {
            site.called_owner.as_deref() == Some(called_owner) && site.target == called_function
        })
        .map(|site| (site.owner, site.function))
        .collect()
}

/// Returns target calls in source/AST traversal order for one exact function.
pub fn call_sequence(
    syntax: &syn::File,
    owner: &str,
    function: &str,
    targets: &BTreeSet<&str>,
) -> Vec<String> {
    collect_call_sites(syntax, targets)
        .into_iter()
        .filter(|site| site.owner == owner && site.function == function)
        .map(|site| site.target)
        .collect()
}

/// Returns the direct identifier arguments passed to one exact free-function
/// call, preserving source/AST order. Non-identifier expressions are reported
/// as `<expression>` so policies fail closed instead of matching text.
pub fn call_argument_sequence(
    syntax: &syn::File,
    owner: &str,
    function: &str,
    target: &str,
) -> Vec<String> {
    collect_call_sites(syntax, &BTreeSet::from([target]))
        .into_iter()
        .filter(|site| site.owner == owner && site.function == function && site.target == target)
        .flat_map(|site| site.arguments)
        .collect()
}

fn collect_call_sites(syntax: &syn::File, targets: &BTreeSet<&str>) -> Vec<CallSite> {
    let mut visitor = MethodCallSiteVisitor {
        targets,
        current_owner: None,
        current_function: None,
        observed: Vec::new(),
    };
    visitor.visit_file(syntax);
    visitor.observed
}

struct MethodCallSiteVisitor<'a> {
    targets: &'a BTreeSet<&'a str>,
    current_owner: Option<String>,
    current_function: Option<String>,
    observed: Vec<CallSite>,
}

struct CallSite {
    owner: String,
    called_owner: Option<String>,
    target: String,
    function: String,
    arguments: Vec<String>,
}

impl<'ast> Visit<'ast> for MethodCallSiteVisitor<'_> {
    fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
        let previous = std::mem::replace(
            &mut self.current_owner,
            super::type_name(implementation.self_ty.as_ref()),
        );
        syn::visit::visit_item_impl(self, implementation);
        self.current_owner = previous;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let previous = self
            .current_function
            .replace(function.sig.ident.to_string());
        syn::visit::visit_item_fn(self, function);
        self.current_function = previous;
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        let previous = self
            .current_function
            .replace(function.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, function);
        self.current_function = previous;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if self.targets.contains(method.as_str()) {
            let function = self
                .current_function
                .clone()
                .unwrap_or_else(|| "<item-expression>".to_owned());
            self.observed.push(CallSite {
                owner: self
                    .current_owner
                    .clone()
                    .unwrap_or_else(|| "<free>".to_owned()),
                called_owner: None,
                target: method,
                function,
                arguments: Vec::new(),
            });
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(segment) = path.path.segments.last()
        {
            let function_name = segment.ident.to_string();
            if self.targets.contains(function_name.as_str()) {
                let enclosing = self
                    .current_function
                    .clone()
                    .unwrap_or_else(|| "<item-expression>".to_owned());
                self.observed.push(CallSite {
                    owner: self
                        .current_owner
                        .clone()
                        .unwrap_or_else(|| "<free>".to_owned()),
                    called_owner: path
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .map(|segment| segment.ident.to_string()),
                    target: function_name,
                    function: enclosing,
                    arguments: call
                        .args
                        .iter()
                        .map(|argument| match argument {
                            syn::Expr::Path(path) => path.path.segments.last().map_or_else(
                                || "<expression>".to_owned(),
                                |segment| segment.ident.to_string(),
                            ),
                            _ => "<expression>".to_owned(),
                        })
                        .collect(),
                });
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}
