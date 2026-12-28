use crate::{CargoSourceDomain, RustSemanticIndex};
use syn::visit::Visit;

const CRATE_TIMING_OWNER: &str = "pkthere-crate-test-timing-owner-v1";
const NATIVE_TIMING_OWNER: &str = "pkthere-native-test-timing-owner-v1";

#[derive(Default)]
struct HarnessVisitor {
    child_operations: Vec<String>,
    possible_child_operations: Vec<String>,
    child_type_references: usize,
    duration_constants: Vec<String>,
    fixture_timing: Vec<String>,
    inline_blocking_bounds: Vec<String>,
    inline_durations: usize,
    owns_child: bool,
    named_constant_depth: usize,
}

impl<'ast> Visit<'ast> for HarnessVisitor {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let operation = call.method.to_string();
        if operation == "spawn" && expression_has_command_type(&call.receiver) {
            self.child_operations.push(operation.clone());
        } else if matches!(operation.as_str(), "wait" | "try_wait" | "kill") {
            self.possible_child_operations.push(operation.clone());
        }
        if matches!(
            operation.as_str(),
            "recv_timeout"
                | "wait_timeout"
                | "wait_until"
                | "wait_for"
                | "wait_until_arrived"
                | "reserve_until"
                | "set_read_timeout"
                | "set_write_timeout"
        ) && call.args.iter().any(contains_inline_duration)
        {
            self.inline_blocking_bounds.push(operation.clone());
        }
        if operation == "elapsed"
            || matches!(
                operation.as_str(),
                "recv_timeout" | "wait_timeout" | "wait_until" | "wait_for"
            )
        {
            self.fixture_timing.push(operation);
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(function) = path.path.segments.last()
        {
            let operation = function.ident.to_string();
            if matches!(operation.as_str(), "from_secs" | "from_millis")
                && path
                    .path
                    .segments
                    .iter()
                    .any(|segment| segment.ident == "Duration")
            {
                if self.named_constant_depth == 0 {
                    self.inline_durations += 1;
                }
                self.fixture_timing.push(format!("Duration::{operation}"));
            }
            if matches!(operation.as_str(), "park_timeout" | "sleep")
                && call.args.iter().any(contains_inline_duration)
            {
                self.inline_blocking_bounds.push(operation);
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(last) = path.segments.last() {
            if matches!(last.ident.to_string().as_str(), "Instant" | "Duration") {
                self.fixture_timing.push(last.ident.to_string());
            }
            if last.ident == "Child" {
                self.child_type_references += 1;
            }
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.owns_child |= item.fields.iter().any(|field| type_has_child(&field.ty));
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if type_is_duration(&item.ty) {
            self.duration_constants.push(item.ident.to_string());
        }
        self.named_constant_depth += 1;
        syn::visit::visit_item_const(self, item);
        self.named_constant_depth -= 1;
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if type_is_duration(&item.ty) {
            self.duration_constants.push(item.ident.to_string());
        }
        self.named_constant_depth += 1;
        syn::visit::visit_item_static(self, item);
        self.named_constant_depth -= 1;
    }
}

#[must_use]
pub fn harness_lifecycle_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    let crate_owners = timing_owners(index, CRATE_TIMING_OWNER);
    let native_owners = timing_owners(index, NATIVE_TIMING_OWNER);
    if crate_owners.len() != 1 {
        violations.push(format!(
            "timing authority marker {CRATE_TIMING_OWNER:?} has {} owners",
            crate_owners.len()
        ));
    }
    if native_owners.len() != 1 {
        violations.push(format!(
            "timing authority marker {NATIVE_TIMING_OWNER:?} has {} owners",
            native_owners.len()
        ));
    }
    let crate_owner = crate_owners.first();
    let native_owner = native_owners.first();
    let mut child_owners = Vec::new();
    for source in index.sources() {
        let native_harness = source.owners().iter().any(|owner| {
            owner.source_domain == CargoSourceDomain::TestSupport
                || owner.kinds.iter().any(|kind| kind == "test")
        });
        let crate_test_support = !source.is_production()
            && source
                .owners()
                .iter()
                .any(|owner| owner.source_domain == CargoSourceDomain::Runtime);
        if !native_harness && !crate_test_support {
            continue;
        }
        let mut visitor = HarnessVisitor::default();
        visitor.visit_file(source.syntax());
        let relative = source.relative().display();
        if visitor.owns_child {
            child_owners.push(source.relative().to_path_buf());
        } else {
            if visitor.child_type_references != 0 {
                visitor
                    .child_operations
                    .append(&mut visitor.possible_child_operations);
            }
            if !visitor.child_operations.is_empty() {
                violations.push(format!(
                    "{relative}: direct child lifecycle methods {:?}",
                    visitor.child_operations
                ));
            }
            if visitor.child_type_references != 0 {
                violations.push(format!(
                    "{relative}: {} direct process Child reference(s)",
                    visitor.child_type_references
                ));
            }
        }
        let timing_owner = if native_harness {
            native_owner
        } else {
            crate_owner
        };
        if timing_owner.is_none_or(|owner| *owner != source.relative()) {
            if !visitor.duration_constants.is_empty() {
                violations.push(format!(
                    "{relative}: deadline constants require the semantic timing owner {:?}",
                    visitor.duration_constants
                ));
            }
            if crate_test_support && !visitor.inline_blocking_bounds.is_empty() {
                violations.push(format!(
                    "{relative}: inline blocking bounds require the semantic timing owner {:?}",
                    visitor.inline_blocking_bounds
                ));
            }
        }
        if native_harness && visitor.inline_durations != 0 {
            violations.push(format!("{relative}: inline governed duration"));
        }
    }
    if child_owners.len() != 1 {
        violations.push(format!(
            "test harness requires exactly one physical process Child owner, found {child_owners:?}"
        ));
    }
    violations
}

fn timing_owners<'a>(index: &'a RustSemanticIndex, marker: &str) -> Vec<&'a std::path::Path> {
    index
        .sources()
        .iter()
        .filter(|source| has_doc_marker(source.syntax(), marker))
        .map(|source| source.relative())
        .collect()
}

fn has_doc_marker(syntax: &syn::File, marker: &str) -> bool {
    struct Marker<'a> {
        expected: &'a str,
        found: bool,
    }
    impl Marker<'_> {
        fn inspect(&mut self, attributes: &[syn::Attribute]) {
            self.found |= attributes.iter().any(|attribute| {
                let syn::Meta::NameValue(value) = &attribute.meta else {
                    return false;
                };
                let syn::Expr::Lit(value) = &value.value else {
                    return false;
                };
                matches!(&value.lit, syn::Lit::Str(value) if attribute.path().is_ident("doc") && value.value() == self.expected)
            });
        }
    }
    impl<'ast> Visit<'ast> for Marker<'_> {
        fn visit_file(&mut self, file: &'ast syn::File) {
            self.inspect(&file.attrs);
            syn::visit::visit_file(self, file);
        }
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            self.inspect(&module.attrs);
            syn::visit::visit_item_mod(self, module);
        }
    }
    let mut visitor = Marker {
        expected: marker,
        found: false,
    };
    visitor.visit_file(syntax);
    visitor.found
}

fn contains_inline_duration(expression: &syn::Expr) -> bool {
    #[derive(Default)]
    struct Constructor(bool);
    impl<'ast> Visit<'ast> for Constructor {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref()
                && path
                    .path
                    .segments
                    .iter()
                    .any(|segment| segment.ident == "Duration")
                && path.path.segments.last().is_some_and(|segment| {
                    matches!(
                        segment.ident.to_string().as_str(),
                        "from_secs" | "from_millis" | "from_micros" | "from_nanos"
                    )
                })
            {
                self.0 = true;
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut visitor = Constructor::default();
    visitor.visit_expr(expression);
    visitor.0
}

fn expression_has_command_type(expression: &syn::Expr) -> bool {
    struct CommandType(bool);
    impl<'ast> Visit<'ast> for CommandType {
        fn visit_path(&mut self, path: &'ast syn::Path) {
            self.0 |= path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "Command");
            syn::visit::visit_path(self, path);
        }
    }
    let mut visitor = CommandType(false);
    visitor.visit_expr(expression);
    visitor.0
}

fn type_is_duration(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident == "Duration"))
}

fn type_has_child(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path) if path.path.segments.iter().any(|segment| segment.ident == "Child"))
}

#[cfg(test)]
mod tests {
    use super::{HarnessVisitor, harness_lifecycle_violations};
    use syn::visit::Visit;

    #[test]
    fn renamed_nested_harness_owner_cannot_hide_child_or_deadline_authority() {
        let syntax = syn::parse_file(
            "mod renamed { struct Keeper { process: std::process::Child } fn wait(mut process: std::process::Child) { let _ = process.wait(); let _ = std::thread::sleep(std::time::Duration::from_millis(1)); } }",
        )
        .expect("parse renamed harness fixture");
        let mut visitor = HarnessVisitor::default();
        visitor.visit_file(&syntax);
        assert!(visitor.owns_child);
        assert!(visitor.child_type_references >= 2);
        assert!(
            visitor
                .possible_child_operations
                .iter()
                .any(|method| method == "wait")
        );
        assert!(
            visitor
                .inline_blocking_bounds
                .iter()
                .any(|method| method == "sleep")
        );
    }

    #[test]
    fn current_repository_harness_lifecycle_is_closed() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let index = crate::load(&root).expect("load canonical Rust inventory");
        let violations = harness_lifecycle_violations(&index);
        assert!(violations.is_empty(), "{}", violations.join("\n"));
    }
}
