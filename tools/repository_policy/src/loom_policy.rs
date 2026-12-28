use crate::{RustSemanticIndex, RustSource, authority_evidence_records, validate_loom_evidence};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::Visit;

#[derive(Clone, Copy, Debug)]
pub struct LoomCallPattern<'a> {
    pub owner: Option<&'a str>,
    pub function: &'a str,
}

impl<'a> LoomCallPattern<'a> {
    #[must_use]
    pub const fn associated(owner: &'a str, function: &'a str) -> Self {
        Self {
            owner: Some(owner),
            function,
        }
    }
}

#[derive(Clone, Default)]
pub struct LoomSyntaxFacts {
    free_calls: BTreeSet<String>,
    associated_calls: BTreeSet<(String, String)>,
    pub loom_reference: bool,
}

impl LoomSyntaxFacts {
    #[must_use]
    pub fn calls(&self, expected: LoomCallPattern<'_>) -> bool {
        match expected.owner {
            Some(owner) => self
                .associated_calls
                .contains(&(owner.to_owned(), expected.function.to_owned())),
            None => self.free_calls.contains(expected.function),
        }
    }
}

impl<'ast> Visit<'ast> for LoomSyntaxFacts {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.loom_reference |= path
            .segments
            .first()
            .is_some_and(|segment| segment.ident == "loom");
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>();
            if let Some(function) = segments.last() {
                self.free_calls.insert(function.clone());
            }
            if segments.len() >= 2 {
                self.associated_calls.insert((
                    segments[segments.len() - 2].clone(),
                    segments[segments.len() - 1].clone(),
                ));
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

#[must_use]
pub fn loom_syntax_facts(syntax: &syn::File) -> LoomSyntaxFacts {
    let mut facts = LoomSyntaxFacts::default();
    facts.visit_file(syntax);
    facts
}

#[must_use]
pub fn syntax_defines_symbol(syntax: &syn::File, expected: &str) -> bool {
    struct Definitions<'a> {
        expected: &'a str,
        found: bool,
    }
    impl Visit<'_> for Definitions<'_> {
        fn visit_item_struct(&mut self, item: &syn::ItemStruct) {
            self.record_definition(&item.ident);
        }
        fn visit_item_enum(&mut self, item: &syn::ItemEnum) {
            self.record_definition(&item.ident);
        }
        fn visit_item_fn(&mut self, item: &syn::ItemFn) {
            self.found |= item.sig.ident == self.expected;
        }
    }
    impl Definitions<'_> {
        fn record_definition(&mut self, identity: &proc_macro2::Ident) {
            if identity == self.expected {
                self.found = true;
            }
        }
    }
    let mut definitions = Definitions {
        expected,
        found: false,
    };
    definitions.visit_file(syntax);
    definitions.found
}

#[must_use]
pub fn has_forbidden_loom_model_name(syntax: &syn::File) -> bool {
    struct Names(bool);
    impl Visit<'_> for Names {
        fn visit_item_fn(&mut self, function: &syn::ItemFn) {
            let name = function.sig.ident.to_string();
            self.0 |= name.starts_with("model_only_") || name.starts_with("explanatory_model_");
            syn::visit::visit_item_fn(self, function);
        }
    }
    let mut names = Names(false);
    names.visit_file(syntax);
    names.0
}

#[derive(Debug)]
struct DeclaredResourceField {
    owner: String,
    identity: String,
    source_field: String,
}

#[derive(Debug)]
struct DeclaredResourceAlias {
    resource_owner: String,
    resource_field: String,
    alias_owner: String,
    alias_field: String,
    alias_source_field: String,
}

#[derive(Default)]
struct LifecycleDeclarations {
    resources: Vec<DeclaredResourceField>,
    aliases: Vec<DeclaredResourceAlias>,
}

impl Visit<'_> for LifecycleDeclarations {
    fn visit_expr_struct(&mut self, expression: &syn::ExprStruct) {
        let name = expression
            .path
            .segments
            .last()
            .map(|segment| &segment.ident);
        let field = |expected: &str| {
            expression.fields.iter().find_map(|field| {
                matches!(&field.member, syn::Member::Named(member) if member == expected)
                    .then_some(&field.expr)
            })
        };
        if name.is_some_and(|name| name == "OwnedField")
            && let (Some(owner), Some(identity), Some(source_field)) = (
                field("owner").and_then(path_tail),
                field("field").and_then(path_tail),
                field("source_field").and_then(string_literal),
            )
        {
            self.resources.push(DeclaredResourceField {
                owner,
                identity,
                source_field,
            });
        }
        if name.is_some_and(|name| name == "LifecycleResourceAlias")
            && let (
                Some(resource_owner),
                Some(resource_field),
                Some(alias_owner),
                Some(alias_field),
                Some(alias_source_field),
            ) = (
                field("resource_owner").and_then(path_tail),
                field("resource_field").and_then(path_tail),
                field("alias_owner").and_then(path_tail),
                field("alias_field").and_then(path_tail),
                field("alias_source_field").and_then(string_literal),
            )
        {
            self.aliases.push(DeclaredResourceAlias {
                resource_owner,
                resource_field,
                alias_owner,
                alias_field,
                alias_source_field,
            });
        }
        syn::visit::visit_expr_struct(self, expression);
    }
}

#[derive(Debug)]
struct OwnerDefinition {
    source: String,
    fields: BTreeSet<String>,
    derives_clone_or_copy: bool,
}

fn owner_definitions(index: &RustSemanticIndex) -> BTreeMap<String, Vec<OwnerDefinition>> {
    struct Owners<'a> {
        source: &'a str,
        owners: BTreeMap<String, Vec<OwnerDefinition>>,
    }
    impl Visit<'_> for Owners<'_> {
        fn visit_item_struct(&mut self, item: &syn::ItemStruct) {
            let fields = item
                .fields
                .iter()
                .filter_map(|field| field.ident.as_ref().map(ToString::to_string))
                .collect();
            let mut derives_clone_or_copy = false;
            for attribute in item
                .attrs
                .iter()
                .filter(|attribute| attribute.path().is_ident("derive"))
            {
                attribute
                    .parse_nested_meta(|meta| {
                        derives_clone_or_copy |=
                            meta.path.is_ident("Clone") || meta.path.is_ident("Copy");
                        Ok(())
                    })
                    .expect("derive attribute must parse");
            }
            self.owners
                .entry(item.ident.to_string())
                .or_default()
                .push(OwnerDefinition {
                    source: self.source.to_owned(),
                    fields,
                    derives_clone_or_copy,
                });
            syn::visit::visit_item_struct(self, item);
        }
    }
    let mut result = BTreeMap::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production() && source.relative().starts_with("src/"))
    {
        let source_name = source.relative().to_string_lossy();
        let mut owners = Owners {
            source: &source_name,
            owners: BTreeMap::new(),
        };
        owners.visit_file(source.syntax());
        for (name, definitions) in owners.owners {
            result
                .entry(name)
                .or_insert_with(Vec::new)
                .extend(definitions);
        }
    }
    result
}

fn lifecycle_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut declarations = LifecycleDeclarations::default();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production() && source.relative().starts_with("src/"))
    {
        declarations.visit_file(source.syntax());
    }
    let owners = owner_definitions(index);
    let mut violations = Vec::new();
    if declarations.resources.is_empty() {
        violations.push(
            "production lifecycle ownership catalog contains no physical resources".to_owned(),
        );
    }
    for resource in declarations.resources {
        let definitions = owners
            .get(&resource.owner)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if definitions.len() != 1 {
            violations.push(format!(
                "{}::{:?}: lifecycle owner resolves to {} structs, expected exactly one",
                resource.owner,
                resource.identity,
                definitions.len()
            ));
            continue;
        }
        let owner = &definitions[0];
        if !owner.fields.contains(&resource.source_field) {
            violations.push(format!(
                "{}: {} does not physically own `{}` declared by {}",
                owner.source, resource.owner, resource.source_field, resource.identity
            ));
        }
        if owner.derives_clone_or_copy {
            violations.push(format!(
                "{}: catalog-owned resource `{}` cannot derive Clone or Copy",
                owner.source, resource.owner
            ));
        }
    }
    for alias in declarations.aliases {
        let definitions = owners
            .get(&alias.alias_owner)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if definitions.len() != 1 {
            violations.push(format!(
                "{}::{:?}: lifecycle alias resolves to {} structs, expected exactly one",
                alias.alias_owner,
                alias.alias_field,
                definitions.len()
            ));
            continue;
        }
        if !definitions[0].fields.contains(&alias.alias_source_field) {
            violations.push(format!(
                "{}: {} does not physically own alias field `{}` for {}::{}",
                definitions[0].source,
                alias.alias_owner,
                alias.alias_source_field,
                alias.resource_owner,
                alias.resource_field
            ));
        }
    }
    violations
}

#[must_use]
pub fn lifecycle_declared_owner_names(index: &RustSemanticIndex) -> BTreeSet<String> {
    let mut declarations = LifecycleDeclarations::default();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production() && source.relative().starts_with("src/"))
    {
        declarations.visit_file(source.syntax());
    }
    declarations
        .resources
        .into_iter()
        .map(|resource| resource.owner)
        .chain(
            declarations
                .aliases
                .into_iter()
                .map(|alias| alias.alias_owner),
        )
        .collect()
}

fn source_has_loom_reference(source: &RustSource) -> bool {
    loom_syntax_facts(source.syntax()).loom_reference
}

/// Validates Loom evidence, source attribution, deep model naming, lifecycle
/// field parity, and actual-core production reachability from one parse-once
/// semantic index.
#[must_use]
pub fn loom_repository_policy_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = validate_loom_evidence(index).err().unwrap_or_default();
    let (evidence, attribution_available) = match authority_evidence_records(index) {
        Ok(records) => (records, true),
        Err(errors) => {
            violations.extend(errors);
            (Vec::new(), false)
        }
    };
    let attributed = evidence
        .iter()
        .filter(|record| record.is_loom())
        .map(|record| record.source().to_owned())
        .collect::<BTreeSet<_>>();
    for source in index.sources() {
        let relative = source.relative().to_string_lossy();
        let has_loom = source_has_loom_reference(source);
        if attribution_available
            && has_loom
            && !crate::loom_evidence::loom_source_candidate_test_names(source).is_empty()
            && !attributed.contains(relative.as_ref())
        {
            violations.push(format!(
                "{relative}: Loom-aware source has no source-attributed evidence"
            ));
        }
        if has_forbidden_loom_model_name(source.syntax()) {
            violations.push(format!(
                "{relative}: explanatory synchronization models cannot be release tests"
            ));
        }
    }
    for source in attributed {
        match index.source(Path::new(&source)) {
            Some(source) if source_has_loom_reference(source) => {}
            Some(_) => violations.push(format!(
                "{source}: source-attributed Loom file contains no parsed Loom path"
            )),
            None => violations.push(format!("source-attributed Loom file is missing: {source}")),
        }
    }
    violations.extend(lifecycle_violations(index));
    violations.sort();
    violations.dedup();
    violations
}

fn path_tail(expression: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path) = expression else {
        return None;
    };
    path.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

fn string_literal(expression: &syn::Expr) -> Option<String> {
    let syn::Expr::Lit(literal) = expression else {
        return None;
    };
    let syn::Lit::Str(value) = &literal.lit else {
        return None;
    };
    Some(value.value())
}

#[cfg(test)]
mod tests {
    use super::{LifecycleDeclarations, has_forbidden_loom_model_name, loom_syntax_facts};
    use syn::visit::Visit as _;

    #[test]
    fn deep_renamed_forbidden_model_and_real_loom_path_are_structural() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer_v41 {
                mod deep_v73 {
                    fn explanatory_model_renamed_v91() { loom::model(|| {}); }
                }
            }
            "#,
        )
        .expect("deep renamed Loom fixture");
        assert!(loom_syntax_facts(&syntax).loom_reference);
        assert!(has_forbidden_loom_model_name(&syntax));
    }

    #[test]
    fn renamed_deep_lifecycle_declarations_are_discovered_without_a_symbol_list() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer_v52 {
                mod deep_v81 {
                    fn catalog() {
                        let _ = OwnedField {
                            owner: RenamedOwnerV97,
                            field: RenamedIdentityV103,
                            source_field: "physical_owner",
                        };
                        let _ = LifecycleResourceAlias {
                            resource_owner: RenamedOwnerV97,
                            resource_field: RenamedIdentityV103,
                            alias_owner: RenamedAliasV107,
                            alias_field: RenamedAliasIdentityV109,
                            alias_source_field: "bound_owner",
                        };
                    }
                }
            }
            "#,
        )
        .expect("deep renamed lifecycle fixture");
        let mut declarations = LifecycleDeclarations::default();
        declarations.visit_file(&syntax);
        assert_eq!(declarations.resources[0].owner, "RenamedOwnerV97");
        assert_eq!(declarations.aliases[0].alias_owner, "RenamedAliasV107");
    }
}
