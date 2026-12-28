//! Implicit field destruction belongs to the same ownership graph as an
//! explicit Drop body. A harmless-looking outer destructor does not suppress
//! Rust's subsequent destruction of its fields.

use super::{EvidenceSurfaceIndex, TypeIdentity};
use crate::RustSemanticIndex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Default, Eq, PartialEq)]
struct DropSummary {
    dependencies: BTreeSet<TypeIdentity>,
    parameters: BTreeSet<usize>,
    primitives: BTreeSet<String>,
}

impl DropSummary {
    fn merge(&mut self, other: Self) {
        self.dependencies.extend(other.dependencies);
        self.parameters.extend(other.parameters);
        self.primitives.extend(other.primitives);
    }
}

impl EvidenceSurfaceIndex {
    fn resolved_references(
        &self,
        owner: &TypeIdentity,
        path: &syn::TypePath,
    ) -> BTreeSet<TypeIdentity> {
        let Some(segment) = path.path.segments.last() else {
            return BTreeSet::new();
        };
        let name = segment.ident.to_string();
        if path.qself.is_none()
            && path.path.leading_colon.is_none()
            && path.path.segments.len() == 1
        {
            let local = TypeIdentity {
                source: owner.source.clone(),
                module: owner.module.clone(),
                name: name.clone(),
            };
            if self.definitions.contains_key(&local) {
                return BTreeSet::from([local]);
            }
        }
        let mut nominal = path.path.clone();
        for segment in &mut nominal.segments {
            segment.arguments = syn::PathArguments::None;
        }
        if let Some(symbols) =
            self.module_bindings
                .resolve_path(&owner.source, &owner.module, &nominal)
        {
            return self
                .module_bindings
                .identities_for_symbols(&symbols, self.definitions.keys());
        }
        // An unresolved container's arguments remain governed below. It may
        // not borrow a same-named definition from another target or module.
        BTreeSet::new()
    }

    fn standard_kind(
        &self,
        owner: &TypeIdentity,
        path: &syn::TypePath,
        project_owners: &BTreeSet<TypeIdentity>,
    ) -> Option<StandardDrop> {
        let segment = path.path.segments.last()?;
        let name = segment.ident.to_string();
        let mut nominal = path.path.clone();
        for segment in &mut nominal.segments {
            segment.arguments = syn::PathArguments::None;
        }
        let resolved = self
            .module_bindings
            .resolve_path(&owner.source, &owner.module, &nominal);
        // Any possible project target prevents a retention-boundary shortcut.
        // The project definition may own and destroy its generic arguments.
        if !project_owners.is_empty() {
            return None;
        }
        let resolved = resolved?;
        let prelude_standard = path.qself.is_none()
            && path.path.leading_colon.is_none()
            && path.path.segments.len() == 1
            && matches!(name.as_str(), "Box" | "String" | "Vec")
            && self.module_bindings.is_unshadowed_prelude_candidate(
                &owner.source,
                &owner.module,
                &name,
                &resolved,
                &self.definitions.keys().cloned().collect(),
            );
        let recognized = if prelude_standard {
            name
        } else {
            resolved.iter().find_map(|symbol| {
                let (_, name) = symbol.rsplit_once("::")?;
                is_standard_symbol(symbol, name).then(|| name.to_owned())
            })?
        };
        if is_retaining_boundary(&recognized) {
            Some(StandardDrop::RetainingBoundary)
        } else if is_heap_destructor(&recognized) {
            Some(StandardDrop::Heap(recognized))
        } else {
            None
        }
    }

    fn type_summary(
        &self,
        owner: &TypeIdentity,
        ty: &syn::Type,
        parameters: &BTreeMap<String, usize>,
        summaries: &BTreeMap<TypeIdentity, DropSummary>,
    ) -> DropSummary {
        let mut result = DropSummary::default();
        let mut pending = vec![ty];
        while let Some(ty) = pending.pop() {
            match ty {
                syn::Type::Reference(_) | syn::Type::Ptr(_) | syn::Type::FnPtr(_) => {}
                syn::Type::Array(array) => pending.push(&array.elem),
                syn::Type::Slice(slice) => pending.push(&slice.elem),
                syn::Type::Tuple(tuple) => pending.extend(&tuple.elems),
                syn::Type::Paren(paren) => pending.push(&paren.elem),
                syn::Type::Group(group) => pending.push(&group.elem),
                syn::Type::Path(path) => {
                    let Some(segment) = path.path.segments.last() else {
                        continue;
                    };
                    let name = segment.ident.to_string();
                    if path.qself.is_none()
                        && path.path.leading_colon.is_none()
                        && path.path.segments.len() == 1
                        && let Some(ordinal) = parameters.get(&name)
                    {
                        result.parameters.insert(*ordinal);
                        continue;
                    }
                    let arguments = match &segment.arguments {
                        syn::PathArguments::AngleBracketed(arguments) => arguments
                            .args
                            .iter()
                            .filter_map(|argument| match argument {
                                syn::GenericArgument::Type(ty) => Some(ty),
                                _ => None,
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    };
                    let project_owners = self.resolved_references(owner, path);
                    if let Some(kind) = self.standard_kind(owner, path, &project_owners) {
                        if let StandardDrop::Heap(primitive) = kind {
                            result.primitives.insert(primitive);
                        }
                        continue;
                    }
                    if project_owners.is_empty() {
                        // Unknown nominal containers remain conservative: unlike
                        // the recognized retention boundaries, they may destroy
                        // every supplied type argument, including qself and
                        // non-final path-segment arguments.
                        push_all_path_arguments(path, &mut pending);
                        continue;
                    }
                    for dependency in project_owners {
                        result.dependencies.insert(dependency.clone());
                        if let Some(summary) = summaries.get(&dependency) {
                            for ordinal in &summary.parameters {
                                if let Some(argument) = arguments.get(*ordinal) {
                                    pending.push(argument);
                                }
                            }
                        }
                    }
                    // A qualified projection has ownership-bearing input that
                    // is not a generic argument of the final nominal owner.
                    if path.qself.is_some() || path.path.segments.len() > 1 {
                        push_nonfinal_path_arguments(path, &mut pending);
                    }
                }
                _ => {}
            }
        }
        result
    }

    fn summaries(&self) -> BTreeMap<TypeIdentity, DropSummary> {
        let mut summaries = self
            .definitions
            .keys()
            .cloned()
            .map(|identity| (identity, DropSummary::default()))
            .collect::<BTreeMap<_, _>>();
        // The lattice is finite: each iteration can only add a discovered
        // nominal dependency, generic-parameter ordinal, or heap primitive.
        loop {
            let previous = summaries.clone();
            for (owner, definition) in &self.definitions {
                let mut summary = DropSummary::default();
                for alternative in &definition.alternatives {
                    let parameters = alternative
                        .generics
                        .type_params()
                        .enumerate()
                        .map(|(ordinal, parameter)| (parameter.ident.to_string(), ordinal))
                        .collect::<BTreeMap<_, _>>();
                    for field in &alternative.fields {
                        summary.merge(self.type_summary(owner, field, &parameters, &previous));
                    }
                }
                summaries.insert(owner.clone(), summary);
            }
            if previous == summaries {
                return summaries;
            }
        }
    }

    fn violations(&self) -> Vec<String> {
        let summaries = self.summaries();
        let rich = rich_drop_owners(&summaries);
        self.armed_owners.iter().filter_map(|owner| rich.get(owner).map(|primitive| format!(
            "{}::{}::{}: armed aggregate implicitly destroys {primitive} ownership; field custody must survive abandonment",
            owner.source, owner.module, owner.name
        ))).collect()
    }
}

fn rich_drop_owners(
    summaries: &BTreeMap<TypeIdentity, DropSummary>,
) -> BTreeMap<TypeIdentity, String> {
    let mut rich: BTreeMap<_, _> = summaries
        .iter()
        .filter_map(|(owner, summary)| {
            summary
                .primitives
                .first()
                .map(|primitive| (owner.clone(), primitive.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut reverse = BTreeMap::<TypeIdentity, BTreeSet<TypeIdentity>>::new();
    for (owner, summary) in summaries {
        for dependency in &summary.dependencies {
            reverse
                .entry(dependency.clone())
                .or_default()
                .insert(owner.clone());
        }
    }
    let mut frontier = rich.keys().cloned().collect::<BTreeSet<_>>();
    while !frontier.is_empty() {
        let candidates = frontier
            .iter()
            .flat_map(|dependency| reverse.get(dependency).into_iter().flatten())
            .filter(|owner| !rich.contains_key(*owner))
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut next = BTreeMap::new();
        for owner in candidates {
            if let Some(primitive) = summaries[&owner]
                .dependencies
                .iter()
                .find_map(|dependency| rich.get(dependency))
            {
                next.insert(owner, primitive.clone());
            }
        }
        frontier = next.keys().cloned().collect();
        rich.extend(next);
    }
    rich
}

enum StandardDrop {
    RetainingBoundary,
    Heap(String),
}

fn push_all_path_arguments<'a>(path: &'a syn::TypePath, pending: &mut Vec<&'a syn::Type>) {
    if let Some(qself) = &path.qself {
        pending.push(&qself.ty);
    }
    for segment in &path.path.segments {
        push_segment_arguments(segment, pending);
    }
}

fn push_nonfinal_path_arguments<'a>(path: &'a syn::TypePath, pending: &mut Vec<&'a syn::Type>) {
    if let Some(qself) = &path.qself {
        pending.push(&qself.ty);
    }
    for segment in path.path.segments.iter().rev().skip(1) {
        push_segment_arguments(segment, pending);
    }
}

fn push_segment_arguments<'a>(segment: &'a syn::PathSegment, pending: &mut Vec<&'a syn::Type>) {
    if let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments {
        pending.extend(arguments.args.iter().filter_map(|argument| match argument {
            syn::GenericArgument::Type(ty) => Some(ty),
            _ => None,
        }));
    }
}

fn is_standard_symbol(symbol: &str, name: &str) -> bool {
    let suffixes: &[&str] = match name {
        "ManuallyDrop" | "MaybeUninit" => &["std::mem", "core::mem"],
        "PhantomData" => &["std::marker", "core::marker"],
        "Arc" | "Weak" => &["std::sync", "alloc::sync"],
        "Rc" => &["std::rc", "alloc::rc"],
        "Box" => &["std::boxed", "alloc::boxed"],
        "Vec" => &["std::vec", "alloc::vec"],
        "String" => &["std::string", "alloc::string"],
        "VecDeque" | "HashMap" | "HashSet" | "BTreeMap" | "BTreeSet" => {
            &["std::collections", "alloc::collections"]
        }
        _ => &[],
    };
    suffixes
        .iter()
        .any(|module| symbol == format!("{module}::{name}"))
}

fn is_retaining_boundary(name: &str) -> bool {
    matches!(name, "ManuallyDrop" | "MaybeUninit" | "PhantomData")
}

fn is_heap_destructor(name: &str) -> bool {
    matches!(
        name,
        "Arc"
            | "Weak"
            | "Rc"
            | "Box"
            | "Vec"
            | "String"
            | "VecDeque"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
    )
}

pub(crate) fn implicit_armed_drop_violations(index: &RustSemanticIndex) -> Vec<String> {
    EvidenceSurfaceIndex::new(index).violations()
}

#[cfg(test)]
mod tests {
    use super::{DropSummary, EvidenceSurfaceIndex, TypeIdentity, rich_drop_owners};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn renamed_deep_cyclic_ownership_matches_round_based_cause_propagation() {
        let identity = |number: usize| TypeIdentity {
            source: "renamed_v81.rs".into(),
            module: "deep::renamed_v81".into(),
            name: format!("NodeV{number:03}"),
        };
        let mut summaries = BTreeMap::new();
        for number in 0..150 {
            let mut summary = DropSummary::default();
            if number == 0 {
                summary.primitives.insert("Arc".into());
            } else if number == 1 {
                summary.primitives.insert("Vec".into());
            } else {
                summary.dependencies.insert(identity(number - 1));
                if number == 2 {
                    summary.dependencies.insert(identity(0));
                }
                if number == 75 {
                    summary.dependencies.insert(identity(80));
                }
            }
            summaries.insert(identity(number), summary);
        }
        // An isolated cycle must never acquire a cause from an unrelated root.
        for (owner, target) in [(151, 152), (152, 151)] {
            summaries.insert(
                identity(owner),
                DropSummary {
                    dependencies: BTreeSet::from([identity(target)]),
                    ..DropSummary::default()
                },
            );
        }
        let mut expected: BTreeMap<_, _> = summaries
            .iter()
            .filter_map(|(owner, summary)| {
                summary
                    .primitives
                    .first()
                    .map(|cause| (owner.clone(), cause.clone()))
            })
            .collect();
        loop {
            let next: BTreeMap<_, _> = summaries
                .iter()
                .filter(|(owner, _)| !expected.contains_key(*owner))
                .filter_map(|(owner, summary)| {
                    summary
                        .dependencies
                        .iter()
                        .find_map(|dependency| expected.get(dependency))
                        .map(|cause| (owner.clone(), cause.clone()))
                })
                .collect();
            if next.is_empty() {
                break;
            }
            expected.extend(next);
        }
        let actual = rich_drop_owners(&summaries);
        assert_eq!(actual, expected);
        assert_eq!(actual.get(&identity(149)).map(String::as_str), Some("Arc"));
        assert!(!actual.contains_key(&identity(151)));
    }

    fn violations(source: &str) -> Vec<String> {
        let syntax = syn::parse_file(source).expect("implicit-drop fixture parses");
        let mut fields = EvidenceSurfaceIndex::default();
        fields.insert_source("src/renamed.rs", &syntax);
        fields.violations()
    }

    #[test]
    fn must_use_and_a_consuming_method_do_not_prove_optional_owner_finality() {
        let result = violations(
            "mod renamed { mod nested { #[must_use] struct OutputV946 { wake: std::sync::Arc<()> } impl OutputV946 { fn finish(self) { drop(self.wake); } } struct RuntimeV946 { output: Option<OutputV946> } impl RuntimeV946 { fn retire(self) { let _already_used = self.output; } } } }",
        );
        assert_eq!(result.len(), 1);
        assert!(result[0].contains("renamed::nested::OutputV946"));
    }

    #[test]
    fn renamed_implicit_aggregate_drop_cannot_hide_behind_empty_drop_or_alias() {
        for destructor in ["", "impl Drop for CustodyV941 { fn drop(&mut self) {} }"] {
            let result = violations(&format!(
                "mod deep {{ mod renamed {{ type Storage = EndpointV941; struct EndpointV941 {{ anchor: std::sync::Arc<()> }} #[must_use] struct CustodyV941 {{ endpoint: Storage }} {destructor} }} }}"
            ));
            assert_eq!(result.len(), 1);
            assert!(result[0].contains("deep::renamed::CustodyV941"));
        }
    }

    #[test]
    fn retained_generic_parameters_do_not_acquire_drop_edges() {
        let result = violations(
            "mod deep { mod renamed { struct RetainerV947<T> { inner: core::mem::ManuallyDrop<T> } type RetainerAliasV947<T> = RetainerV947<T>; #[must_use] struct OwnerV947 { direct: RetainerV947<String>, aliased: RetainerAliasV947<std::sync::Arc<()>>, } } }",
        );
        assert!(result.is_empty(), "{result:?}");
    }

    #[test]
    fn owning_generic_parameters_and_aliases_preserve_drop_edges() {
        let result = violations(
            "mod deep { mod renamed { struct OwnerBoxV948<T> { inner: Option<T> } type OwnerAliasV948<T> = OwnerBoxV948<T>; #[must_use] struct CustodyV948 { inner: OwnerAliasV948<String> } } }",
        );
        assert_eq!(result.len(), 1);
        assert!(result[0].contains("deep::renamed::CustodyV948"));
    }

    #[test]
    fn actual_manually_drop_and_borrow_boundaries_retain_heap_owners() {
        for field in [
            "Option<std::mem::ManuallyDrop<EndpointV942>>",
            "&'a EndpointV942",
        ] {
            let result = violations(&format!(
                "struct EndpointV942 {{ anchor: std::sync::Arc<()> }} #[must_use] struct CustodyV942<'a> {{ endpoint: {field} }}"
            ));
            assert!(result.is_empty(), "{field}: {result:?}");
        }
    }

    #[test]
    fn project_type_named_like_suppression_cannot_suppress_its_fields() {
        assert_eq!(violations("struct ManuallyDrop<T> { resource: std::sync::Arc<T> } #[must_use] struct RenamedV943 { fake: ManuallyDrop<()> }").len(), 1);
    }

    #[test]
    fn imported_aliases_cannot_hide_heap_or_forge_suppression() {
        for (import, expected) in [("std::sync::Arc", 1), ("std::mem::ManuallyDrop", 0)] {
            let result = violations(&format!(
                "mod deep {{ mod nested {{ use {import} as HiddenV944; #[must_use] struct OwnerV944 {{ state: HiddenV944<()> }} }} }}"
            ));
            assert_eq!(result.len(), expected, "{import}: {result:?}");
        }
    }

    #[test]
    fn qualified_standard_wrappers_ignore_shadowing_project_types() {
        let result = violations(
            "mod shadow { struct Arc<T> { harmless: core::marker::PhantomData<T> } struct ManuallyDrop<T> { destructive: std::sync::Arc<T> } } mod deep { mod renamed { #[must_use] struct RetainedV949 { state: core::mem::ManuallyDrop<std::sync::Arc<()>>, } #[must_use] struct OwnedV949 { state: std::sync::Arc<()> } } }",
        );
        assert_eq!(result.len(), 1, "{result:?}");
        assert!(result[0].contains("deep::renamed::OwnedV949"));
    }

    #[test]
    fn unresolved_qualified_retention_spelling_cannot_suppress_ownership() {
        let result =
            violations("#[must_use] struct OwnerV950 { state: other::ManuallyDrop<String> }");
        assert_eq!(result.len(), 1, "{result:?}");
    }

    #[test]
    fn project_std_module_cannot_impersonate_a_retention_boundary() {
        let result = violations(
            "mod std { pub mod mem { pub struct ManuallyDrop<T> { owned: T } } }
             #[must_use] struct OwnerV951 { state: std::mem::ManuallyDrop<String> }",
        );
        assert_eq!(result.len(), 1, "{result:?}");
    }

    #[test]
    fn aliased_deep_external_namespace_impostors_cannot_retain_by_suffix() {
        for source in [
            "mod std { pub mod mem { pub struct ManuallyDrop<T> { value: T } } } use std::mem::ManuallyDrop as Held; #[must_use] struct Owner { value: Held<String> }",
            "mod foreign { pub mod std { pub mod mem { pub struct ManuallyDrop<T> { value: T } } } } use foreign::std::mem::ManuallyDrop as Held; #[must_use] struct Owner { value: Held<String> }",
            "mod deep { pub mod core { pub mod fake { pub struct ManuallyDrop<T> { value: T } } } #[must_use] struct Owner { value: core::fake::ManuallyDrop<String> } }",
        ] {
            let result = violations(source);
            assert_eq!(result.len(), 1, "{source}: {result:?}");
        }
        assert!(violations("mod std {} #[must_use] struct Owner { value: ::std::mem::ManuallyDrop<::std::string::String> }").is_empty());
    }

    #[test]
    fn ambiguous_imported_retention_alias_remains_conservative() {
        let result = violations(
            "mod other { pub struct RetainerV952<T> { owned: T } }
             #[cfg(unix)] use std::mem::ManuallyDrop as HiddenV952;
             #[cfg(windows)] use other::RetainerV952 as HiddenV952;
             #[must_use] struct OwnerV952 { state: HiddenV952<String> }",
        );
        assert_eq!(result.len(), 1, "{result:?}");
    }

    #[test]
    fn qself_and_nonfinal_generic_arguments_remain_owned_when_unresolved() {
        for field in [
            "<EnvelopeV953<String> as TraitV953>::Assoc",
            "EnvelopeV953<String>::Assoc",
        ] {
            let result = violations(&format!(
                "#[must_use] struct OwnerV953 {{ state: {field} }}"
            ));
            assert_eq!(result.len(), 1, "{field}: {result:?}");
        }
    }

    #[test]
    fn sibling_type_name_cannot_hide_a_qualified_library_destructor() {
        assert_eq!(violations("mod unrelated { struct Arc; } mod deep { #[must_use] struct OwnerV945 { actual: std::sync::Arc<()> } }").len(), 1);
    }
}
