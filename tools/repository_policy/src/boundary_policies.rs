mod administrative_rmw;
use crate::function_logic::{TargetMask, cfg_target_domain};
use crate::rust_semantics::{
    ScopeDepth, attrs_are_test_context, expression_attributes, token_identifiers,
};
use crate::semantic_ownership::{
    CanonicalPathBindings, ScopedProductionItem, scoped_production_items,
};
use crate::{RepositorySemanticIndex, RustSemanticIndex};
pub use administrative_rmw::{
    production_global_administrative_rmw_sites, shared_administrative_rmw_violations,
};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

pub(super) fn production_sources(
    index: &RustSemanticIndex,
) -> impl Iterator<Item = &crate::RustSource> {
    index
        .sources()
        .iter()
        .filter(|source| source.is_production())
}

#[must_use]
pub fn v1_api_boundary_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut catalog_owners = BTreeSet::new();
    for source in production_sources(index) {
        catalog_owners.extend(lifecycle_boundary_names(source.syntax()));
    }
    let mut violations = Vec::new();
    if catalog_owners.is_empty() {
        violations.push("V1 API boundary catalog is empty".to_string());
    }
    let definitions = production_type_definitions(index);
    for owner in &catalog_owners {
        if !owner.ends_with("V1") {
            violations.push(format!(
                "ownership-bearing boundary `{owner}` is not explicitly versioned"
            ));
        }
        let count = definitions.get(owner).map_or(0, Vec::len);
        if count != 1 {
            violations.push(format!(
                "V1 API boundary `{owner}` must have exactly one production definition, found {count}"
            ));
        }
        if let Some(legacy) = owner.strip_suffix("V1")
            && let Some(owner_sources) = definitions.get(owner)
            && owner_sources.iter().any(|source| {
                definitions
                    .get(legacy)
                    .is_some_and(|legacy_sources| legacy_sources.contains(source))
            })
        {
            violations.push(format!(
                "V1 owner module still exposes its legacy boundary `{legacy}`"
            ));
        }
    }
    violations.extend(socket_policy_namespace_violations(index));
    violations
}

fn lifecycle_boundary_names(syntax: &syn::File) -> BTreeSet<String> {
    #[derive(Default)]
    struct Collector(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Collector {
        fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
            let Some(macro_name) = invocation.path.segments.last() else {
                return;
            };
            if matches!(
                macro_name.ident.to_string().as_str(),
                "lifecycle" | "primitive_lifecycle" | "lifecycle_family"
            ) {
                let arguments = split_top_level_arguments(invocation.tokens.clone());
                if let Some(owner) = arguments.get(1).and_then(single_identifier) {
                    self.0.insert(owner);
                }
                if macro_name.ident == "lifecycle_family"
                    && let Some(group) = arguments.get(2).and_then(single_group)
                {
                    self.0
                        .extend(group.stream().into_iter().filter_map(|token| match token {
                            proc_macro2::TokenTree::Ident(identifier) => {
                                Some(identifier.to_string())
                            }
                            _ => None,
                        }));
                }
            }
            syn::visit::visit_macro(self, invocation);
        }
    }
    let mut collector = Collector::default();
    collector.visit_file(syntax);
    collector.0
}

fn split_top_level_arguments(tokens: proc_macro2::TokenStream) -> Vec<proc_macro2::TokenStream> {
    let mut arguments = vec![proc_macro2::TokenStream::new()];
    for token in tokens {
        if matches!(&token, proc_macro2::TokenTree::Punct(punctuation) if punctuation.as_char() == ',')
        {
            arguments.push(proc_macro2::TokenStream::new());
        } else {
            arguments
                .last_mut()
                .expect("argument exists")
                .extend([token]);
        }
    }
    arguments
}

fn single_identifier(tokens: &proc_macro2::TokenStream) -> Option<String> {
    let mut tokens = tokens.clone().into_iter();
    let proc_macro2::TokenTree::Ident(identifier) = tokens.next()? else {
        return None;
    };
    tokens.next().is_none().then(|| identifier.to_string())
}

fn single_group(tokens: &proc_macro2::TokenStream) -> Option<proc_macro2::Group> {
    let mut tokens = tokens.clone().into_iter();
    let proc_macro2::TokenTree::Group(group) = tokens.next()? else {
        return None;
    };
    tokens.next().is_none().then_some(group)
}

fn production_type_definitions(index: &RustSemanticIndex) -> BTreeMap<String, Vec<String>> {
    struct Collector {
        source: String,
        definitions: BTreeMap<String, Vec<String>>,
    }
    impl Visit<'_> for Collector {
        fn visit_item_struct(&mut self, item: &syn::ItemStruct) {
            if attrs_are_test_context(&item.attrs) {
                return;
            }
            self.definitions
                .entry(item.ident.to_string())
                .or_default()
                .push(self.source.clone());
            syn::visit::visit_item_struct(self, item);
        }
        fn visit_item_enum(&mut self, item: &syn::ItemEnum) {
            if attrs_are_test_context(&item.attrs) {
                return;
            }
            self.definitions
                .entry(item.ident.to_string())
                .or_default()
                .push(self.source.clone());
            syn::visit::visit_item_enum(self, item);
        }
        fn visit_item_type(&mut self, item: &syn::ItemType) {
            if attrs_are_test_context(&item.attrs) {
                return;
            }
            self.definitions
                .entry(item.ident.to_string())
                .or_default()
                .push(self.source.clone());
            syn::visit::visit_item_type(self, item);
        }
        fn visit_item_trait(&mut self, item: &syn::ItemTrait) {
            if attrs_are_test_context(&item.attrs) {
                return;
            }
            self.definitions
                .entry(item.ident.to_string())
                .or_default()
                .push(self.source.clone());
            syn::visit::visit_item_trait(self, item);
        }
    }
    let mut definitions = BTreeMap::new();
    for source in production_sources(index) {
        let mut collector = Collector {
            source: source.relative().to_string_lossy().into_owned(),
            definitions: BTreeMap::new(),
        };
        collector.visit_file(source.syntax());
        for (owner, sources) in collector.definitions {
            definitions
                .entry(owner)
                .or_insert_with(Vec::new)
                .extend(sources);
        }
    }
    definitions
}

fn socket_policy_namespace_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut namespace_roots = Vec::new();
    for source in production_sources(index) {
        let public_modules = source
            .syntax()
            .items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Mod(module)
                    if matches!(module.vis, syn::Visibility::Public(_))
                        && module.content.is_none() =>
                {
                    Some(module.ident.to_string())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if public_modules.iter().any(|module| module == "v1") {
            namespace_roots.push((source, public_modules));
        }
    }
    let mut violations = Vec::new();
    if namespace_roots.len() != 1 {
        violations.push(format!(
            "exactly one production crate root must expose the frozen v1 module, found {}",
            namespace_roots.len()
        ));
    } else {
        let (source, public_modules) = &namespace_roots[0];
        if public_modules.as_slice() != ["v1"] {
            violations.push(format!(
                "{} exposes parallel public modules: {public_modules:?}",
                source.relative().display()
            ));
        }
        if source.syntax().items.iter().any(
            |item| matches!(item, syn::Item::Use(import) if matches!(import.vis, syn::Visibility::Public(_))),
        ) {
            violations.push(format!(
                "{} retains a parallel public re-export surface",
                source.relative().display()
            ));
        }
    }
    for source in production_sources(index) {
        let mut visitor = SocketPolicyPathVisitor::default();
        visitor.visit_file(source.syntax());
        violations.extend(visitor.bypasses.into_iter().map(|path| {
            format!(
                "{} bypasses the frozen socket-policy V1 namespace with {path}",
                source.relative().display()
            )
        }));
    }
    violations
}

#[derive(Default)]
struct SocketPolicyPathVisitor {
    bypasses: Vec<String>,
}
impl Visit<'_> for SocketPolicyPathVisitor {
    fn visit_item_use(&mut self, import: &syn::ItemUse) {
        fn segments(mut tree: &syn::UseTree) -> Vec<String> {
            let mut output = Vec::new();
            loop {
                match tree {
                    syn::UseTree::Path(path) => {
                        output.push(path.ident.to_string());
                        tree = &path.tree;
                    }
                    syn::UseTree::Name(name) => {
                        output.push(name.ident.to_string());
                        break;
                    }
                    syn::UseTree::Rename(rename) => {
                        output.push(rename.ident.to_string());
                        break;
                    }
                    syn::UseTree::Group(_) | syn::UseTree::Glob(_) => break,
                }
            }
            output
        }
        let path = segments(&import.tree);
        if path
            .first()
            .is_some_and(|segment| segment == "pkthere_socket_policy")
            && path.get(1).is_none_or(|segment| segment != "v1")
        {
            self.bypasses.push(path.join("::"));
        }
        syn::visit::visit_item_use(self, import);
    }

    fn visit_path(&mut self, path: &syn::Path) {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        if segments
            .first()
            .is_some_and(|segment| segment == "pkthere_socket_policy")
            && segments.get(1).is_none_or(|segment| segment != "v1")
        {
            self.bypasses.push(segments.join("::"));
        }
        syn::visit::visit_path(self, path);
    }
}

#[must_use]
pub fn output_sink_violations(index: &RustSemanticIndex) -> Vec<String> {
    let items = scoped_production_items(index);
    let paths = CanonicalPathBindings::new(index);
    let mut violations = BTreeSet::new();
    let backend_protocol = exact_marked_trait(
        &items,
        &paths,
        "pkthere-output-protocol|backend",
        &mut violations,
    );
    let deferred_protocol = exact_marked_trait(
        &items,
        &paths,
        "pkthere-output-protocol|deferred-router",
        &mut violations,
    );
    let diagnostic_frame =
        exact_marked_type(&items, &paths, "pkthere-output-sink|frame", &mut violations);
    let type_definitions = exact_type_definitions(&items, &mut violations);
    let physical_owners = backend_protocol
        .as_ref()
        .map_or_else(BTreeSet::new, |protocol| {
            physical_backend_identities(
                &items,
                &paths,
                &type_definitions,
                protocol,
                &mut violations,
            )
        });
    let mut violations = items
        .iter()
        .flat_map(|item| {
            output_sink_item_violations(
                item,
                &paths,
                backend_protocol.as_deref(),
                deferred_protocol.as_deref(),
                diagnostic_frame.as_deref(),
                &physical_owners,
            )
        })
        .chain(violations)
        .collect::<BTreeSet<_>>();
    if physical_owners.len() != 1 {
        violations.insert(format!(
            "exactly one physical diagnostic sink backend is required, found {physical_owners:?}"
        ));
    }
    violations.into_iter().collect()
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DiagnosticBackendIdentity {
    target: String,
    owner: String,
}

type ExactTypeDefinitions = BTreeMap<(String, String), Vec<TargetMask>>;

fn exact_marked_trait(
    items: &[ScopedProductionItem<'_>],
    paths: &CanonicalPathBindings,
    marker: &str,
    violations: &mut BTreeSet<String>,
) -> Option<String> {
    let mut declarations = Vec::new();
    for scoped in items {
        let marker_count = exact_doc_marker_count(item_attributes(scoped.item), marker);
        if marker_count == 0 {
            continue;
        }
        if marker_count != 1 {
            violations.insert(format!(
                "{marker}: one definition has {marker_count} duplicate markers"
            ));
            continue;
        }
        let syn::Item::Trait(item) = scoped.item else {
            violations.insert(format!(
                "{marker}: protocol marker is attached to a non-trait item"
            ));
            continue;
        };
        if !scoped.local_scope.is_empty() {
            violations.insert(format!(
                "{marker}: protocol marker is not permitted on a callable-local trait"
            ));
            continue;
        }
        let path: syn::Path = item.ident.clone().into();
        match paths.resolve(&scoped.source, &scoped.module, &path) {
            Ok(symbols) if symbols.len() == 1 => {
                declarations.push((
                    symbols.into_iter().next().expect("one protocol symbol"),
                    scoped.domain.possible,
                ));
            }
            Ok(symbols) => {
                violations.insert(format!(
                    "{marker}: marked trait resolved to {} definitions",
                    symbols.len()
                ));
            }
            Err(error) => {
                violations.insert(format!("{marker}: {error}"));
            }
        }
    }
    for (position, (symbol, domain)) in declarations.iter().enumerate() {
        if declarations[position + 1..]
            .iter()
            .any(|(other, other_domain)| symbol == other && domain.overlaps(*other_domain))
        {
            violations.insert(format!(
                "{marker}: overlapping definitions resolve to the same exact protocol {symbol}"
            ));
        }
    }
    let symbols = declarations
        .into_iter()
        .map(|(symbol, _)| symbol)
        .collect::<BTreeSet<_>>();
    if symbols.len() != 1 {
        violations.insert(format!(
            "{marker}: exactly one exact production protocol declaration is required, found {symbols:?}"
        ));
        return None;
    }
    symbols.into_iter().next()
}

fn exact_marked_type(
    items: &[ScopedProductionItem<'_>],
    paths: &CanonicalPathBindings,
    marker: &str,
    violations: &mut BTreeSet<String>,
) -> Option<String> {
    let mut declarations = Vec::new();
    for scoped in items {
        let marker_count = exact_doc_marker_count(item_attributes(scoped.item), marker);
        if marker_count == 0 {
            continue;
        }
        if marker_count != 1 {
            violations.insert(format!(
                "{marker}: one definition has {marker_count} duplicate markers"
            ));
            continue;
        }
        let syn::Item::Struct(item) = scoped.item else {
            violations.insert(format!(
                "{marker}: frame marker is attached to a non-struct item"
            ));
            continue;
        };
        if !scoped.local_scope.is_empty() {
            violations.insert(format!(
                "{marker}: frame marker is not permitted on a callable-local type"
            ));
            continue;
        }
        let path: syn::Path = item.ident.clone().into();
        match paths.resolve(&scoped.source, &scoped.module, &path) {
            Ok(symbols) if symbols.len() == 1 => declarations.push((
                symbols.into_iter().next().expect("one frame symbol"),
                scoped.domain.possible,
            )),
            Ok(symbols) => {
                violations.insert(format!(
                    "{marker}: marked frame resolved to {} definitions",
                    symbols.len()
                ));
            }
            Err(error) => {
                violations.insert(format!("{marker}: {error}"));
            }
        }
    }
    for (position, (symbol, domain)) in declarations.iter().enumerate() {
        if declarations[position + 1..]
            .iter()
            .any(|(other, other_domain)| symbol == other && domain.overlaps(*other_domain))
        {
            violations.insert(format!(
                "{marker}: overlapping definitions resolve to the same exact frame {symbol}"
            ));
        }
    }
    let symbols = declarations
        .into_iter()
        .map(|(symbol, _)| symbol)
        .collect::<BTreeSet<_>>();
    if symbols.len() != 1 {
        violations.insert(format!(
            "{marker}: exactly one exact production frame declaration is required, found {symbols:?}"
        ));
        return None;
    }
    symbols.into_iter().next()
}

fn physical_backend_identities(
    items: &[ScopedProductionItem<'_>],
    paths: &CanonicalPathBindings,
    type_definitions: &ExactTypeDefinitions,
    backend_protocol: &str,
    violations: &mut BTreeSet<String>,
) -> BTreeSet<DiagnosticBackendIdentity> {
    let mut implemented = BTreeSet::new();
    let mut reviewed = BTreeSet::new();
    let mut implemented_rows = Vec::new();
    let mut reviewed_rows = Vec::new();
    for scoped in items {
        let marker_count = exact_doc_marker_count(
            item_attributes(scoped.item),
            "pkthere-output-sink|physical-backend",
        );
        if marker_count > 0 && !matches!(scoped.item, syn::Item::Impl(_)) {
            violations.insert(
                "physical backend marker is attached to a non-implementation item".to_owned(),
            );
            continue;
        }
        if marker_count > 1 {
            violations.insert(format!(
                "physical backend implementation has {marker_count} duplicate markers"
            ));
            continue;
        }
        let syn::Item::Impl(item) = scoped.item else {
            continue;
        };
        let is_backend = impl_matches_protocol(scoped, item, paths, backend_protocol, 0);
        let marked = marker_count == 1;
        if !is_backend && !marked {
            continue;
        }
        if !scoped.local_scope.is_empty() {
            violations.insert(format!(
                "{}::{}: physical backend implementation must have a module type identity",
                scoped.target, scoped.local_scope
            ));
            continue;
        }
        let Some(identity) =
            exact_backend_identity(scoped, item.self_ty.as_ref(), paths, type_definitions)
        else {
            violations.insert(format!(
                "{}::{}: diagnostic backend owner is unresolved or ambiguous",
                scoped.target, scoped.module
            ));
            continue;
        };
        if is_backend {
            implemented.insert(identity.clone());
            implemented_rows.push((identity.clone(), scoped.domain.possible));
        }
        if marked {
            if !is_backend {
                violations.insert(format!(
                    "{}::{}: physical backend marker does not implement the exact backend protocol",
                    scoped.target, scoped.module
                ));
            }
            reviewed.insert(identity.clone());
            reviewed_rows.push((identity, scoped.domain.possible));
        }
    }
    reject_overlapping_backend_rows("implemented", &implemented_rows, violations);
    reject_overlapping_backend_rows("reviewed", &reviewed_rows, violations);
    if implemented != reviewed {
        violations.insert(format!(
            "physical diagnostic backend implementations and reviewed identities differ: implemented={implemented:?}, reviewed={reviewed:?}"
        ));
    }
    reviewed
}

fn reject_overlapping_backend_rows(
    kind: &str,
    rows: &[(DiagnosticBackendIdentity, TargetMask)],
    violations: &mut BTreeSet<String>,
) {
    for (position, (identity, domain)) in rows.iter().enumerate() {
        if rows[position + 1..]
            .iter()
            .any(|(other, other_domain)| identity == other && domain.overlaps(*other_domain))
        {
            violations.insert(format!(
                "overlapping {kind} physical backend definitions share exact identity {identity:?}"
            ));
        }
    }
}

fn exact_backend_identity(
    scoped: &ScopedProductionItem<'_>,
    owner: &syn::Type,
    paths: &CanonicalPathBindings,
    type_definitions: &ExactTypeDefinitions,
) -> Option<DiagnosticBackendIdentity> {
    let identity = DiagnosticBackendIdentity {
        target: scoped.target.clone(),
        owner: exact_backend_owner_symbol(scoped, owner, paths)?,
    };
    type_definitions
        .contains_key(&(identity.target.clone(), identity.owner.clone()))
        .then_some(identity)
}

fn exact_type_definitions(
    items: &[ScopedProductionItem<'_>],
    violations: &mut BTreeSet<String>,
) -> ExactTypeDefinitions {
    let mut definitions = ExactTypeDefinitions::new();
    for scoped in items {
        if !scoped.local_scope.is_empty() {
            continue;
        }
        let name = match scoped.item {
            syn::Item::Struct(item) => &item.ident,
            syn::Item::Enum(item) => &item.ident,
            syn::Item::Union(item) => &item.ident,
            _ => continue,
        };
        definitions
            .entry((scoped.target.clone(), format!("{}::{name}", scoped.module)))
            .or_default()
            .push(scoped.domain.possible);
    }
    reject_overlapping_type_definitions(&definitions, violations);
    definitions
}

fn reject_overlapping_type_definitions(
    definitions: &ExactTypeDefinitions,
    violations: &mut BTreeSet<String>,
) {
    for (identity, domains) in definitions {
        for (position, domain) in domains.iter().enumerate() {
            if domains[position + 1..]
                .iter()
                .any(|other| domain.overlaps(*other))
            {
                violations.insert(format!(
                    "overlapping physical type definitions share exact identity {identity:?}"
                ));
            }
        }
    }
}

fn output_sink_item_violations(
    scoped: &ScopedProductionItem<'_>,
    paths: &CanonicalPathBindings,
    backend_protocol: Option<&str>,
    deferred_protocol: Option<&str>,
    diagnostic_frame: Option<&str>,
    physical_owners: &BTreeSet<DiagnosticBackendIdentity>,
) -> Vec<String> {
    let source = format!(
        "{}::{}::{}",
        scoped.target, scoped.module, scoped.local_scope
    );
    match scoped.item {
        syn::Item::Fn(function) => {
            let mut audit = OutputSinkAudit::new(&source, false, false);
            audit.visit_function(&function.sig, &function.block);
            audit.violations
        }
        syn::Item::Impl(implementation) => {
            let reviewed_owner = exact_backend_owner_symbol(scoped, &implementation.self_ty, paths)
                .is_some_and(|owner| {
                    physical_owners.contains(&DiagnosticBackendIdentity {
                        target: scoped.target.clone(),
                        owner,
                    })
                });
            let router_shape = deferred_protocol
                .and_then(|protocol| {
                    exact_protocol_type_argument(scoped, implementation, paths, protocol)
                })
                .map(|argument| {
                    backend_protocol.zip(diagnostic_frame).map_or_else(
                        || Err("exact backend protocol or frame identity is unavailable".to_owned()),
                        |(backend, frame)| {
                            if argument != frame {
                                return Err("deferred router argument is not the exact diagnostic frame".to_owned());
                            }
                            boxed_exact_backend_trait(
                                scoped,
                                &implementation.self_ty,
                                paths,
                                backend,
                            )
                        },
                    )
                });
            let reviewed_router = router_shape.as_ref().is_some_and(Result::is_ok);
            let mut audit = OutputSinkAudit::new(&source, reviewed_owner, reviewed_router);
            if let Some(Err(error)) = router_shape {
                audit.violations.push(format!(
                    "{source}: deferred diagnostic router is unresolved: {error}"
                ));
            }
            for method in implementation.items.iter().filter_map(|item| match item {
                syn::ImplItem::Fn(method)
                    if !attrs_are_test_context(&method.attrs)
                        && scoped
                            .domain
                            .intersect(cfg_target_domain(&method.attrs))
                            .possible
                            .overlaps(TargetMask::all()) =>
                {
                    Some(method)
                }
                _ => None,
            }) {
                audit.visit_function(&method.sig, &method.block);
            }
            audit.violations
        }
        syn::Item::Trait(item) => {
            let mut audit = OutputSinkAudit::new(&source, false, false);
            for method in item.items.iter().filter_map(|item| match item {
                syn::TraitItem::Fn(method)
                    if method.default.is_some()
                        && !attrs_are_test_context(&method.attrs)
                        && scoped
                            .domain
                            .intersect(cfg_target_domain(&method.attrs))
                            .possible
                            .overlaps(TargetMask::all()) =>
                {
                    Some(method)
                }
                _ => None,
            }) {
                audit.visit_function(
                    &method.sig,
                    method.default.as_ref().expect("filtered default method"),
                );
            }
            audit.violations
        }
        _ => Vec::new(),
    }
}

fn impl_matches_protocol(
    scoped: &ScopedProductionItem<'_>,
    implementation: &syn::ItemImpl,
    paths: &CanonicalPathBindings,
    protocol: &str,
    expected_type_arguments: usize,
) -> bool {
    implementation.trait_.as_ref().is_some_and(|(path, _)| {
        let mut nominal = path.clone();
        let Some(last) = nominal.segments.last_mut() else {
            return false;
        };
        let arguments = std::mem::replace(&mut last.arguments, syn::PathArguments::None);
        let argument_count = match arguments {
            syn::PathArguments::None => 0,
            syn::PathArguments::AngleBracketed(arguments)
                if arguments
                    .args
                    .iter()
                    .all(|argument| matches!(argument, syn::GenericArgument::Type(_))) =>
            {
                arguments.args.len()
            }
            syn::PathArguments::AngleBracketed(_) | syn::PathArguments::Parenthesized(_) => {
                return false;
            }
        };
        if argument_count != expected_type_arguments {
            return false;
        }
        paths
            .resolve(&scoped.source, &scoped.module, &nominal)
            .is_ok_and(|symbols| symbols == BTreeSet::from([protocol.to_owned()]))
    })
}

fn exact_protocol_type_argument(
    scoped: &ScopedProductionItem<'_>,
    implementation: &syn::ItemImpl,
    paths: &CanonicalPathBindings,
    protocol: &str,
) -> Option<String> {
    let (trait_path, _) = implementation.trait_.as_ref()?;
    let mut nominal_trait = trait_path.clone();
    let trait_arguments = std::mem::replace(
        &mut nominal_trait.segments.last_mut()?.arguments,
        syn::PathArguments::None,
    );
    if paths
        .resolve(&scoped.source, &scoped.module, &nominal_trait)
        .ok()?
        != BTreeSet::from([protocol.to_owned()])
    {
        return None;
    }
    let syn::PathArguments::AngleBracketed(arguments) = trait_arguments else {
        return None;
    };
    let mut arguments = arguments.args.iter();
    let syn::GenericArgument::Type(syn::Type::Path(frame)) = arguments.next()? else {
        return None;
    };
    if arguments.next().is_some() || frame.qself.is_some() {
        return None;
    }
    let mut nominal_frame = frame.path.clone();
    let frame_arguments = std::mem::replace(
        &mut nominal_frame.segments.last_mut()?.arguments,
        syn::PathArguments::None,
    );
    let syn::PathArguments::AngleBracketed(frame_arguments) = frame_arguments else {
        return None;
    };
    if frame_arguments.args.len() != 1
        || !matches!(
            frame_arguments.args.first(),
            Some(syn::GenericArgument::Lifetime(_))
        )
    {
        return None;
    }
    let symbols = paths
        .resolve(&scoped.source, &scoped.module, &nominal_frame)
        .ok()?;
    (symbols.len() == 1).then(|| symbols.into_iter().next().expect("one frame symbol"))
}

fn exact_backend_owner_symbol(
    scoped: &ScopedProductionItem<'_>,
    owner: &syn::Type,
    paths: &CanonicalPathBindings,
) -> Option<String> {
    let syn::Type::Path(owner) = owner else {
        return None;
    };
    if owner.qself.is_some()
        || owner
            .path
            .segments
            .iter()
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
    {
        return None;
    }
    let symbols = paths
        .resolve(&scoped.source, &scoped.module, &owner.path)
        .ok()?;
    (symbols.len() == 1).then(|| symbols.into_iter().next().expect("one owner symbol"))
}

fn boxed_exact_backend_trait(
    scoped: &ScopedProductionItem<'_>,
    owner: &syn::Type,
    paths: &CanonicalPathBindings,
    backend_protocol: &str,
) -> Result<(), String> {
    let syn::Type::Path(boxed) = owner else {
        return Err("sink owner is not a path type".to_owned());
    };
    let mut nominal = boxed.path.clone();
    let Some(last) = nominal.segments.last_mut() else {
        return Err("sink owner path is empty".to_owned());
    };
    let arguments = std::mem::replace(&mut last.arguments, syn::PathArguments::None);
    if !paths
        .resolve(&scoped.source, &scoped.module, &nominal)
        .is_ok_and(|symbols| symbols == BTreeSet::from(["std::boxed::Box".to_owned()]))
    {
        return Err("sink owner is not exact std::boxed::Box".to_owned());
    }
    let syn::PathArguments::AngleBracketed(arguments) = arguments else {
        return Err("sink owner has no angle-bracketed argument".to_owned());
    };
    let mut arguments = arguments.args.iter();
    let Some(syn::GenericArgument::Type(syn::Type::TraitObject(object))) = arguments.next() else {
        return Err("sink owner argument is not a trait object".to_owned());
    };
    if arguments.next().is_some() {
        return Err("sink owner has more than one generic argument".to_owned());
    }
    let mut bounds = object.bounds.iter();
    let Some(syn::TypeParamBound::Trait(bound)) = bounds.next() else {
        return Err("sink trait object does not begin with one trait bound".to_owned());
    };
    if bounds.next().is_some() {
        return Err("sink trait object has additional bounds".to_owned());
    }
    paths
        .resolve(&scoped.source, &scoped.module, &bound.path)
        .map_err(str::to_owned)
        .and_then(|symbols| {
            (symbols == BTreeSet::from([backend_protocol.to_owned()]))
                .then_some(())
                .ok_or_else(|| {
                    "sink trait object does not resolve to exact backend protocol".to_owned()
                })
        })
}

fn exact_doc_marker_count(attrs: &[syn::Attribute], expected: &str) -> usize {
    attrs
        .iter()
        .filter(|attribute| {
            if !attribute.path().is_ident("doc") {
                return false;
            }
            let syn::Meta::NameValue(value) = &attribute.meta else {
                return false;
            };
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(value),
                ..
            }) = &value.value
            else {
                return false;
            };
            value.value() == expected
        })
        .count()
}

fn item_attributes(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(item) => &item.attrs,
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::ExternCrate(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::ForeignMod(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        syn::Item::Macro(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Static(item) => &item.attrs,
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Trait(item) => &item.attrs,
        syn::Item::TraitAlias(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        syn::Item::Use(item) => &item.attrs,
        _ => &[],
    }
}

struct OutputSinkAudit {
    source: String,
    function: String,
    reviewed_owner: bool,
    reviewed_router: bool,
    test_depth: ScopeDepth,
    violations: Vec<String>,
}
impl OutputSinkAudit {
    fn new(source: &str, reviewed_owner: bool, reviewed_router: bool) -> Self {
        Self {
            source: source.to_owned(),
            function: String::new(),
            reviewed_owner,
            reviewed_router,
            test_depth: ScopeDepth::default(),
            violations: Vec::new(),
        }
    }

    fn visit_function(&mut self, signature: &syn::Signature, block: &syn::Block) {
        let previous = std::mem::replace(&mut self.function, signature.ident.to_string());
        self.visit_block(block);
        self.function = previous;
    }
    fn reject(&mut self, operation: &str) {
        if self.reviewed_owner {
            return;
        }
        if !(self.reviewed_router && operation == "sink-owner method") {
            self.violations.push(format!(
                "{}::{} performs direct {operation}",
                self.source, self.function
            ));
        }
    }
}
impl<'ast> Visit<'ast> for OutputSinkAudit {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        // A standalone syntax audit may start at a file/module. Once inside a
        // function, nested definitions belong to separate canonical items.
        if self.function.is_empty() {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.visit_function(&function.sig, &function.block);
    }

    fn visit_expr(&mut self, expression: &'ast syn::Expr) {
        let entered = self
            .test_depth
            .enter_test(expression_attributes(expression));
        if self.test_depth.get() == 0 {
            syn::visit::visit_expr(self, expression);
        }
        self.test_depth.leave_test(entered);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && path.path.segments.last().is_some_and(|segment| {
                matches!(
                    segment.ident.to_string().as_str(),
                    "stdout" | "stderr" | "emit_stdout" | "emit_stderr"
                )
            })
        {
            self.reject("output-sink call");
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if matches!(
            call.method.to_string().as_str(),
            "emit_stdout" | "emit_stderr"
        ) {
            self.reject("sink-owner method");
        }
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        if item.path.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "print"
                    | "println"
                    | "eprint"
                    | "eprintln"
                    | "dbg"
                    | "log_debug"
                    | "log_info"
                    | "log_warn"
                    | "log_error"
            )
        }) {
            self.reject("output macro");
        }
        syn::visit::visit_macro(self, item);
    }
}

#[must_use]
pub fn raw_reference_escape_violations(index: &RustSemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    for source in production_sources(index) {
        let mut audit = RawReferenceEscapeAudit::default();
        audit.visit_file(source.syntax());
        violations.extend(audit.dereferenced.into_iter().map(|binding| {
            format!(
                "{} derives and dereferences raw binding {binding} from a safe reference",
                source.relative().display()
            )
        }));
    }
    violations
}

#[derive(Default)]
struct RawReferenceEscapeAudit {
    from_ref_locals: BTreeSet<String>,
    dereferenced: Vec<String>,
}
impl Visit<'_> for RawReferenceEscapeAudit {
    fn visit_item_mod(&mut self, module: &syn::ItemMod) {
        if !attrs_are_test_context(&module.attrs) {
            syn::visit::visit_item_mod(self, module);
        }
    }
    fn visit_local(&mut self, local: &syn::Local) {
        if let (syn::Pat::Ident(binding), Some(initializer)) = (&local.pat, &local.init)
            && is_from_ref_call(&initializer.expr)
        {
            self.from_ref_locals.insert(binding.ident.to_string());
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_unary(&mut self, unary: &syn::ExprUnary) {
        if matches!(unary.op, syn::UnOp::Deref(_))
            && let syn::Expr::Path(path) = unary.expr.as_ref()
            && let Some(identifier) = path.path.get_ident()
            && self.from_ref_locals.contains(&identifier.to_string())
        {
            self.dereferenced.push(identifier.to_string());
        }
        syn::visit::visit_expr_unary(self, unary);
    }
}
fn is_from_ref_call(expression: &syn::Expr) -> bool {
    let syn::Expr::Call(call) = expression else {
        return false;
    };
    let syn::Expr::Path(path) = call.func.as_ref() else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "from_ref")
}

#[must_use]
pub fn retired_runtime_mechanism_violations(repository: &RepositorySemanticIndex) -> Vec<String> {
    let mut violations = Vec::new();
    for source in production_sources(repository.rust()) {
        let mut visitor = RetiredMechanismVisitor::default();
        visitor.visit_file(source.syntax());
        let mut polling = CorrectnessPollingVisitor::default();
        polling.visit_file(source.syntax());
        visitor.violations.extend(
            polling
                .violations
                .into_iter()
                .map(|line| format!("correctness polling/heartbeat loop at line {line}")),
        );
        violations.extend(visitor.violations.into_iter().map(|mechanism| {
            format!(
                "{} contains retired {mechanism}",
                source.relative().display()
            )
        }));
    }
    violations.extend(
        production_global_administrative_rmw_sites(repository.rust())
            .into_iter()
            .map(|site| format!("production global administrative RMW: {site}")),
    );
    for candidate in repository.candidate().entries() {
        if candidate
            .relative()
            .file_name()
            .is_some_and(|name| name == "Cargo.toml")
            && let Some(text) = candidate.utf8_text()
            && let Ok(manifest) = toml::from_str::<toml::Value>(text)
        {
            violations.extend(runtime_crossbeam_dependencies(&manifest).into_iter().map(
                |dependency| format!("{} declares {dependency}", candidate.relative().display()),
            ));
        }
    }
    violations
}

#[derive(Default)]
struct RetiredMechanismVisitor {
    violations: Vec<String>,
}
impl Visit<'_> for RetiredMechanismVisitor {
    fn visit_item_use(&mut self, item: &syn::ItemUse) {
        let identifiers = token_identifiers(item.to_token_stream());
        self.violations
            .extend(identifiers.into_iter().filter(|identifier| {
                matches!(identifier.as_str(), "crossbeam_channel" | "crossbeam_queue")
            }));
        syn::visit::visit_item_use(self, item);
    }
    fn visit_path(&mut self, path: &syn::Path) {
        self.violations.extend(
            path.segments
                .iter()
                .filter(|segment| {
                    matches!(
                        segment.ident.to_string().as_str(),
                        "crossbeam_channel" | "crossbeam_queue" | "ArcSwap"
                    )
                })
                .map(|segment| segment.ident.to_string()),
        );
        syn::visit::visit_path(self, path);
    }
}

#[derive(Default)]
struct CorrectnessPollingVisitor {
    violations: Vec<usize>,
}

impl CorrectnessPollingVisitor {
    fn inspect(&mut self, signature: &syn::Signature, block: &syn::Block) {
        let shared_parameters = signature
            .inputs
            .iter()
            .filter_map(|input| {
                let syn::FnArg::Typed(argument) = input else {
                    return None;
                };
                let syn::Pat::Ident(binding) = argument.pat.as_ref() else {
                    return None;
                };
                matches!(argument.ty.as_ref(), syn::Type::Reference(_))
                    .then(|| binding.ident.to_string())
            })
            .collect::<BTreeSet<_>>();

        struct LoopAudit<'parameters> {
            shared_parameters: &'parameters BTreeSet<String>,
            samples: BTreeSet<String>,
            compares_sample: bool,
            repeats: bool,
            mutates_shared_state: bool,
        }
        impl Visit<'_> for LoopAudit<'_> {
            fn visit_local(&mut self, local: &syn::Local) {
                if let Some(initializer) = &local.init
                    && let syn::Expr::MethodCall(call) = initializer.expr.as_ref()
                    && matches!(call.receiver.as_ref(), syn::Expr::Path(path)
                        if path.path.segments.last().is_some_and(|segment|
                            self.shared_parameters.contains(&segment.ident.to_string())))
                    && let syn::Pat::Ident(binding) = &local.pat
                {
                    self.samples.insert(binding.ident.to_string());
                }
                syn::visit::visit_local(self, local);
            }

            fn visit_expr_method_call(&mut self, call: &syn::ExprMethodCall) {
                let receiver_is_shared = matches!(call.receiver.as_ref(), syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|segment|
                        self.shared_parameters.contains(&segment.ident.to_string())));
                self.mutates_shared_state |= receiver_is_shared
                    && (call.method.to_string().starts_with("compare_")
                        || call.method.to_string().starts_with("fetch_")
                        || matches!(call.method.to_string().as_str(), "store" | "swap"));
                syn::visit::visit_expr_method_call(self, call);
            }

            fn visit_expr_binary(&mut self, binary: &syn::ExprBinary) {
                if matches!(binary.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                    let identifiers = token_identifiers(binary.to_token_stream());
                    self.compares_sample |=
                        identifiers.iter().any(|name| self.samples.contains(name));
                }
                syn::visit::visit_expr_binary(self, binary);
            }

            fn visit_expr_break(&mut self, expression: &syn::ExprBreak) {
                self.repeats = true;
                syn::visit::visit_expr_break(self, expression);
            }

            fn visit_expr_continue(&mut self, expression: &syn::ExprContinue) {
                self.repeats = true;
                syn::visit::visit_expr_continue(self, expression);
            }
        }

        struct Loops<'owner, 'parameters> {
            owner: &'owner mut CorrectnessPollingVisitor,
            shared_parameters: &'parameters BTreeSet<String>,
        }
        impl Visit<'_> for Loops<'_, '_> {
            fn visit_expr_loop(&mut self, expression: &syn::ExprLoop) {
                let mut audit = LoopAudit {
                    shared_parameters: self.shared_parameters,
                    samples: BTreeSet::new(),
                    compares_sample: false,
                    repeats: false,
                    mutates_shared_state: false,
                };
                audit.visit_block(&expression.body);
                if !audit.samples.is_empty()
                    && audit.compares_sample
                    && audit.repeats
                    && !audit.mutates_shared_state
                {
                    self.owner
                        .violations
                        .push(expression.loop_token.span.start().line);
                }
                syn::visit::visit_expr_loop(self, expression);
            }

            fn visit_expr_while(&mut self, expression: &syn::ExprWhile) {
                let mut audit = LoopAudit {
                    shared_parameters: self.shared_parameters,
                    samples: BTreeSet::new(),
                    compares_sample: false,
                    repeats: false,
                    mutates_shared_state: false,
                };
                audit.visit_block(&expression.body);
                audit.visit_expr(&expression.cond);
                if !audit.samples.is_empty()
                    && audit.compares_sample
                    && audit.repeats
                    && !audit.mutates_shared_state
                {
                    self.owner
                        .violations
                        .push(expression.while_token.span.start().line);
                }
                syn::visit::visit_expr_while(self, expression);
            }
        }
        let mut loops = Loops {
            owner: self,
            shared_parameters: &shared_parameters,
        };
        loops.visit_block(block);
    }
}

impl Visit<'_> for CorrectnessPollingVisitor {
    fn visit_item_fn(&mut self, function: &syn::ItemFn) {
        self.inspect(&function.sig, &function.block);
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &syn::ImplItemFn) {
        self.inspect(&function.sig, &function.block);
        syn::visit::visit_impl_item_fn(self, function);
    }
}

fn runtime_crossbeam_dependencies(manifest: &toml::Value) -> Vec<String> {
    let mut violations = Vec::new();
    let mut pending = vec![(manifest, Vec::<String>::new())];
    while let Some((value, path)) = pending.pop() {
        let Some(table) = value.as_table() else {
            continue;
        };
        for (key, nested) in table {
            let mut nested_path = path.clone();
            nested_path.push(key.clone());
            if key == "dependencies" {
                if let Some(dependencies) = nested.as_table() {
                    violations.extend(
                        dependencies
                            .keys()
                            .filter(|dependency| {
                                matches!(
                                    dependency.as_str(),
                                    "crossbeam-channel" | "crossbeam-queue"
                                )
                            })
                            .map(|dependency| format!("{}::{dependency}", nested_path.join("."))),
                    );
                }
            } else if key != "dev-dependencies" {
                pending.push((nested, nested_path));
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::{
        CorrectnessPollingVisitor, DiagnosticBackendIdentity, ExactTypeDefinitions,
        OutputSinkAudit, RawReferenceEscapeAudit, RetiredMechanismVisitor, SocketPolicyPathVisitor,
        exact_doc_marker_count, lifecycle_boundary_names,
        production_global_administrative_rmw_sites, reject_overlapping_backend_rows,
        reject_overlapping_type_definitions,
    };
    use crate::function_logic::TargetMask;
    use crate::load_repository;
    use std::path::Path;
    use syn::visit::Visit;

    #[test]
    fn output_protocol_markers_require_doc_identity_and_overlaps_do_not_collapse() {
        let syntax: syn::File = syn::parse_quote! {
            #[must_use = "pkthere-output-protocol|backend"]
            trait Impostor {}
            #[doc = "pkthere-output-protocol|backend"]
            trait Reviewed {}
        };
        let impostor = match &syntax.items[0] {
            syn::Item::Trait(item) => item,
            _ => panic!("trait fixture"),
        };
        let reviewed = match &syntax.items[1] {
            syn::Item::Trait(item) => item,
            _ => panic!("trait fixture"),
        };
        assert_eq!(
            exact_doc_marker_count(&impostor.attrs, "pkthere-output-protocol|backend"),
            0
        );
        assert_eq!(
            exact_doc_marker_count(&reviewed.attrs, "pkthere-output-protocol|backend"),
            1
        );

        let identity = DiagnosticBackendIdentity {
            target: "target-v91".to_owned(),
            owner: "target-v91::deep::BackendV73".to_owned(),
        };
        let rows = [
            (identity.clone(), TargetMask::all()),
            (identity, TargetMask::all()),
        ];
        let mut violations = std::collections::BTreeSet::new();
        reject_overlapping_backend_rows("reviewed", &rows, &mut violations);
        assert_eq!(violations.len(), 1);

        let owner = (
            "target-v91".to_owned(),
            "target-v91::deep::OwnerV42".to_owned(),
        );
        let overlapping = ExactTypeDefinitions::from([(
            owner.clone(),
            vec![TargetMask::all(), TargetMask::all()],
        )]);
        let mut violations = std::collections::BTreeSet::new();
        reject_overlapping_type_definitions(&overlapping, &mut violations);
        assert_eq!(violations.len(), 1);

        let disjoint = ExactTypeDefinitions::from([(
            owner,
            vec![TargetMask::from_bits(1), TargetMask::from_bits(2)],
        )]);
        let mut violations = std::collections::BTreeSet::new();
        reject_overlapping_type_definitions(&disjoint, &mut violations);
        assert!(violations.is_empty());
    }

    #[test]
    fn renamed_deep_boundaries_cannot_escape_structural_queries() {
        let syntax = syn::parse_file(
            r#"
            fn renamed_output() { eprintln!("x"); }
            fn renamed_escape<T>(value: &T) {
                let renamed = std::ptr::from_ref(value);
                unsafe { let _ = &*renamed; }
            }
            use crossbeam_channel as renamed_channel;
            use pkthere_socket_policy::RenamedSocketPermitV9;
            fn catalog() {
                lifecycle!(identity, RenamedLifecycleOwnerV9, primitive, sealed);
            }
            fn renamed_poll(shared: &RenamedHeartbeatV91) {
                let mut prior = shared.observe();
                loop {
                    let current = shared.observe();
                    if current == prior { continue; }
                    prior = current;
                    consume(prior);
                }
            }
            fn renamed_transaction(shared: &RenamedAtomicV92) {
                loop {
                    let current = shared.load();
                    if current == 7 { break; }
                    if shared.compare_acqrel(current, 7).is_err() { continue; }
                }
            }
            "#,
        )
        .expect("parse renamed deep boundary fixture");
        let mut sink = OutputSinkAudit::new("deep/renamed.rs", false, false);
        sink.visit_file(&syntax);
        assert_eq!(sink.violations.len(), 1);
        let mut raw = RawReferenceEscapeAudit::default();
        raw.visit_file(&syntax);
        assert_eq!(raw.dereferenced, ["renamed"]);
        assert_eq!(
            lifecycle_boundary_names(&syntax),
            ["RenamedLifecycleOwnerV9".to_string()]
                .into_iter()
                .collect()
        );
        let mut namespace = SocketPolicyPathVisitor::default();
        namespace.visit_file(&syntax);
        assert_eq!(
            namespace.bypasses,
            ["pkthere_socket_policy::RenamedSocketPermitV9"]
        );
        let mut retired = RetiredMechanismVisitor::default();
        retired.visit_file(&syntax);
        assert!(
            retired
                .violations
                .iter()
                .any(|value| value == "crossbeam_channel")
        );
        let mut polling = CorrectnessPollingVisitor::default();
        polling.visit_file(&syntax);
        assert_eq!(polling.violations.len(), 1);
    }

    #[test]
    fn standalone_sink_visit_scans_roots_but_does_not_absorb_nested_functions() {
        let syntax = syn::parse_file(
            "fn outer() { fn hidden() { eprintln!(\"x\"); } } fn sibling() { println!(\"y\"); }",
        )
        .unwrap();
        let mut audit = OutputSinkAudit::new("renamed/deep.rs", false, false);
        audit.visit_file(&syntax);
        assert_eq!(audit.violations.len(), 1);
        assert!(audit.violations[0].contains("sibling"));
        let syn::Item::Fn(outer) = &syntax.items[0] else {
            panic!("outer function")
        };
        let syn::Stmt::Item(syn::Item::Fn(hidden)) = &outer.block.stmts[0] else {
            panic!("nested function")
        };
        audit.visit_function(&hidden.sig, &hidden.block);
        assert_eq!(audit.violations.len(), 2);
        assert!(audit.violations[1].contains("hidden"));
    }

    #[test]
    fn production_global_administrative_rmw_is_exactly_zero() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let repository = load_repository(&root)
            .unwrap_or_else(|violations| panic!("repository inventory: {violations:?}"));
        let inventory = production_global_administrative_rmw_sites(repository.rust());
        eprintln!(
            "global-administrative-rmw-inventory:\n{}",
            inventory.join("\n")
        );
        assert!(
            inventory.is_empty(),
            "production global administrative RMW inventory was not empty:\n{}",
            inventory.join("\n"),
        );
    }
}
