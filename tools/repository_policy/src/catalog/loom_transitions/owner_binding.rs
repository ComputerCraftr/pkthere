//! Exact declaration-owner binding through the canonical module import graph.
use super::{ProductionReachabilityIndex, TransitionOwners};
use crate::function_logic::{
    FunctionRecord, ModuleImports, canonical_source_contexts, expand_imported_symbols,
    module_imports_in_modules, qualified_function_name, rooted_symbol,
};
use crate::inventory::{
    CanonicalOwnerIdentity, CargoTargetIdentity, OwnerFieldDefinition, RustModuleContext,
    RustSemanticIndex,
};
use std::collections::{BTreeMap, BTreeSet};

type OwnerNames = BTreeMap<String, BTreeSet<CanonicalOwnerIdentity>>;

pub(super) struct OwnerBindings {
    pub(super) roots: BTreeSet<String>,
    pub(super) imports: ModuleImports,
    pub(super) names: OwnerNames,
    pub(super) targets: BTreeMap<CargoTargetIdentity, String>,
}

impl OwnerBindings {
    pub(super) fn resolve_type(
        &self,
        declaration: &CanonicalOwnerIdentity,
        path: &[String],
    ) -> Option<CanonicalOwnerIdentity> {
        let root = self.targets.get(&declaration.target)?;
        let module = std::iter::once(root.as_str())
            .chain(declaration.module.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("::");
        let expanded = expand_imported_symbols(
            rooted_symbol(&self.roots, &module, path),
            &self.roots,
            &self.imports,
        );
        if expanded.ambiguous {
            return None;
        }
        let candidates = expanded
            .symbols
            .iter()
            .filter_map(|symbol| self.names.get(symbol))
            .flatten()
            .filter(|identity| identity.target == declaration.target)
            .cloned()
            .collect::<BTreeSet<_>>();
        (candidates.len() == 1)
            .then(|| candidates.into_iter().next())
            .flatten()
    }
}

impl TransitionOwners {
    pub(in crate::catalog) fn from_index(
        index: &RustSemanticIndex,
        reachability: &ProductionReachabilityIndex,
    ) -> Self {
        let contexts = canonical_source_contexts(index);
        let roots = contexts.iter().map(|scope| scope.target.clone()).collect();
        let targets = contexts
            .iter()
            .map(|scope| (scope.context.target.clone(), scope.target.clone()))
            .collect();
        let names = owner_names(index.owner_fields(), &targets);
        let imports = module_imports_in_modules(
            &contexts
                .iter()
                .map(|scope| (scope.module.clone(), scope.source.syntax()))
                .collect::<Vec<_>>(),
            true,
        );
        let callables = reachability
            .functions
            .iter()
            .map(|function| {
                let identity = qualified_function_name(function);
                let owners = reachability
                    .declaration_contexts
                    .get(&identity)
                    .into_iter()
                    .flatten()
                    .flat_map(|context| {
                        bind_function_owners(function, context, &roots, &imports, &names)
                    })
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                (identity, owners)
            })
            .collect();
        Self {
            fields: index.owner_fields().to_vec(),
            callables,
            bindings: OwnerBindings {
                roots,
                imports,
                names,
                targets,
            },
        }
    }
}

pub(super) fn owner_names(
    fields: &[OwnerFieldDefinition],
    targets: &BTreeMap<CargoTargetIdentity, String>,
) -> OwnerNames {
    let mut names = OwnerNames::new();
    for definition in fields {
        let Some(root) = targets.get(&definition.identity.target) else {
            continue;
        };
        let name = std::iter::once(root.as_str())
            .chain(definition.identity.module.iter().map(String::as_str))
            .chain(std::iter::once(definition.identity.name.as_str()))
            .collect::<Vec<_>>()
            .join("::");
        names
            .entry(name)
            .or_default()
            .insert(definition.identity.clone());
    }
    names
}

pub(super) fn bind_function_owners(
    function: &FunctionRecord,
    context: &RustModuleContext,
    roots: &BTreeSet<String>,
    imports: &ModuleImports,
    names: &OwnerNames,
) -> Vec<CanonicalOwnerIdentity> {
    let Some(path) = function.nominal_owner_path() else {
        return Vec::new();
    };
    let expanded =
        expand_imported_symbols(rooted_symbol(roots, &function.module, path), roots, imports);
    if expanded.ambiguous {
        return Vec::new();
    }
    let candidates = expanded
        .symbols
        .iter()
        .filter_map(|symbol| names.get(symbol))
        .flatten()
        .filter(|identity| identity.target == context.target)
        .cloned()
        .collect::<BTreeSet<_>>();
    if candidates.len() == 1 {
        candidates.into_iter().collect()
    } else {
        Vec::new()
    }
}
