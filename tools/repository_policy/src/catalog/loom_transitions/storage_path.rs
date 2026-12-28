//! Finite declaration-backed storage paths; not a trait or primitive approval.
use super::{CanonicalOwnerIdentity, FunctionRecord, OwnerFieldDefinition, TransitionOwners};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
enum StorageType {
    Nominal(CanonicalOwnerIdentity, Vec<StorageType>),
    Parameter {
        declaration: CanonicalOwnerIdentity,
        ordinal: usize,
    },
}

impl StorageType {
    fn context(&self) -> String {
        match self {
            Self::Nominal(identity, arguments) => format!(
                "{identity:?}<{:?}>",
                arguments.iter().map(Self::context).collect::<Vec<_>>()
            ),
            Self::Parameter {
                declaration,
                ordinal,
            } => format!("parameter({declaration:?},{ordinal})"),
        }
    }
}

/// Match only canonical nominal identities; a generic parameter is bound once
/// and every repeated occurrence must resolve to the same complete shape.
fn unify_storage_types(
    pattern: &StorageType,
    actual: &StorageType,
    bindings: &mut BTreeMap<(CanonicalOwnerIdentity, usize), StorageType>,
) -> Option<()> {
    let mut pending = vec![(pattern, actual)];
    while let Some((pattern, actual)) = pending.pop() {
        match (pattern, actual) {
            (
                StorageType::Parameter {
                    declaration,
                    ordinal,
                },
                actual,
            ) => {
                let key = (declaration.clone(), *ordinal);
                if let Some(existing) = bindings.get(&key) {
                    if existing != actual {
                        return None;
                    }
                } else {
                    bindings.insert(key, actual.clone());
                }
            }
            (
                StorageType::Nominal(expected, expected_arguments),
                StorageType::Nominal(actual, actual_arguments),
            ) if expected == actual && expected_arguments.len() == actual_arguments.len() => {
                pending.extend(expected_arguments.iter().zip(actual_arguments));
            }
            _ => return None,
        }
    }
    Some(())
}

pub(super) struct ResolvedStoragePath {
    pub context: String,
    pub attributes: Vec<syn::Attribute>,
}

pub(super) struct StoragePaths<'a> {
    owners: &'a TransitionOwners,
    definitions: BTreeMap<&'a CanonicalOwnerIdentity, Vec<&'a OwnerFieldDefinition>>,
}

impl<'a> StoragePaths<'a> {
    pub fn new(owners: &'a TransitionOwners) -> Self {
        let mut definitions = BTreeMap::<_, Vec<_>>::new();
        for definition in &owners.fields {
            definitions
                .entry(&definition.identity)
                .or_default()
                .push(definition);
        }
        Self {
            owners,
            definitions,
        }
    }

    fn definition(&self, identity: &CanonicalOwnerIdentity) -> Option<&'a OwnerFieldDefinition> {
        match self.definitions.get(identity)?.as_slice() {
            [definition] if !crate::attributes_require_test(&definition.attributes) => {
                Some(definition)
            }
            _ => None,
        }
    }

    pub fn resolve(
        &self,
        function: &FunctionRecord,
        declaration: &CanonicalOwnerIdentity,
        path: &str,
    ) -> Option<ResolvedStoragePath> {
        let root = self.definition(declaration)?;
        let root_parameters = parameters(&root.generics)?;
        if !function.has_universal_inherent_owner(root_parameters.len()) {
            return None;
        }
        let domain =
            crate::function_logic::loom_condition_requirements(&function.context_attributes)?;
        let arguments = root_parameters
            .iter()
            .enumerate()
            .map(|(ordinal, _)| StorageType::Parameter {
                declaration: declaration.clone(),
                ordinal,
            })
            .collect();
        let mut current = StorageType::Nominal(declaration.clone(), arguments);
        let mut visited = BTreeSet::new();
        let mut declarations = Vec::new();
        let mut attributes = Vec::new();
        let mut storage_owner = declaration.clone();
        for field in path.split('.') {
            let StorageType::Nominal(identity, arguments) = &current else {
                return None;
            };
            if !visited.insert((identity.clone(), current.context())) {
                return None;
            }
            let definition = self.definition(identity)?;
            if !super::attributes_implied(&domain, &definition.attributes) {
                return None;
            }
            let names = parameters(&definition.generics)?;
            if names.len() != arguments.len() {
                return None;
            }
            let mut substitutions = BTreeMap::new();
            for (ordinal, actual) in arguments.iter().enumerate() {
                let parameter = StorageType::Parameter {
                    declaration: identity.clone(),
                    ordinal,
                };
                unify_storage_types(&parameter, actual, &mut substitutions)?;
            }
            let environment = names
                .into_iter()
                .enumerate()
                .map(|(ordinal, name)| {
                    substitutions
                        .remove(&(identity.clone(), ordinal))
                        .map(|value| (name, value))
                })
                .collect::<Option<BTreeMap<_, _>>>()?;
            let [field_definition] = definition.field_alternatives.get(field)?.as_slice() else {
                return None;
            };
            if !super::attributes_implied(&domain, &field_definition.attrs) {
                return None;
            }
            let next = self.resolve_type(&field_definition.ty, identity, &environment, &domain)?;
            declarations.push(format!(
                "{};{:?};instantiation={}",
                definition.declaration,
                definition
                    .attributes
                    .iter()
                    .map(|attribute| attribute.to_token_stream().to_string())
                    .collect::<Vec<_>>(),
                current.context()
            ));
            attributes.extend(definition.attributes.iter().cloned());
            attributes.extend(field_definition.attrs.iter().cloned());
            storage_owner = identity.clone();
            current = next;
        }
        Some(ResolvedStoragePath {
            context: format!(
                "declaration={declaration:?};storage={storage_owner:?};path={path};terminal={};declarations={declarations:?}",
                current.context()
            ),
            attributes,
        })
    }

    fn resolve_type(
        &self,
        ty: &syn::Type,
        declaration: &CanonicalOwnerIdentity,
        environment: &BTreeMap<String, StorageType>,
        domain: &BTreeMap<String, bool>,
    ) -> Option<StorageType> {
        match ty {
            syn::Type::Reference(reference) => {
                return self.resolve_type(&reference.elem, declaration, environment, domain);
            }
            syn::Type::Paren(inner) => {
                return self.resolve_type(&inner.elem, declaration, environment, domain);
            }
            syn::Type::Group(inner) => {
                return self.resolve_type(&inner.elem, declaration, environment, domain);
            }
            _ => {}
        }
        let syn::Type::Path(path) = ty else {
            return None;
        };
        if path.qself.is_some() || path.path.leading_colon.is_some() {
            return None;
        }
        if let Some(name) = path.path.get_ident()
            && let Some(value) = environment.get(&name.to_string())
        {
            return Some(value.clone());
        }
        let last = path.path.segments.last()?;
        if path
            .path
            .segments
            .iter()
            .take(path.path.segments.len() - 1)
            .any(|segment| !matches!(segment.arguments, syn::PathArguments::None))
        {
            return None;
        }
        let identity = self.owners.bindings.resolve_type(
            declaration,
            &path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>(),
        )?;
        let definition = self.definition(&identity)?;
        if !super::attributes_implied(domain, &definition.attributes) {
            return None;
        }
        let arguments = match &last.arguments {
            syn::PathArguments::None => Vec::new(),
            syn::PathArguments::AngleBracketed(arguments) => arguments
                .args
                .iter()
                .filter(|argument| !matches!(argument, syn::GenericArgument::Lifetime(_)))
                .map(|argument| match argument {
                    syn::GenericArgument::Type(ty) => {
                        self.resolve_type(ty, declaration, environment, domain)
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?,
            syn::PathArguments::Parenthesized(_) => return None,
        };
        if arguments.len() != parameters(&definition.generics)?.len() {
            return None;
        }
        Some(StorageType::Nominal(identity, arguments))
    }
}

fn parameters(generics: &syn::Generics) -> Option<Vec<String>> {
    generics
        .params
        .iter()
        .filter(|parameter| !matches!(parameter, syn::GenericParam::Lifetime(_)))
        .map(|parameter| match parameter {
            syn::GenericParam::Type(parameter) => Some(parameter.ident.to_string()),
            _ => None,
        })
        .collect()
}

pub(super) fn receiver_path(expression: &syn::Expr) -> Option<Vec<String>> {
    match expression {
        syn::Expr::Path(path) if path.path.is_ident("self") => Some(Vec::new()),
        syn::Expr::Field(field) => {
            let syn::Member::Named(name) = &field.member else {
                return None;
            };
            let mut path = receiver_path(&field.base)?;
            path.push(name.to_string());
            Some(path)
        }
        syn::Expr::Paren(inner) => receiver_path(&inner.expr),
        syn::Expr::Group(inner) => receiver_path(&inner.expr),
        _ => None,
    }
}

#[cfg(test)]
mod substitution_tests {
    use super::{CanonicalOwnerIdentity, StorageType, unify_storage_types};
    use crate::inventory::{CargoSourceDomain, CargoTargetIdentity};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    fn owner(module: &str, name: &str) -> CanonicalOwnerIdentity {
        CanonicalOwnerIdentity {
            target: CargoTargetIdentity {
                package: "fixture".into(),
                name: "fixture".into(),
                kinds: BTreeSet::from(["lib".into()]),
                required_features: BTreeSet::new(),
                source: PathBuf::from("fixture.rs"),
                source_domain: CargoSourceDomain::Runtime,
                resolved_dependencies: BTreeSet::new(),
            },
            module: vec![module.into()],
            name: name.into(),
        }
    }

    #[test]
    fn exact_nested_substitution_rejects_decoys_and_conflicting_repeated_parameters() {
        let generic = owner("renamed", "CoreV91");
        let wrapper = owner("deep", "CellV92");
        let genuine = owner("real", "WordV93");
        let decoy = owner("other", "WordV93");
        let variable = StorageType::Parameter {
            declaration: generic.clone(),
            ordinal: 0,
        };
        let nominal = |owner| StorageType::Nominal(owner, Vec::new());
        let pattern = StorageType::Nominal(wrapper.clone(), vec![variable.clone(), variable]);
        let actual = StorageType::Nominal(
            wrapper.clone(),
            vec![nominal(genuine.clone()), nominal(genuine.clone())],
        );
        let mut bindings = BTreeMap::new();
        assert!(unify_storage_types(&pattern, &actual, &mut bindings).is_some());
        assert_eq!(
            bindings.get(&(generic.clone(), 0)),
            Some(&nominal(genuine.clone()))
        );
        let wrong = StorageType::Nominal(wrapper.clone(), vec![nominal(genuine), nominal(decoy)]);
        assert!(unify_storage_types(&pattern, &wrong, &mut BTreeMap::new()).is_none());
        assert!(
            unify_storage_types(
                &pattern,
                &StorageType::Nominal(owner("other", "CellV92"), Vec::new()),
                &mut BTreeMap::new()
            )
            .is_none()
        );
        assert!(
            unify_storage_types(
                &pattern,
                &StorageType::Nominal(wrapper, Vec::new()),
                &mut BTreeMap::new()
            )
            .is_none()
        );
    }
}
