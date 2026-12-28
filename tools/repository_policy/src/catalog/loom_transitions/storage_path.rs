//! Finite declaration-backed storage paths; not a trait or primitive approval.
use super::{CanonicalOwnerIdentity, FunctionRecord, OwnerFieldDefinition, TransitionOwners};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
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
            let environment = names.into_iter().zip(arguments.iter().cloned()).collect();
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
