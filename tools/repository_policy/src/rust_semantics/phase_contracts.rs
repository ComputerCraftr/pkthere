use quote::ToTokens;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PhaseReceiverKind {
    Consuming,
    Mutable,
    Shared,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PhaseContractMethod {
    pub source: String,
    pub owner: String,
    pub method: String,
    pub receiver: PhaseReceiverKind,
    pub visibility: String,
    pub has_callable_parameter: bool,
    pub owner_has_drop: bool,
}

pub fn phase_contract_methods(source: &str, syntax: &syn::File) -> Vec<PhaseContractMethod> {
    let drop_owners = syntax
        .items
        .iter()
        .filter_map(|item| {
            let syn::Item::Impl(implementation) = item else {
                return None;
            };
            implementation
                .trait_
                .as_ref()
                .and_then(|(path, _)| path.segments.last())
                .filter(|segment| segment.ident == "Drop")
                .and_then(|_| super::type_name(&implementation.self_ty))
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut methods = Vec::new();
    for item in &syntax.items {
        let syn::Item::Impl(implementation) = item else {
            continue;
        };
        if super::attrs_are_test_context(&implementation.attrs) || implementation.trait_.is_some() {
            continue;
        }
        let Some(owner) = super::type_name(&implementation.self_ty) else {
            continue;
        };
        for item in &implementation.items {
            let syn::ImplItem::Fn(function) = item else {
                continue;
            };
            if super::attrs_are_test_context(&function.attrs) {
                continue;
            }
            let Some(receiver) = function.sig.receiver() else {
                continue;
            };
            let receiver = phase_receiver_kind(receiver);
            let has_callable_parameter = function.sig.inputs.iter().any(|input| match input {
                syn::FnArg::Receiver(_) => false,
                syn::FnArg::Typed(argument) => {
                    let identifiers = super::type_identifiers(&argument.ty);
                    identifiers
                        .iter()
                        .any(|identifier| matches!(identifier.as_str(), "Fn" | "FnMut" | "FnOnce"))
                        || matches!(&*argument.ty, syn::Type::FnPtr(_))
                }
            });
            methods.push(PhaseContractMethod {
                source: source.to_owned(),
                owner: owner.clone(),
                method: function.sig.ident.to_string(),
                receiver,
                visibility: function.vis.to_token_stream().to_string(),
                has_callable_parameter,
                owner_has_drop: drop_owners.contains(&owner),
            });
        }
    }
    methods.sort();
    methods
}

pub(crate) fn phase_receiver_kind(receiver: &syn::Receiver) -> PhaseReceiverKind {
    match &receiver.kind {
        syn::ReceiverKind::Value => PhaseReceiverKind::Consuming,
        syn::ReceiverKind::Reference(_, _, Some(_)) => PhaseReceiverKind::Mutable,
        syn::ReceiverKind::Reference(_, _, None) => PhaseReceiverKind::Shared,
        syn::ReceiverKind::Typed(_, ty) => typed_receiver_kind(ty),
        _ => panic!("unsupported method receiver syntax in phase-contract inventory"),
    }
}

fn typed_receiver_kind(ty: &syn::Type) -> PhaseReceiverKind {
    let mut current = ty;
    loop {
        match current {
            syn::Type::Reference(reference) if reference.mutability.is_some() => {
                return PhaseReceiverKind::Mutable;
            }
            syn::Type::Reference(_) => return PhaseReceiverKind::Shared,
            syn::Type::Group(group) => current = &group.elem,
            syn::Type::Paren(paren) => current = &paren.elem,
            _ => return PhaseReceiverKind::Consuming,
        }
    }
}
