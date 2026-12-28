use crate::lifecycle_policy::semantic_classifications;
use lifecycle_surface_fixed_drop_analysis::{DropCallsV1, owner_has_consuming_drop_suppression};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

mod lifecycle_surface_drop_cascade {
    use super::{BTreeMap, BTreeSet, Visit, semantic_classifications};
    use crate::attributes_require_test;
    use crate::rust_semantics::{nested_items, type_name};

    fn production_drop_owner_seeds(sources: &[(String, syn::File)]) -> BTreeSet<(String, String)> {
        sources
            .iter()
            .flat_map(|(source, syntax)| {
                nested_items(syntax).into_iter().filter_map(move |item| {
                    let syn::Item::Impl(implementation) = item else {
                        return None;
                    };
                    if attributes_require_test(&implementation.attrs) {
                        return None;
                    }
                    implementation
                        .trait_
                        .as_ref()
                        .is_some_and(|(path, _)| {
                            path.segments
                                .last()
                                .is_some_and(|segment| segment.ident == "Drop")
                        })
                        .then(|| type_name(&implementation.self_ty))
                        .flatten()
                        .map(|owner| (source.clone(), owner))
                })
            })
            .collect()
    }

    pub fn transitive_implicit_drop_cascade_violations(
        sources: &[(String, syn::File)],
        owners: &BTreeMap<(&str, &str), BTreeSet<&str>>,
    ) -> Vec<String> {
        struct OwnedType<'syntax> {
            fields: Vec<&'syntax syn::Type>,
            generic_owners: BTreeSet<String>,
            abandonment_sensitive: bool,
        }

        fn owned_types(syntax: &syn::File) -> BTreeMap<String, OwnedType<'_>> {
            fn generic_owners(generics: &syn::Generics) -> BTreeSet<String> {
                generics
                    .params
                    .iter()
                    .filter_map(|parameter| match parameter {
                        syn::GenericParam::Type(parameter) => Some(parameter.ident.to_string()),
                        syn::GenericParam::Lifetime(_) | syn::GenericParam::Const(_) => None,
                    })
                    .collect()
            }

            fn abandonment_sensitive(item: &syn::Item) -> bool {
                semantic_classifications(item).iter().any(|classification| {
                    matches!(
                        classification.as_str(),
                        "consuming-transaction"
                            | "lifecycle-finality-owner"
                            | "manual-resource-owner"
                            | "packet-finality-owner"
                    )
                })
            }

            nested_items(syntax)
                .into_iter()
                .filter_map(|item| match item {
                    syn::Item::Struct(owner) => Some((
                        owner.ident.to_string(),
                        OwnedType {
                            fields: owner.fields.iter().map(|field| &field.ty).collect(),
                            generic_owners: generic_owners(&owner.generics),
                            abandonment_sensitive: abandonment_sensitive(item),
                        },
                    )),
                    syn::Item::Enum(owner) => Some((
                        owner.ident.to_string(),
                        OwnedType {
                            fields: owner
                                .variants
                                .iter()
                                .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                                .collect(),
                            generic_owners: generic_owners(&owner.generics),
                            abandonment_sensitive: abandonment_sensitive(item),
                        },
                    )),
                    _ => None,
                })
                .collect()
        }

        fn field_dependencies(field: &syn::Type) -> BTreeSet<String> {
            #[derive(Default)]
            struct OwnedFieldDependencies {
                identifiers: BTreeSet<String>,
            }

            impl<'ast> Visit<'ast> for OwnedFieldDependencies {
                fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
                    if path.path.segments.iter().any(|segment| {
                        matches!(
                            segment.ident.to_string().as_str(),
                            "ManuallyDrop"
                                | "MaybeUninit"
                                | "PhantomData"
                                | "RecoveryPhysicalPayloadV1"
                        )
                    }) {
                        // These wrappers deliberately suppress the contained
                        // value's implicit destructor. RecoveryPhysicalPayloadV1
                        // is additionally required by the exact Drop-owner map
                        // above to perform only fixed evidence publication while
                        // retaining its ManuallyDrop payload. Do not walk a
                        // suppressed generic argument as though ordinary field
                        // Drop could reach it.
                        return;
                    }
                    syn::visit::visit_type_path(self, path);
                }

                fn visit_type_reference(&mut self, _reference: &'ast syn::TypeReference) {}

                fn visit_type_ptr(&mut self, _pointer: &'ast syn::TypePtr) {}

                fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
                    let identifier = segment.ident.to_string();
                    if matches!(
                        identifier.as_str(),
                        "ManuallyDrop" | "MaybeUninit" | "PhantomData"
                    ) {
                        return;
                    }
                    self.identifiers.insert(identifier);
                    syn::visit::visit_path_segment(self, segment);
                }
            }

            let mut dependencies = OwnedFieldDependencies::default();
            dependencies.visit_type(field);
            dependencies.identifiers
        }

        fn field_reaches_destructor(
            field: &syn::Type,
            generic_owners: &BTreeSet<String>,
            destructor_bearing: &BTreeSet<String>,
            local_types: &BTreeSet<String>,
        ) -> bool {
            let mut pending = vec![field];
            while let Some(current) = pending.pop() {
                match current {
                    syn::Type::Reference(_) | syn::Type::Ptr(_) => {}
                    syn::Type::Array(array) => pending.push(&array.elem),
                    syn::Type::Slice(slice) => pending.push(&slice.elem),
                    syn::Type::Tuple(tuple) => pending.extend(tuple.elems.iter()),
                    syn::Type::Paren(paren) => pending.push(&paren.elem),
                    syn::Type::Group(group) => pending.push(&group.elem),
                    syn::Type::Path(path) => {
                        let Some(segment) = path.path.segments.last() else {
                            continue;
                        };
                        let owner = segment.ident.to_string();
                        if matches!(
                            owner.as_str(),
                            "ManuallyDrop" | "MaybeUninit" | "PhantomData"
                        ) {
                            continue;
                        }
                        if generic_owners.contains(&owner) || destructor_bearing.contains(&owner) {
                            return true;
                        }
                        // Every local type participates in this same fixed-point
                        // analysis. If it is not destructor-bearing, its generic
                        // arguments are structurally retained or otherwise inert;
                        // flattening those arguments would create false implicit
                        // cascades through ManuallyDrop-backed transaction cores.
                        if local_types.contains(&owner) {
                            continue;
                        }
                        match &segment.arguments {
                            syn::PathArguments::AngleBracketed(arguments) => {
                                pending.extend(arguments.args.iter().filter_map(|argument| {
                                    let syn::GenericArgument::Type(ty) = argument else {
                                        return None;
                                    };
                                    Some(ty)
                                }));
                            }
                            syn::PathArguments::Parenthesized(arguments) => {
                                pending.extend(arguments.inputs.iter().map(|input| &input.ty));
                                if let syn::ReturnType::Type(_, output) = &arguments.output {
                                    pending.push(output);
                                }
                            }
                            syn::PathArguments::None => {}
                        }
                    }
                    // Unknown opaque/trait/macro types are conservatively treated
                    // as destructor-bearing ownership surfaces.
                    _ => return true,
                }
            }
            false
        }

        let fields_by_source = sources
            .iter()
            .map(|(source, syntax)| (source.clone(), owned_types(syntax)))
            .collect::<BTreeMap<_, _>>();
        let local_types = fields_by_source
            .values()
            .flat_map(|types| types.keys().cloned())
            .collect::<BTreeSet<_>>();
        let mut destructor_bearing = BTreeSet::from([
            "Arc".to_owned(),
            "Box".to_owned(),
            "JoinHandle".to_owned(),
            "ManagedSocket".to_owned(),
            "MutexGuard".to_owned(),
            "OwnedFd".to_owned(),
            "OwnedHandle".to_owned(),
            "Socket".to_owned(),
            "String".to_owned(),
            "TcpStream".to_owned(),
            "UdpSocket".to_owned(),
            "Vec".to_owned(),
            "Weak".to_owned(),
        ]);
        loop {
            let mut changed = false;
            for types in fields_by_source.values() {
                for (owner, owned) in types {
                    if destructor_bearing.contains(owner) {
                        continue;
                    }
                    let reaches_destructor = owned.fields.iter().any(|field| {
                        field_reaches_destructor(
                            field,
                            &owned.generic_owners,
                            &destructor_bearing,
                            &local_types,
                        )
                    });
                    if reaches_destructor {
                        destructor_bearing.insert(owner.clone());
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let mut violations = Vec::new();
        let mut checked = owners
            .keys()
            .map(|(source, owner)| ((*source).to_owned(), (*owner).to_owned()))
            .collect::<BTreeSet<_>>();
        // Completeness is discovered from every destructor, not from owners that
        // somebody already remembered to classify. A new local wrapper around a
        // Vec/socket/resource must therefore fail at its outer Drop owner too.
        checked.extend(production_drop_owner_seeds(sources));
        for (source, types) in &fields_by_source {
            checked.extend(
                types
                    .iter()
                    .filter(|(_, owned)| owned.abandonment_sensitive)
                    .map(|(owner, _)| (source.clone(), owner.clone())),
            );
        }
        for (source, owner) in checked {
            let Some(owned) = fields_by_source
                .get(&source)
                .and_then(|types| types.get(&owner))
            else {
                continue;
            };
            for field in &owned.fields {
                let dependencies = field_dependencies(field);
                if field_reaches_destructor(
                    field,
                    &owned.generic_owners,
                    &destructor_bearing,
                    &local_types,
                ) {
                    violations.push(format!(
                        "{source}::{owner} has an implicit transitive destructor cascade through {dependencies:?}"
                    ));
                }
            }
        }
        violations.sort();
        violations.dedup();
        violations
    }
}
mod lifecycle_surface_fixed_drop {
    use super::{BTreeMap, BTreeSet, DropCallsV1, Visit, owner_has_consuming_drop_suppression};
    use crate::attributes_require_test;
    use crate::rust_semantics::nested_items;
    use crate::rust_semantics::type_identifiers;
    use crate::rust_semantics::type_name;

    pub fn fixed_abandonment_drop_violations(
        source: &str,
        syntax: &syn::File,
        owners: &BTreeMap<(&str, &str), BTreeSet<&str>>,
    ) -> Vec<String> {
        let mut violations = Vec::new();
        let mut implicit_destructor_types = BTreeSet::from([
            "Arc",
            "Box",
            "JoinHandle",
            "ManagedSocket",
            "MutexGuard",
            "OwnedFd",
            "OwnedHandle",
            "Socket",
            "String",
            "TcpStream",
            "UdpSocket",
            "Vec",
            "Weak",
        ]);
        implicit_destructor_types.extend(owners.keys().map(|(_, owner)| *owner));
        for item in nested_items(syntax) {
            let syn::Item::Impl(implementation) = item else {
                continue;
            };
            if attributes_require_test(&implementation.attrs) {
                continue;
            }
            let is_drop = implementation.trait_.as_ref().is_some_and(|(path, _)| {
                path.segments
                    .last()
                    .is_some_and(|segment| segment.ident == "Drop")
            });
            let Some(owner) = is_drop
                .then(|| type_name(&implementation.self_ty))
                .flatten()
            else {
                continue;
            };
            let Some(allowed) = owners.get(&(source, owner.as_str())) else {
                continue;
            };
            let mut observed_calls = BTreeSet::new();
            if let Some(fields) = nested_items(syntax)
                .into_iter()
                .find_map(|item| match item {
                    syn::Item::Struct(item) if item.ident == owner => Some(
                        item.fields
                            .iter()
                            .map(|field| &field.ty)
                            .collect::<Vec<_>>(),
                    ),
                    syn::Item::Enum(item) if item.ident == owner => Some(
                        item.variants
                            .iter()
                            .flat_map(|variant| variant.fields.iter().map(|field| &field.ty))
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                })
            {
                for field in fields {
                    // References and raw pointers do not own or destroy the type
                    // they point at. Only direct owning fields can cascade Drop.
                    if matches!(field, syn::Type::Reference(_) | syn::Type::Ptr(_)) {
                        continue;
                    }
                    let identifiers = type_identifiers(field);
                    if identifiers.contains("PhantomData") {
                        continue;
                    }
                    if !identifiers.contains("ManuallyDrop")
                        && identifiers.iter().any(|identifier| {
                            implicit_destructor_types.contains(identifier.as_str())
                        })
                    {
                        violations.push(format!(
                            "{owner}::drop permits an implicit destructor cascade through {identifiers:?}"
                        ));
                    }
                }
            }
            for item in &implementation.items {
                let syn::ImplItem::Fn(method) = item else {
                    continue;
                };
                let mut calls = DropCallsV1 {
                    names: Vec::new(),
                    wrong_receivers: Vec::new(),
                    caller_selected_evidence_arguments: Vec::new(),
                    self_borrow_aliases: BTreeSet::new(),
                    guarded_by_live_self_state: false,
                };
                calls.visit_block(&method.block);
                let all_calls_are_classified = calls
                    .names
                    .iter()
                    .all(|call| allowed.contains(call.as_str()));
                if !calls.names.is_empty()
                    && all_calls_are_classified
                    && calls.wrong_receivers.is_empty()
                    && !calls.guarded_by_live_self_state
                    && !owner_has_consuming_drop_suppression(syntax, &owner)
                {
                    violations.push(format!(
                        "{owner}::drop publishes evidence without a self-owned armed/live guard"
                    ));
                }
                for call in calls.names {
                    observed_calls.insert(call.clone());
                    if !allowed.contains(call.as_str()) {
                        violations.push(format!("{owner}::drop calls {call}"));
                    }
                }
                violations.extend(calls.wrong_receivers.into_iter().map(|call| {
                    format!("{owner}::drop calls allowed name {call} on non-self authority")
                }));
                violations.extend(calls.caller_selected_evidence_arguments.into_iter().map(
                    |call| {
                        format!("{owner}::drop passes caller-selected terminal evidence to {call}")
                    },
                ));
            }
            violations.extend(
                allowed
                    .iter()
                    .filter(|stale| !observed_calls.contains(**stale))
                    .map(|stale| {
                        format!("{owner}::drop classification permits stale call {stale}")
                    }),
            );
        }
        violations
    }
}
mod lifecycle_surface_fixed_drop_analysis {
    use super::{BTreeSet, Visit};
    use crate::rust_semantics::nested_items;
    use crate::rust_semantics::type_name;

    pub(super) struct DropCallsV1 {
        pub(super) names: Vec<String>,
        pub(super) wrong_receivers: Vec<String>,
        pub(super) caller_selected_evidence_arguments: Vec<String>,
        pub(super) self_borrow_aliases: BTreeSet<String>,
        pub(super) guarded_by_live_self_state: bool,
    }

    fn expression_uses_selected_terminal_field(
        expression: &syn::Expr,
        aliases: &BTreeSet<String>,
    ) -> bool {
        let mut current = expression;
        loop {
            match current {
                syn::Expr::Field(field) => {
                    return receiver_is_owned_by_self(&field.base, aliases);
                }
                syn::Expr::Group(group) => current = &group.expr,
                syn::Expr::Paren(paren) => current = &paren.expr,
                syn::Expr::Reference(reference) => current = &reference.expr,
                _ => return false,
            }
        }
    }

    fn expression_references_self(expression: &syn::Expr, aliases: &BTreeSet<String>) -> bool {
        struct SelfReference {
            found: bool,
            aliases: BTreeSet<String>,
        }
        impl<'ast> Visit<'ast> for SelfReference {
            fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
                self.found |= path.path.is_ident("self")
                    || path
                        .path
                        .get_ident()
                        .is_some_and(|ident| self.aliases.contains(&ident.to_string()));
                syn::visit::visit_expr_path(self, path);
            }

            fn visit_expr_macro(&mut self, expression: &'ast syn::ExprMacro) {
                let tokens = expression.mac.tokens.to_string();
                self.found |= tokens.split_whitespace().any(|token| {
                    token == "self"
                        || token.starts_with("self.")
                        || self.aliases.contains(
                            token.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_'),
                        )
                });
            }
        }
        let mut reference = SelfReference {
            found: false,
            aliases: aliases.clone(),
        };
        reference.visit_expr(expression);
        reference.found
    }

    fn receiver_is_owned_by_self(
        receiver: &syn::Expr,
        self_borrow_aliases: &BTreeSet<String>,
    ) -> bool {
        let mut current = receiver;
        loop {
            match current {
                syn::Expr::Path(path) => {
                    return path.path.is_ident("self")
                        || path
                            .path
                            .get_ident()
                            .is_some_and(|ident| self_borrow_aliases.contains(&ident.to_string()));
                }
                syn::Expr::Field(field) => current = &field.base,
                syn::Expr::Index(index) => current = &index.expr,
                syn::Expr::MethodCall(call) => current = &call.receiver,
                syn::Expr::Paren(paren) => current = &paren.expr,
                syn::Expr::Reference(reference) => current = &reference.expr,
                syn::Expr::Group(group) => current = &group.expr,
                syn::Expr::Unary(unary) => current = &unary.expr,
                _ => return false,
            }
        }
    }

    fn pattern_identifiers(pattern: &syn::Pat, identifiers: &mut BTreeSet<String>) {
        let mut pending = vec![pattern];
        while let Some(current) = pending.pop() {
            match current {
                syn::Pat::Ident(ident) => {
                    identifiers.insert(ident.ident.to_string());
                    if let Some((_, subpattern)) = &ident.subpat {
                        pending.push(subpattern);
                    }
                }
                syn::Pat::Or(or) => pending.extend(or.cases.iter()),
                syn::Pat::Paren(paren) => pending.push(&paren.pat),
                syn::Pat::Slice(slice) => pending.extend(slice.elems.iter()),
                syn::Pat::Struct(structure) => {
                    pending.extend(structure.fields.iter().map(|field| &*field.pat));
                }
                syn::Pat::Tuple(tuple) => pending.extend(tuple.elems.iter()),
                syn::Pat::TupleStruct(tuple) => pending.extend(tuple.elems.iter()),
                syn::Pat::Reference(reference) => pending.push(&reference.pat),
                syn::Pat::Type(typed) => pending.push(&typed.pat),
                _ => {}
            }
        }
    }

    fn immutable_borrow_from_self(expression: &syn::Expr, aliases: &BTreeSet<String>) -> bool {
        match expression {
            syn::Expr::Reference(reference) if reference.mutability.is_none() => {
                receiver_is_owned_by_self(&reference.expr, aliases)
            }
            syn::Expr::MethodCall(call)
                if matches!(call.method.to_string().as_str(), "as_ref" | "as_deref") =>
            {
                receiver_is_owned_by_self(&call.receiver, aliases)
            }
            _ => false,
        }
    }

    impl<'ast> Visit<'ast> for DropCallsV1 {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = call.func.as_ref()
                && let Some(segment) = path.path.segments.last()
            {
                let name = segment.ident.to_string();
                if call.args.iter().any(|argument| {
                    expression_uses_selected_terminal_field(argument, &self.self_borrow_aliases)
                }) {
                    self.caller_selected_evidence_arguments.push(name.clone());
                }
                self.names.push(name);
            }
            syn::visit::visit_expr_call(self, call);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            let name = call.method.to_string();
            if call.args.iter().any(|argument| {
                expression_uses_selected_terminal_field(argument, &self.self_borrow_aliases)
            }) {
                self.caller_selected_evidence_arguments.push(name.clone());
            }
            self.names.push(name);
            if !receiver_is_owned_by_self(&call.receiver, &self.self_borrow_aliases) {
                self.wrong_receivers.push(call.method.to_string());
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_let(&mut self, expression: &'ast syn::ExprLet) {
            if immutable_borrow_from_self(&expression.expr, &self.self_borrow_aliases) {
                pattern_identifiers(&expression.pat, &mut self.self_borrow_aliases);
            }
            syn::visit::visit_expr_let(self, expression);
        }

        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            self.guarded_by_live_self_state |=
                expression_references_self(&expression.expr, &self.self_borrow_aliases);
            self.visit_expr(&expression.expr);
            let matched_from_self =
                receiver_is_owned_by_self(&expression.expr, &self.self_borrow_aliases);
            for arm in &expression.arms {
                let inherited_aliases = self.self_borrow_aliases.clone();
                if matched_from_self {
                    pattern_identifiers(&arm.pat, &mut self.self_borrow_aliases);
                }
                self.visit_pat(&arm.pat);
                self.visit_expr(&arm.body);
                self.self_borrow_aliases = inherited_aliases;
            }
        }

        fn visit_expr_if(&mut self, expression: &'ast syn::ExprIf) {
            self.guarded_by_live_self_state |=
                expression_references_self(&expression.cond, &self.self_borrow_aliases);
            syn::visit::visit_expr_if(self, expression);
        }

        fn visit_local(&mut self, local: &'ast syn::Local) {
            if let Some(initializer) = &local.init
                && expression_references_self(&initializer.expr, &self.self_borrow_aliases)
            {
                pattern_identifiers(&local.pat, &mut self.self_borrow_aliases);
            }
            syn::visit::visit_local(self, local);
        }

        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            if let Some(segment) = item.path.segments.last() {
                self.names.push(format!("{}!", segment.ident));
            }
            syn::visit::visit_macro(self, item);
        }
    }

    pub(super) fn owner_has_consuming_drop_suppression(syntax: &syn::File, owner: &str) -> bool {
        struct DropSuppression {
            found: bool,
        }
        impl<'ast> Visit<'ast> for DropSuppression {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                let syn::Expr::Path(path) = call.func.as_ref() else {
                    return syn::visit::visit_expr_call(self, call);
                };
                let segments = path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string())
                    .collect::<Vec<_>>();
                let suppresses = matches!(
                    segments.as_slice(),
                    [prefix @ .., terminal]
                        if (terminal == "forget"
                            && matches!(prefix, [module] if module == "mem")
                                || matches!(prefix, [root, module] if matches!(root.as_str(), "std" | "core") && module == "mem"))
                            || (terminal == "new"
                                && prefix.last().is_some_and(|name| name == "ManuallyDrop"))
                ) && call.args.first().is_some_and(
                    |argument| matches!(argument, syn::Expr::Path(path) if path.path.is_ident("self")),
                );
                self.found |= suppresses;
                syn::visit::visit_expr_call(self, call);
            }
        }

        nested_items(syntax)
            .into_iter()
            .any(|item| {
            let syn::Item::Impl(implementation) = item else {
                return false;
            };
            if implementation.trait_.is_some()
                || type_name(&implementation.self_ty)
                    .is_none_or(|implemented| implemented != owner)
            {
                return false;
            }
            implementation.items.iter().any(|item| {
                let syn::ImplItem::Fn(method) = item else {
                    return false;
                };
                let consuming = method.sig.inputs.first().is_some_and(|input| {
                    matches!(input, syn::FnArg::Receiver(receiver) if matches!(receiver.kind, syn::ReceiverKind::Value))
                });
                let mut suppression = DropSuppression { found: false };
                suppression.visit_block(&method.block);
                consuming && suppression.found
            })
            })
    }
}

pub use lifecycle_surface_drop_cascade::transitive_implicit_drop_cascade_violations;
pub use lifecycle_surface_fixed_drop::fixed_abandonment_drop_violations;
