use crate::common::atomic_policy::semantic_ownership_index::semantic_classifications;
use crate::common::canonical_rust_index;
use crate::common::rust_semantics::nested_items;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub(in crate::common::atomic_policy) struct ProductionFunction {
    pub(in crate::common::atomic_policy) name: String,
    pub(in crate::common::atomic_policy) source: String,
    pub(in crate::common::atomic_policy) body_identifiers: BTreeSet<String>,
    direct_calls: Vec<(String, usize)>,
    pub(in crate::common::atomic_policy) events: Vec<String>,
    stable_permit_bindings: BTreeSet<String>,
    operation_classes: BTreeSet<String>,
    uses_blocking_shared_authority: bool,
    performs_refcount_operation: bool,
    performs_atomic_cas: bool,
    uses_sequential_consistency: bool,
}

impl ProductionFunction {
    fn stable_permit_parameter(&self) -> bool {
        !self.stable_permit_bindings.is_empty()
    }

    pub(super) fn event_positions<'a>(
        &'a self,
        event: &'a str,
    ) -> impl Iterator<Item = usize> + 'a {
        self.events
            .iter()
            .enumerate()
            .filter_map(move |(index, candidate)| (candidate == event).then_some(index))
    }
}

pub(in crate::common::atomic_policy) struct ProductionAuthorityGraph {
    pub(in crate::common::atomic_policy) functions: Vec<ProductionFunction>,
    by_name: BTreeMap<String, Vec<usize>>,
}

impl ProductionAuthorityGraph {
    pub(super) fn load() -> Self {
        let directional_permit_types = canonical_rust_index::index()
            .semantic()
            .sources()
            .iter()
            .filter(|source| source.is_production())
            .flat_map(|source| nested_items(source.syntax()))
            .filter_map(|item| {
                let syn::Item::Struct(structure) = item else {
                    return None;
                };
                semantic_classifications(item)
                    .contains("directional-forward-permit")
                    .then(|| structure.ident.to_string())
            })
            .collect::<BTreeSet<_>>();
        let mut functions = Vec::new();
        for source in canonical_rust_index::index()
            .semantic()
            .sources()
            .iter()
            .filter(|source| source.is_production())
        {
            let relative = source.relative().to_string_lossy();
            functions.extend(Self::map_facts(
                pkthere_repository_policy::authority_function_facts(
                    &relative,
                    source.syntax(),
                    &directional_permit_types,
                ),
            ));
        }
        Self::from_functions(functions)
    }

    fn map_facts(
        facts: Vec<pkthere_repository_policy::AuthorityFunctionFact>,
    ) -> impl Iterator<Item = ProductionFunction> {
        facts.into_iter().map(|fact| ProductionFunction {
            name: fact.name,
            source: fact.source,
            body_identifiers: fact.body_identifiers,
            direct_calls: fact.direct_calls,
            events: fact.events,
            stable_permit_bindings: fact.directional_permit_bindings,
            operation_classes: fact.operation_classes,
            uses_blocking_shared_authority: fact.uses_blocking_shared_authority,
            performs_refcount_operation: fact.performs_refcount_operation,
            performs_atomic_cas: fact.performs_atomic_cas,
            uses_sequential_consistency: fact.uses_sequential_consistency,
        })
    }

    pub(in crate::common::atomic_policy) fn from_facts(
        facts: Vec<pkthere_repository_policy::AuthorityFunctionFact>,
    ) -> Self {
        Self::from_functions(Self::map_facts(facts).collect())
    }

    pub(in crate::common::atomic_policy) fn from_functions(
        mut functions: Vec<ProductionFunction>,
    ) -> Self {
        let operation_by_name = functions.iter().fold(
            BTreeMap::<String, BTreeSet<String>>::new(),
            |mut operations, function| {
                operations
                    .entry(function.name.clone())
                    .or_default()
                    .extend(function.operation_classes.iter().cloned());
                operations
            },
        );
        for function in &mut functions {
            for event in &mut function.events {
                if let Some(classes) = operation_by_name.get(event)
                    && classes.len() == 1
                {
                    *event = format!(
                        "operation:{}",
                        classes.iter().next().expect("one operation class")
                    );
                }
            }
        }
        let mut by_name = BTreeMap::<String, Vec<usize>>::new();
        for (index, function) in functions.iter().enumerate() {
            by_name
                .entry(function.name.clone())
                .or_default()
                .push(index);
        }
        Self { functions, by_name }
    }

    pub(in crate::common::atomic_policy) fn unique(&self, name: &str) -> &ProductionFunction {
        let owners = self
            .by_name
            .get(name)
            .unwrap_or_else(|| panic!("production authority graph is missing {name}"));
        assert_eq!(
            owners.len(),
            1,
            "{name} must have one unambiguous production authority owner"
        );
        &self.functions[owners[0]]
    }

    pub(in crate::common::atomic_policy) fn reachable_from(
        &self,
        root: &ProductionFunction,
    ) -> Vec<&ProductionFunction> {
        let root_index = self
            .functions
            .iter()
            .position(|function| std::ptr::eq(function, root))
            .expect("root belongs to production authority graph");
        let mut pending = vec![root_index];
        let mut visited = BTreeSet::new();
        while let Some(index) = pending.pop() {
            if !visited.insert(index) {
                continue;
            }
            for (call, _) in &self.functions[index].direct_calls {
                if let Some(owners) = self.by_name.get(call)
                    && owners.len() == 1
                {
                    pending.push(owners[0]);
                }
            }
        }
        visited
            .into_iter()
            .map(|index| &self.functions[index])
            .collect()
    }

    fn reachable_while_stable_from(&self, root: &ProductionFunction) -> Vec<&ProductionFunction> {
        let root_index = self
            .functions
            .iter()
            .position(|function| std::ptr::eq(function, root))
            .expect("stable root belongs to production authority graph");
        let mut pending = vec![(root_index, true)];
        let mut visited = BTreeSet::new();
        while let Some((index, is_root)) = pending.pop() {
            if !visited.insert(index) {
                continue;
            }
            let function = &self.functions[index];
            let release = if is_root {
                function
                    .stable_permit_bindings
                    .iter()
                    .filter_map(|binding| {
                        let event = format!("drop:{binding}");
                        function.event_positions(&event).next()
                    })
                    .min()
            } else {
                None
            };
            for (call, position) in &function.direct_calls {
                if release.is_some_and(|release| *position > release) {
                    continue;
                }
                if let Some(owners) = self.by_name.get(call)
                    && owners.len() == 1
                {
                    pending.push((owners[0], false));
                }
            }
        }
        visited
            .into_iter()
            .map(|index| &self.functions[index])
            .collect()
    }

    fn stable_roots(&self) -> Vec<&ProductionFunction> {
        let roots = self
            .functions
            .iter()
            .filter(|function| function.stable_permit_parameter())
            .collect::<Vec<_>>();
        assert!(
            !roots.is_empty(),
            "the production graph found no StableForwardPermitV1 entry points"
        );
        roots
    }

    pub(super) fn assert_send_authority_order(&self) {
        let mut checked = 0_usize;
        for function in &self.functions {
            if function
                .event_positions("operation:socket-authority-bound")
                .next()
                .is_none()
                || function
                    .event_positions("operation:protocol-authority-reserved")
                    .next()
                    .is_none()
                || function
                    .event_positions("operation:bounded-send-terminal")
                    .next()
                    .is_none()
            {
                continue;
            }
            checked += 1;
            if let Some(error) = send_authority_order_error(function) {
                panic!("{error}");
            }
        }
        assert!(
            checked > 0,
            "the production graph did not discover any ICMP send authority owners"
        );
    }

    pub(super) fn assert_transition_and_stable_paths_are_disjoint(&self) {
        for root in self.stable_roots() {
            for function in self.reachable_while_stable_from(root) {
                assert!(
                    !function.operation_classes.contains("transition-only"),
                    "{} in {} reaches transition-only authority through stable root {}",
                    function.name,
                    function.source,
                    root.name
                );
            }
        }
    }

    pub(super) fn assert_no_raw_blocking_authority_in_stable_handlers(&self) {
        for root in self.stable_roots() {
            for function in self.reachable_while_stable_from(root) {
                assert!(
                    !function.uses_blocking_shared_authority,
                    "{} in {} reaches blocking/shared authority through stable root {}",
                    function.name, function.source, root.name
                );
            }
        }
    }

    pub(super) fn assert_worker_socket_owner_has_no_serving_refcount_ops(&self) {
        for root in self.stable_roots() {
            for function in self.reachable_while_stable_from(root) {
                assert!(
                    !function.performs_refcount_operation,
                    "{} in {} performs packet-path Arc/Weak refcount work through stable root {}",
                    function.name, function.source, root.name
                );
            }
        }
        let single_writer_lane = self.unique_operation("single-writer-lane-acquisition");
        assert!(
            single_writer_lane.performs_atomic_cas
                && single_writer_lane
                    .event_positions("operation:generational-lane-release")
                    .next()
                    .is_some()
                && !single_writer_lane.uses_sequential_consistency,
            "packet lanes must use explicit CAS ownership and consuming generational release"
        );
        let contended_lane = self.unique_operation("contended-lane-acquisition");
        assert!(
            contended_lane
                .event_positions("operation:single-writer-lane-acquisition")
                .next()
                .is_some(),
            "the contended control lane must delegate to the same exact ownership core"
        );
    }

    fn unique_operation(&self, operation: &str) -> &ProductionFunction {
        let functions = self
            .functions
            .iter()
            .filter(|function| function.operation_classes.contains(operation))
            .collect::<Vec<_>>();
        assert_eq!(
            functions.len(),
            1,
            "operation {operation} must have one owner"
        );
        functions[0]
    }
}

pub(in crate::common::atomic_policy) fn send_authority_order_error(
    function: &ProductionFunction,
) -> Option<String> {
    let error = |message: &str| {
        Some(format!(
            "{} in {} {message}",
            function.name, function.source
        ))
    };
    let socket = function
        .event_positions("operation:physical-send-lane-acquired")
        .next();
    let Some(socket) = socket else {
        return error("reserves a sequence without a destination socket lane");
    };
    let Some(socket_typestate) = function
        .event_positions("operation:socket-authority-bound")
        .next()
    else {
        return error("does not transfer its destination lane into stable-send typestate");
    };
    let Some(sequence) = function
        .event_positions("operation:protocol-authority-reserved")
        .next()
    else {
        return error("has no protocol reservation transaction");
    };
    let send = function
        .event_positions("operation:bounded-send-terminal")
        .next();
    let Some(send) = send else {
        return error("has no bounded send event");
    };
    if !(socket < socket_typestate && socket_typestate < sequence && sequence < send) {
        return error("must acquire socket, transfer it, reserve protocol, then send");
    }

    None
}

#[cfg(test)]
mod structural_classification_tests {
    use crate::common::atomic_policy::authority_graph::assert_stable_send_transactions_own_exact_forward_permits;
    use std::path::PathBuf;

    #[test]
    fn renamed_deep_stable_send_shapes_are_discovered_by_classification() {
        let syntax = syn::parse_file(
            r#"
            mod renamed_outer_v95 {
                mod renamed_inner_v95 {
                    struct ProjectionV95;
                    struct ContextV95 { fallback_v95: Option<ProjectionV95> }
                    #[doc = "pkthere-semantic-classification|stable-send-resource-bundle"]
                    struct ResourceBundleV95 { context_v95: ContextV95 }
                    #[doc = "pkthere-semantic-classification|directional-forward-permit"]
                    struct DirectionPermitV95 { projection_v95: ProjectionV95 }
                    #[doc = "pkthere-semantic-classification|consuming-transaction"]
                    struct TransactionV95 {
                        resources_v95: ResourceBundleV95,
                        permit_v95: DirectionPermitV95,
                    }
                    impl TransactionV95 { fn terminalize(self) {} }
                }
            }
            "#,
        )
        .expect("parse renamed deep stable-send fixture");
        assert_stable_send_transactions_own_exact_forward_permits(&[(
            PathBuf::from("fixture/renamed/deep.rs"),
            syntax,
        )]);
    }
}
