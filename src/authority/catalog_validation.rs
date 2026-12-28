use super::{
    ATOMIC_PROTOCOL_RECORDS, AtomicProtocolId, AuthorityId, BLOCKING_CONTRACTS, BlockingClass,
    CLEANUP_LIVENESS_RECORDS, CleanupPath, EffectSet, InterruptMechanism, InvariantId,
    LIFECYCLE_OWNERSHIP_RECORDS, LivenessRequirement, MemoryOrdering, OPERATION_RECORDS,
    OperationId, RECORDS, ResourceIdentity, SHARED_RMW_RECORDS, TERMINAL_DISPOSITION_RECORDS,
    TypeIdentity, WAIT_PROTOCOL_RECORDS, WAIT_RECORDS, WaitId, WatchdogOwner, tags,
};
use crate::api_v1::validate_api_v1_contracts;
use crate::authority::RmwSemanticValidity;
use crate::authority::SharedRmwDisposition;
use crate::authority::SharedRmwId;

pub(super) fn validate_extended_catalogs() -> Result<(), &'static str> {
    validate_api_v1_contracts()?;
    validate_atomic_protocols()?;
    validate_lifecycle_ownership()?;
    validate_generated_lifecycle_pairs_and_unwind()?;
    validate_cleanup_liveness()?;
    validate_terminal_dispositions()?;
    validate_blocking_contracts()?;
    validate_wait_protocols()?;
    validate_refcount_operations()?;
    validate_operation_effects()?;
    validate_authority_index_mapping()?;
    Ok(())
}

fn validate_generated_lifecycle_pairs_and_unwind() -> Result<(), &'static str> {
    let mut generated_pairs = std::collections::BTreeSet::new();
    let mut generated_unwind_states = std::collections::BTreeSet::new();
    for lifecycle in LIFECYCLE_OWNERSHIP_RECORDS {
        if lifecycle.loom_entry_points.is_empty() {
            return Err("actual-core mutation pair lacks production Loom evidence");
        }
        for (resource_index, _) in lifecycle.resources.iter().enumerate() {
            for left in lifecycle.mutation_methods {
                for right in lifecycle.mutation_methods {
                    if !generated_pairs.insert((lifecycle.invariant, resource_index, *left, *right))
                    {
                        return Err("duplicate generated lifecycle mutation pair");
                    }
                }
            }
        }

        // Generate every abandonment boundary from the authoritative phase
        // lists. No separate function-name inventory can omit a newly added
        // acquisition, mutation, irreversible point, or terminal operation.
        for (phase, methods) in [
            (0_u8, lifecycle.acquisition_methods),
            (1, lifecycle.mutation_methods),
            (2, lifecycle.irreversible_points),
            (3, lifecycle.terminal_methods),
        ] {
            for method in methods {
                if !generated_unwind_states.insert((lifecycle.invariant, phase, *method)) {
                    return Err("duplicate generated lifecycle abandonment boundary");
                }
            }
        }
        if lifecycle.irreversible_points.is_empty() || lifecycle.terminal_methods.is_empty() {
            return Err("lifecycle abandonment inventory has no finality boundary");
        }
    }
    if generated_pairs.is_empty() || generated_unwind_states.is_empty() {
        return Err("generated lifecycle pair or abandonment inventory is empty");
    }
    Ok(())
}

fn validate_terminal_dispositions() -> Result<(), &'static str> {
    let mut ids = std::collections::BTreeSet::new();
    for record in TERMINAL_DISPOSITION_RECORDS {
        if !ids.insert(record.id) {
            return Err("duplicate terminal disposition identity");
        }
        if record.terminal_methods.is_empty() {
            return Err("terminal disposition has no consuming method");
        }
        if record.drop_may_call_terminal {
            return Err("Drop may not invoke a normal terminal protocol");
        }
        if record.failure_publication_recursive {
            return Err("terminal failure publication may not recurse");
        }
    }
    Ok(())
}

fn validate_cleanup_liveness() -> Result<(), &'static str> {
    for (invariant, recoverable_usable, recoverable_next, recoverable_admission, waiter_contract) in [
        (
            InvariantId::FifoReservation,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
        ),
        (
            InvariantId::FlowClaimOwnership,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::NotApplicable,
        ),
        (
            InvariantId::FlowTopologyTypestate,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
            LivenessRequirement::Required,
        ),
        (
            InvariantId::SocketRetirementTypestate,
            LivenessRequirement::NotApplicable,
            LivenessRequirement::NotApplicable,
            LivenessRequirement::Prohibited,
            LivenessRequirement::Required,
        ),
    ] {
        let recoverable = CLEANUP_LIVENESS_RECORDS
            .iter()
            .filter(|record| {
                record.invariant == invariant
                    && record.path == CleanupPath::RecoverableCleanupLiveness
            })
            .collect::<Vec<_>>();
        let fatal = CLEANUP_LIVENESS_RECORDS
            .iter()
            .filter(|record| {
                record.invariant == invariant && record.path == CleanupPath::FatalShutdownLiveness
            })
            .collect::<Vec<_>>();
        if recoverable.len() != 1 || fatal.len() != 1 {
            return Err("cleanup lifecycle lacks exactly one recoverable and fatal contract");
        }
        let recoverable = recoverable[0];
        if recoverable.protocol_remains_usable != recoverable_usable
            || recoverable.next_legitimate_owner_can_progress != recoverable_next
            || recoverable.protocol_remains_poisoned != LivenessRequirement::Prohibited
            || recoverable.new_normal_owner_admitted != recoverable_admission
        {
            return Err("recoverable cleanup contract does not preserve protocol liveness");
        }
        let fatal = fatal[0];
        if fatal.protocol_remains_usable != LivenessRequirement::Prohibited
            || fatal.next_legitimate_owner_can_progress != LivenessRequirement::Prohibited
            || fatal.protocol_remains_poisoned != LivenessRequirement::Required
            || fatal.new_normal_owner_admitted != LivenessRequirement::Prohibited
        {
            return Err("fatal cleanup contract permits normal protocol recovery");
        }
        if recoverable.waiters_can_wake_and_terminate != waiter_contract
            || fatal.waiters_can_wake_and_terminate != waiter_contract
        {
            return Err("cleanup lifecycle has an invalid waiter termination contract");
        }
    }
    Ok(())
}

fn validate_wait_protocols() -> Result<(), &'static str> {
    let mut seen = [false; WaitId::COUNT];
    for protocol in WAIT_PROTOCOL_RECORDS {
        let index = protocol.wait as usize;
        if seen[index] {
            return Err("duplicate wait protocol record");
        }
        if !WAIT_RECORDS.iter().any(|record| record.id == protocol.wait)
            || !LIFECYCLE_OWNERSHIP_RECORDS
                .iter()
                .any(|record| record.invariant == protocol.loom_invariant)
        {
            return Err("wait protocol lacks its wait or actual-core lifecycle evidence");
        }
        let methods = [
            protocol.predicate_read,
            protocol.waiter_registration,
            protocol.post_registration_recheck,
            protocol.notification,
            protocol.cancellation,
            protocol.teardown,
        ];
        if methods.windows(2).all(|pair| pair[0] == pair[1])
            && protocol.notification == protocol.waiter_registration
        {
            return Err("wait protocol does not distinguish waiter and waker ownership");
        }
        seen[index] = true;
    }
    if seen.into_iter().any(|present| !present) {
        return Err("wait protocol record is missing");
    }
    Ok(())
}

fn validate_authority_index_mapping() -> Result<(), &'static str> {
    for record in RECORDS {
        if AuthorityId::from_index(record.id as usize) != Some(record.id) {
            return Err("authority instance-key index mapping is incomplete");
        }
    }
    Ok(())
}

fn validate_atomic_protocols() -> Result<(), &'static str> {
    let mut seen = [false; AtomicProtocolId::COUNT];
    for record in ATOMIC_PROTOCOL_RECORDS {
        let index = record.id as usize;
        if seen[index] {
            return Err("duplicate atomic protocol record");
        }
        if record.state_encoding.is_empty()
            || record.allowed_orderings.is_empty()
            || record.allowed_authorities.is_empty()
        {
            return Err("atomic protocol state or ordering contract is empty");
        }
        if record
            .allowed_authorities
            .iter()
            .any(|authority| !RECORDS.iter().any(|registered| registered.id == *authority))
        {
            return Err("atomic protocol references an unregistered authority");
        }
        if record.allowed_writers.is_empty()
            || record.allowed_readers.is_empty()
            || record.linearization_points.is_empty()
        {
            return Err("atomic protocol reader/writer ownership is incomplete");
        }
        if has_duplicates(record.allowed_authorities)
            || has_duplicates(record.allowed_writers)
            || has_duplicates(record.allowed_readers)
            || has_duplicates(record.allowed_transitions)
            || has_duplicates(record.allowed_orderings)
            || has_duplicates(record.linearization_points)
            || has_duplicates(record.loom_invariants)
        {
            return Err("atomic protocol repeats catalog entries");
        }
        for transition in record.allowed_transitions {
            if transition.from.is_empty()
                || transition.to.is_empty()
                || !record.allowed_writers.contains(&transition.linearization)
                || !record
                    .linearization_points
                    .contains(&transition.linearization)
            {
                return Err("atomic transition lacks its registered writer linearization point");
            }
        }
        if record.allowed_orderings.contains(&MemoryOrdering::SeqCst)
            && !record.loom_invariants.is_empty()
        {
            return Err("Loom-backed protocol cannot depend on true sequential consistency");
        }
        seen[index] = true;
    }
    if seen.into_iter().any(|present| !present) {
        return Err("atomic protocol record is missing");
    }
    for tag in tags::RECORDS {
        let protocol = super::atomic_protocol_for_authority(tag.id);
        if !ATOMIC_PROTOCOL_RECORDS
            .iter()
            .any(|record| record.id == protocol && record.allowed_authorities.contains(&tag.id))
        {
            return Err("authority tag references an incompatible atomic protocol");
        }
    }
    for rmw in SHARED_RMW_RECORDS {
        let Some(protocol) = ATOMIC_PROTOCOL_RECORDS
            .iter()
            .find(|record| record.id == rmw.protocol)
        else {
            return Err("shared RMW references an unregistered protocol");
        };
        if !RECORDS.iter().any(|record| record.id == rmw.authority) {
            return Err("shared RMW references an unregistered authority");
        }
        if rmw.structural_contract.is_empty()
            || !protocol.loom_invariants.contains(&rmw.semantic_invariant)
        {
            return Err("shared RMW lacks structural or semantic invariant proof");
        }
        match rmw.disposition {
            SharedRmwDisposition::Approved => {
                let Some(linearization) = rmw.linearization else {
                    return Err("approved shared RMW lacks a linearization point");
                };
                if !protocol.linearization_points.contains(&linearization) || rmw.validity.is_none()
                {
                    return Err("approved shared RMW semantic contract is incomplete");
                }
                if let Some(RmwSemanticValidity::Until(invalidator)) = rmw.validity
                    && !protocol.allowed_writers.contains(&invalidator)
                {
                    return Err("shared RMW invalidator is not a protocol writer");
                }
                if matches!(
                    rmw.validity,
                    Some(super::RmwSemanticValidity::CandidatesStrictlyBeforeCertification)
                ) != (rmw.id == SharedRmwId::StatsFrontierCertification)
                {
                    return Err("temporal certification validity is assigned to the wrong RMW");
                }
            }
            SharedRmwDisposition::Forbidden => {
                if rmw.linearization.is_some() || rmw.validity.is_some() {
                    return Err("forbidden shared RMW cannot claim semantic proof");
                }
            }
        }
    }
    Ok(())
}

fn validate_lifecycle_ownership() -> Result<(), &'static str> {
    let mut seen = [false; InvariantId::COUNT];
    for record in LIFECYCLE_OWNERSHIP_RECORDS {
        let index = record.invariant as usize;
        if seen[index] {
            return Err("duplicate lifecycle ownership invariant");
        }
        if record.resources.is_empty()
            || record.resource_owners.is_empty()
            || !record.resource_owners.contains(&record.owner)
            || record.acquisition_methods.is_empty()
            || record.mutation_methods.is_empty()
            || record.terminal_methods.is_empty()
            || record.irreversible_points.is_empty()
            || record.success_dispositions.is_empty()
            || record.failure_dispositions.is_empty()
            || record.runtime_entry_points.is_empty()
            || record.loom_entry_points.is_empty()
        {
            return Err("lifecycle ownership contract is incomplete");
        }
        if has_duplicates(record.resource_owners)
            || has_duplicates(record.resources)
            || has_duplicates(record.aliases)
            || has_duplicates(record.acquisition_methods)
            || has_duplicates(record.mutation_methods)
            || has_duplicates(record.terminal_methods)
            || has_duplicates(record.irreversible_points)
            || has_duplicates(record.success_dispositions)
            || has_duplicates(record.failure_dispositions)
            || has_duplicates(record.runtime_entry_points)
            || has_duplicates(record.loom_entry_points)
        {
            return Err("lifecycle ownership contract repeats catalog entries");
        }
        if !record
            .irreversible_points
            .iter()
            .all(|method| record.mutation_methods.contains(method))
            || !record
                .success_dispositions
                .iter()
                .all(|method| record.terminal_methods.contains(method))
            || !record
                .failure_dispositions
                .iter()
                .all(|method| record.terminal_methods.contains(method))
        {
            return Err("lifecycle finality escapes its declared mutation surface");
        }
        for alias in record.aliases {
            if !record.resource_owners.contains(&alias.resource_owner)
                || !record.resource_owners.contains(&alias.alias_owner)
                || alias.alias_source_field.is_empty()
                || !record.resources.iter().any(|resource| {
                    matches!(
                        resource,
                        ResourceIdentity::OwnedField { owner, field, .. }
                            if *owner == alias.resource_owner && *field == alias.resource_field
                    )
                })
            {
                return Err("lifecycle resource alias is outside its physical ownership surface");
            }
        }
        for resource in record.resources {
            match resource {
                ResourceIdentity::OwnedField { owner, .. }
                    if !record.resource_owners.contains(owner) =>
                {
                    return Err("lifecycle record claims a field owned by another type");
                }
                ResourceIdentity::OwnedField {
                    source_field: "", ..
                } => {
                    return Err("lifecycle resource lacks its canonical Rust field name");
                }
                ResourceIdentity::ExclusiveLease { lease, .. }
                    if !record.resource_owners.contains(lease) =>
                {
                    return Err("lifecycle record claims another owner's exclusive lease");
                }
                ResourceIdentity::AtomicProtocol(protocol)
                    if !ATOMIC_PROTOCOL_RECORDS.iter().any(|candidate| {
                        candidate.id == *protocol
                            && record.resource_owners.contains(&candidate.owner)
                    }) =>
                {
                    return Err("lifecycle record claims an atomic protocol owned elsewhere");
                }
                _ => {}
            }
        }
        if !record
            .terminal_methods
            .iter()
            .all(|method| record.mutation_methods.contains(method))
        {
            return Err("lifecycle terminal method is outside its mutation surface");
        }
        seen[index] = true;
    }
    if seen.into_iter().any(|present| !present) {
        return Err("lifecycle ownership invariant is missing");
    }
    let group = LIFECYCLE_OWNERSHIP_RECORDS
        .iter()
        .find(|record| record.invariant == InvariantId::GroupPublication)
        .ok_or("group publication lifecycle is missing")?;
    if !group.resources.iter().any(|resource| {
        matches!(
            resource,
            ResourceIdentity::OwnedField {
                owner: TypeIdentity::SocketGroupEstablishmentTransactionV1
                    | TypeIdentity::SocketGroupClearTransactionV1,
                resource_type: TypeIdentity::SocketGroupEstablishmentV1
                    | TypeIdentity::SocketGroupClearV1,
                ..
            }
        )
    }) {
        return Err("group publication must own its concrete physical resource bundle");
    }
    let receiver = LIFECYCLE_OWNERSHIP_RECORDS
        .iter()
        .find(|record| record.invariant == InvariantId::ReceiverTransfer)
        .ok_or("receiver-transfer lifecycle is missing")?;
    if receiver
        .resources
        .contains(&ResourceIdentity::AtomicProtocol(
            AtomicProtocolId::ReceiverGeneration,
        ))
        || !receiver.aliases.is_empty()
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::WorkerPublicationParticipantStateV1,
                    source_field: "installed",
                    resource_type: TypeIdentity::ReceiverWorkerResourceV1,
                    ..
                }
            )
        })
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::ReceiverWorkerResourceV1,
                    source_field: "receiver",
                    resource_type: TypeIdentity::ManagedReceiver,
                    ..
                }
            )
        })
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::ReceiverWorkerResourceV1,
                    source_field: "socket_io_owner",
                    resource_type: TypeIdentity::WorkerSocketIoOwnerV1,
                    ..
                }
            )
        })
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::WorkerPublicationExitV1,
                    source_field: "staged_resource",
                    resource_type: TypeIdentity::ReceiverWorkerResourceV1,
                    ..
                }
            )
        })
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::WorkerPublicationExitV1,
                    source_field: "unacknowledged_retired_resource",
                    resource_type: TypeIdentity::ReceiverWorkerResourceV1,
                    ..
                }
            )
        })
        || !receiver.resources.iter().any(|resource| {
            matches!(
                resource,
                ResourceIdentity::OwnedField {
                    owner: TypeIdentity::WorkerPublicationRetirementV1,
                    source_field: "retirements",
                    resource_type: TypeIdentity::WorkerPublicationExitV1,
                    ..
                }
            )
        })
    {
        return Err("receiver generation was credited as physical receiver transfer ownership");
    }
    Ok(())
}

fn has_duplicates<T: Eq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(index, value)| values[index + 1..].contains(value))
}

fn validate_blocking_contracts() -> Result<(), &'static str> {
    let mut seen = [false; OperationId::COUNT];
    for contract in BLOCKING_CONTRACTS {
        let index = contract.operation as usize;
        if seen[index] {
            return Err("duplicate blocking contract");
        }
        let operation = OPERATION_RECORDS
            .iter()
            .find(|record| record.id == contract.operation)
            .ok_or("blocking contract references an unknown operation")?;
        if !operation.blocking || contract.blocking_class == BlockingClass::Nonblocking {
            return Err("blocking contract disagrees with the operation catalog");
        }
        if matches!(
            contract.blocking_class,
            BlockingClass::KernelBoundedFallback | BlockingClass::PotentiallyUninterruptible
        ) && (contract.watchdog_owner != WatchdogOwner::ParentProcess
            || contract.interrupt_mechanism != InterruptMechanism::ProcessTermination)
        {
            return Err("kernel fallback lacks an external process watchdog contract");
        }
        seen[index] = true;
    }
    for operation in OPERATION_RECORDS {
        if operation.blocking != seen[operation.id as usize] {
            return Err("blocking operation lacks exactly one deadline-owner contract");
        }
    }
    Ok(())
}

fn validate_refcount_operations() -> Result<(), &'static str> {
    let finalization = OPERATION_RECORDS
        .iter()
        .find(|record| record.id == OperationId::RefcountFinalize)
        .ok_or("reference-count finalization operation is missing")?;
    if finalization.effects.contains(EffectSet::MAY_DROP_UNBOUNDED)
        || finalization.effects.contains(EffectSet::MAY_BLOCK)
    {
        return Err("reference-count finalization has an unbounded effect");
    }
    Ok(())
}

fn validate_operation_effects() -> Result<(), &'static str> {
    for operation in OPERATION_RECORDS {
        if !EffectSet::ALL.contains(operation.effects) {
            return Err("operation contains an unknown effect bit");
        }
        if operation.blocking && !operation.effects.contains(EffectSet::MAY_BLOCK) {
            return Err("blocking operation omits MAY_BLOCK from its effect set");
        }
        let mut permitted = [false; AuthorityId::COUNT];
        for authority in operation.permitted_while_held {
            if std::mem::replace(&mut permitted[*authority as usize], true) {
                return Err("operation repeats a permitted authority");
            }
        }
    }
    Ok(())
}
