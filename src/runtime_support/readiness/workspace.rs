use super::{
    ControlPlaneBootstrapTokenV1, ProductionReadinessAtomic, RUNTIME_CONSTRUCTED,
    RetainedReadinessOwnerV1, RuntimeConstructedV1, RuntimeReadinessCoreV1, RuntimeReadinessError,
    RuntimeReadinessV1, RuntimeReadinessWaiterV1, RuntimeReadinessWakeSharedV1, SLOT_EXPECTED,
    WORKER_STARTUP_WAITER_OFFSET, WorkerBootstrapTokenV1, WorkerReadinessSlotV1,
};
use crate::app_runtime::ReadinessWorkspaceDimensionV1;
use crate::atomic_core::PendingWakeCoreV1;
use crate::authority::AtomicProtocolId::RuntimeReadinessV1 as RuntimeReadinessProtocol;
use crate::authority::AtomicProtocolId::WakeCoalescing;
use crate::authority::{
    AuditDirection, AuthorityAtomic, AuthorityOnceLock, WorkerAuditIdentity, clone_shared_owner,
    shared_owner_allocation_bytes_v1,
};
use std::sync::Arc;
use std::time::Instant;

fn readiness_counts(worker_pairs: usize) -> Option<(usize, usize)> {
    let workers = worker_pairs.checked_mul(2)?;
    Some((workers, workers.checked_add(WORKER_STARTUP_WAITER_OFFSET)?))
}

/// Exact heap request sizes for readiness slots, wake waiters, tokens and both
/// shared allocations. The constructor below uses the same checked topology.
pub(crate) fn readiness_workspace_bytes_v1(worker_pairs: usize) -> Option<usize> {
    let (workers, waiters) = readiness_counts(worker_pairs)?;
    workers
        .checked_mul(size_of::<WorkerReadinessSlotV1<ProductionReadinessAtomic>>())?
        .checked_add(workers.checked_mul(size_of::<Option<WorkerBootstrapTokenV1>>())?)?
        .checked_add(waiters.checked_mul(size_of::<RuntimeReadinessWaiterV1>())?)?
        .checked_add(shared_owner_allocation_bytes_v1::<
            RuntimeReadinessWakeSharedV1,
        >()?)?
        .checked_add(shared_owner_allocation_bytes_v1::<RuntimeReadinessV1>()?)
}

impl RuntimeConstructedV1 {
    pub(super) fn new_inner(
        dimension: ReadinessWorkspaceDimensionV1,
        deadline: Instant,
    ) -> Result<Self, RuntimeReadinessError> {
        let worker_pairs = dimension.into_worker_pairs();
        let (worker_count, waiter_count) =
            readiness_counts(worker_pairs).ok_or(RuntimeReadinessError::CapacityOverflow)?;
        let mut worker_slots = Vec::new();
        worker_slots
            .try_reserve_exact(worker_count)
            .map_err(|_| RuntimeReadinessError::CapacityOverflow)?;
        for worker in 0..worker_pairs {
            for direction in [
                AuditDirection::ClientToUpstream,
                AuditDirection::UpstreamToClient,
            ] {
                worker_slots.push(WorkerReadinessSlotV1::new(
                    WorkerAuditIdentity { worker, direction },
                    AuthorityAtomic::new_u8(SLOT_EXPECTED, RuntimeReadinessProtocol),
                ));
            }
        }
        // All members of this allocation family consume the same issued
        // dimension here; no helper can independently accept a raw capacity.
        let mut waiters = Vec::new();
        waiters
            .try_reserve_exact(waiter_count)
            .map_err(|_| RuntimeReadinessError::CapacityOverflow)?;
        waiters.resize_with(waiter_count, || RuntimeReadinessWaiterV1 {
            core: PendingWakeCoreV1::new(AuthorityAtomic::new_bool(false, WakeCoalescing)),
            thread: AuthorityOnceLock::new(),
        });
        let readiness = Arc::new(RuntimeReadinessV1 {
            core: RuntimeReadinessCoreV1::new(
                AuthorityAtomic::new_u8(RUNTIME_CONSTRUCTED, RuntimeReadinessProtocol),
                AuthorityAtomic::new_u8(SLOT_EXPECTED, RuntimeReadinessProtocol),
                worker_slots.into_boxed_slice(),
            ),
            wake: Arc::new(RuntimeReadinessWakeSharedV1 {
                waiters: waiters.into_boxed_slice(),
            }),
            deadline,
        });
        let mut tokens = Vec::new();
        tokens
            .try_reserve_exact(worker_count)
            .map_err(|_| RuntimeReadinessError::CapacityOverflow)?;
        for (slot, worker) in readiness.core.workers.iter().enumerate() {
            tokens.push(Some(WorkerBootstrapTokenV1 {
                readiness: Some(RetainedReadinessOwnerV1::new(clone_shared_owner(
                    &readiness,
                ))),
                slot,
                identity: worker.identity,
                armed: true,
            }));
        }
        Ok(Self {
            control_plane: Some(ControlPlaneBootstrapTokenV1 {
                readiness: RetainedReadinessOwnerV1::new(clone_shared_owner(&readiness)),
                armed: true,
            }),
            readiness,
            tokens,
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::readiness_workspace_bytes_v1;
    use crate::allocation_test_support::count_allocation_bytes;
    use crate::app_runtime::ReadinessWorkspaceDimensionV1;
    use crate::runtime_support::RuntimeConstructedV1;
    use std::time::Instant;

    #[test]
    fn readiness_dimension_matches_every_actual_heap_allocation() {
        for worker_pairs in [0, 1, 3, 32] {
            let (constructed, bytes) = count_allocation_bytes(|| {
                RuntimeConstructedV1::from_workspace(
                    ReadinessWorkspaceDimensionV1::for_test(worker_pairs),
                    Instant::now(),
                )
            });
            let mut constructed = constructed.expect("checked readiness dimension");
            assert_eq!(Some(bytes), readiness_workspace_bytes_v1(worker_pairs));
            for token in constructed.tokens.iter_mut().flatten() {
                token.finish_activation_failure();
            }
            constructed
                .control_plane
                .as_mut()
                .expect("control owner")
                .finish_activation_failure();
        }
        assert_eq!(readiness_workspace_bytes_v1(usize::MAX), None);
        assert!(
            RuntimeConstructedV1::from_workspace(
                ReadinessWorkspaceDimensionV1::for_test(usize::MAX),
                Instant::now(),
            )
            .is_err()
        );
    }
}
