//! Supervisor inventory allocation consumes one whole-runtime plan dimension.
use super::supervisor::{NeverStartedTaskCancellationReceiptV1, StartupTaskTransferV1};
use super::{
    RuntimeStopCoreV1, ShutdownControllerV1, SupervisedThread, SupervisorWakeSharedV1,
    ThreadSupervisorV1, WorkerOutcomeSlot,
};
use crate::app_runtime::SupervisorInventoryDimensionV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::AuditThreadRecord;
use crate::authority::{
    WorkerAuditIdentity, WorkerAuditRegistry, shared_owner_allocation_bytes_v1,
};
use std::io;

pub(crate) fn supervisor_inventory_bytes_v1(threads: usize, audit_workers: usize) -> Option<usize> {
    let bytes = threads
        .checked_mul(size_of::<SupervisedThread>())?
        .checked_add(threads.checked_mul(size_of::<std::sync::Arc<StartupTaskTransferV1>>())?)?
        .checked_add(
            threads.checked_mul(shared_owner_allocation_bytes_v1::<StartupTaskTransferV1>()?)?,
        )?
        .checked_add(threads.checked_mul(size_of::<NeverStartedTaskCancellationReceiptV1>())?)?
        .checked_add(audit_workers.checked_mul(size_of::<WorkerAuditIdentity>())?)?;
    #[cfg(any(test, feature = "authority-audit"))]
    let bytes = bytes.checked_add(threads.checked_mul(size_of::<AuditThreadRecord>())?)?;
    Some(bytes)
}

/// The shutdown constructor reserves one main slot plus worker outcome slots,
/// three shared allocations, and the feature-realized audit registry.
pub(crate) fn shutdown_workspace_bytes_v1(thread_slots: usize) -> Option<usize> {
    thread_slots
        .checked_sub(1)?
        .checked_mul(size_of::<WorkerOutcomeSlot>())?
        .checked_add(shared_owner_allocation_bytes_v1::<ShutdownControllerV1>()?)?
        .checked_add(shared_owner_allocation_bytes_v1::<RuntimeStopCoreV1>()?)?
        .checked_add(shared_owner_allocation_bytes_v1::<SupervisorWakeSharedV1>()?)?
        .checked_add(WorkerAuditRegistry::bootstrap_workspace_bytes(
            thread_slots,
        )?)
}

#[doc = "pkthere-semantic-classification|manual-resource-owner"]
#[must_use = "reserved supervisor storage must transfer to the supervisor owner"]
struct SupervisorInventoryStorageV1 {
    threads: Vec<SupervisedThread>,
    startup_transfers: Vec<std::sync::Arc<StartupTaskTransferV1>>,
    never_started_cancellations: Vec<NeverStartedTaskCancellationReceiptV1>,
    audit_workers: Vec<WorkerAuditIdentity>,
    #[cfg(any(test, feature = "authority-audit"))]
    audit_records: Vec<AuditThreadRecord>,
}

impl SupervisorInventoryStorageV1 {
    fn allocate(dimension: SupervisorInventoryDimensionV1) -> io::Result<Self> {
        let (threads, audit_workers) = dimension.into_capacities();
        let mut storage = Self {
            threads: Vec::new(),
            startup_transfers: Vec::new(),
            never_started_cancellations: Vec::new(),
            audit_workers: Vec::new(),
            #[cfg(any(test, feature = "authority-audit"))]
            audit_records: Vec::new(),
        };
        storage
            .threads
            .try_reserve_exact(threads)
            .map_err(|_| io::Error::other("could not reserve supervised thread inventory"))?;
        storage
            .startup_transfers
            .try_reserve_exact(threads)
            .map_err(|_| io::Error::other("could not reserve startup transfer inventory"))?;
        for _ in 0..threads {
            storage
                .startup_transfers
                .push(std::sync::Arc::new(StartupTaskTransferV1::new()));
        }
        storage
            .audit_workers
            .try_reserve_exact(audit_workers)
            .map_err(|_| io::Error::other("could not reserve forwarding audit inventory"))?;
        storage
            .never_started_cancellations
            .try_reserve_exact(threads)
            .map_err(|_| {
                io::Error::other("could not reserve never-started cancellation receipts")
            })?;
        #[cfg(any(test, feature = "authority-audit"))]
        storage
            .audit_records
            .try_reserve_exact(threads)
            .map_err(|_| io::Error::other("could not reserve terminal audit record storage"))?;
        Ok(storage)
    }
}

impl ThreadSupervisorV1 {
    pub(crate) fn reserve_runtime_capacity(
        &mut self,
        dimension: SupervisorInventoryDimensionV1,
    ) -> io::Result<()> {
        if self.threads.capacity() != 0
            || !self.startup_transfers.is_empty()
            || self.never_started_cancellations.capacity() != 0
            || self.expected_audit_workers.capacity() != 0
        {
            return Err(io::Error::other(
                "supervisor inventories were already allocated",
            ));
        }
        let storage = SupervisorInventoryStorageV1::allocate(dimension)?;
        *self.threads = storage.threads;
        // SAFETY: capacity installation happens once before any child can
        // borrow the initially empty transfer slice.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.startup_transfers) };
        self.startup_transfers =
            std::mem::ManuallyDrop::new(storage.startup_transfers.into_boxed_slice());
        *self.never_started_cancellations = storage.never_started_cancellations;
        *self.expected_audit_workers = storage.audit_workers;
        #[cfg(any(test, feature = "authority-audit"))]
        {
            *self.audit_records = storage.audit_records;
        }
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{
        ShutdownControllerV1, SupervisorInventoryStorageV1, shutdown_workspace_bytes_v1,
        supervisor_inventory_bytes_v1,
    };
    use crate::allocation_test_support::count_allocation_bytes;
    use crate::app_runtime::SupervisorInventoryDimensionV1;

    #[test]
    #[doc = "pkthere-evidence|shutdown-workspace-constructor-equality|RUNTIME-WORKSPACE-PLAN-001|production-core|native|runtime_support::supervisor_workspace::tests::shutdown_bootstrap_allocates_the_exact_planned_shared_and_slot_storage"]
    fn shutdown_bootstrap_allocates_the_exact_planned_shared_and_slot_storage() {
        for slots in [1, 2, 9, 25] {
            let ((shutdown, wake), allocated) = count_allocation_bytes(|| {
                ShutdownControllerV1::bootstrap(slots).expect("planned shutdown storage")
            });
            assert_eq!(shutdown.worker_outcomes.len(), slots - 1);
            assert_eq!(Some(allocated), shutdown_workspace_bytes_v1(slots));
            drop(wake.0.transfer());
            drop(shutdown);
        }
        assert_eq!(shutdown_workspace_bytes_v1(0), None);
        assert_eq!(shutdown_workspace_bytes_v1(usize::MAX), None);
    }

    #[test]
    #[doc = "pkthere-evidence|supervisor-workspace-constructor-equality|RUNTIME-WORKSPACE-PLAN-001|production-core|native|runtime_support::supervisor_workspace::tests::supervisor_inventory_allocates_the_exact_planned_entry_widths"]
    fn supervisor_inventory_allocates_the_exact_planned_entry_widths() {
        for (threads, workers) in [(1, 0), (9, 4), (25, 20)] {
            let dimension = SupervisorInventoryDimensionV1::for_test(threads, workers);
            let (storage, allocated) = count_allocation_bytes(|| {
                SupervisorInventoryStorageV1::allocate(dimension).expect("planned inventory")
            });
            assert_eq!(storage.threads.capacity(), threads);
            assert_eq!(storage.never_started_cancellations.capacity(), threads);
            assert_eq!(storage.audit_workers.capacity(), workers);
            assert_eq!(storage.audit_records.capacity(), threads);
            assert_eq!(
                Some(allocated),
                supervisor_inventory_bytes_v1(threads, workers)
            );
        }
        assert!(supervisor_inventory_bytes_v1(usize::MAX, 1).is_none());
        assert!(supervisor_inventory_bytes_v1(1, usize::MAX).is_none());
    }
}
