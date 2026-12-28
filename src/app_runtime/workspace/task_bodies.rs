use super::RuntimeWorkspacePlanV1;
use crate::app_runtime::{
    ClientWorkerTaskV1, DiagnosticPrinterTaskV1, StatsPrinterTaskV1, UpstreamWorkerTaskV1,
};
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;

/// Four task-body families not included in the nested resource arenas. Their
/// boxes are additional physical allocations, even when every field points at
/// separately budgeted storage. Optional printers reserve one body each.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct RemainingTaskBodiesV1 {
    clients: usize,
    upstreams: usize,
    stats: usize,
    diagnostic: usize,
}

impl RemainingTaskBodiesV1 {
    pub(super) const fn new(worker_pairs: usize) -> Self {
        Self {
            clients: worker_pairs,
            upstreams: worker_pairs,
            stats: 1,
            diagnostic: 1,
        }
    }

    pub(super) const fn valid_for(&self, worker_pairs: usize) -> bool {
        self.clients <= worker_pairs
            && self.upstreams <= worker_pairs
            && self.stats <= 1
            && self.diagnostic <= 1
    }
}

pub(super) fn task_body_bytes(worker_pairs: usize) -> io::Result<usize> {
    size_of::<ClientWorkerTaskV1>()
        .checked_add(size_of::<UpstreamWorkerTaskV1>())
        .and_then(|pair| pair.checked_mul(worker_pairs))
        .and_then(|bytes| bytes.checked_add(size_of::<StatsPrinterTaskV1>()))
        .and_then(|bytes| bytes.checked_add(size_of::<DiagnosticPrinterTaskV1>()))
        .ok_or_else(|| io::Error::other("runtime task body storage overflowed"))
}

/// A unique allocation for its exact task type. Callers cannot choose a count,
/// substitute another task type, or create a permit from a raw byte capacity.
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(in crate::app_runtime) struct TaskBodyDimensionV1<T> {
    task: PhantomData<T>,
}

impl<T> TaskBodyDimensionV1<T> {
    fn issue(remaining: &mut usize) -> io::Result<Self> {
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("task body dimension was already consumed"))?;
        Ok(Self { task: PhantomData })
    }

    fn allocate_storage(self) -> Box<MaybeUninit<T>> {
        Box::<T>::new_uninit()
    }

    pub(in crate::app_runtime) fn allocate(self, task: T) -> Box<T> {
        Box::write(self.allocate_storage(), task)
    }
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_client_task(
        &mut self,
    ) -> io::Result<TaskBodyDimensionV1<ClientWorkerTaskV1>> {
        self.validate_internal()?;
        TaskBodyDimensionV1::issue(&mut self.remaining_task_bodies.clients)
    }

    pub(in crate::app_runtime) fn issue_upstream_task(
        &mut self,
    ) -> io::Result<TaskBodyDimensionV1<UpstreamWorkerTaskV1>> {
        self.validate_internal()?;
        TaskBodyDimensionV1::issue(&mut self.remaining_task_bodies.upstreams)
    }

    pub(in crate::app_runtime) fn issue_stats_task(
        &mut self,
    ) -> io::Result<TaskBodyDimensionV1<StatsPrinterTaskV1>> {
        self.validate_internal()?;
        TaskBodyDimensionV1::issue(&mut self.remaining_task_bodies.stats)
    }

    pub(in crate::app_runtime) fn issue_diagnostic_task(
        &mut self,
    ) -> io::Result<TaskBodyDimensionV1<DiagnosticPrinterTaskV1>> {
        self.validate_internal()?;
        TaskBodyDimensionV1::issue(&mut self.remaining_task_bodies.diagnostic)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{RuntimeWorkspacePlanV1, TaskBodyDimensionV1, task_body_bytes};
    use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
    use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
    use crate::net::params::MAX_RECEIVE_CAPTURE;

    fn planned(worker_pairs: usize, mode: WorkerFlowMode) -> RuntimeWorkspacePlanV1 {
        RuntimeWorkspacePlanV1::resolve_dimensions(
            worker_pairs,
            mode,
            MAX_RECEIVE_CAPTURE * worker_pairs * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap()
    }

    fn measured<T>(dimension: TaskBodyDimensionV1<T>) -> usize {
        // Uses the exact production allocation core without fabricating live
        // sockets/obligations or invoking an uninitialized task's destructor.
        let ((storage, bytes), allocations) =
            count_allocations(|| count_allocation_bytes(|| dimension.allocate_storage()));
        assert_eq!(allocations, usize::from(size_of::<T>() != 0));
        assert_eq!(bytes, size_of::<T>());
        drop(storage);
        bytes
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|task-body-workspace-bytes-v1"]
    fn task_body_permits_match_actual_allocations_and_cannot_be_reissued() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            for pairs in [1, 3] {
                let mut plan = planned(pairs, mode);
                let stats_bytes = measured(plan.issue_stats_task().unwrap());
                let diagnostic_bytes = measured(plan.issue_diagnostic_task().unwrap());
                let mut measured_bytes = stats_bytes + diagnostic_bytes;
                for _ in 0..pairs {
                    measured_bytes += measured(plan.issue_client_task().unwrap());
                    measured_bytes += measured(plan.issue_upstream_task().unwrap());
                }
                assert_eq!(measured_bytes, plan.bytes.worker_and_printer_task_bodies);
                assert_eq!(measured_bytes, task_body_bytes(pairs).unwrap());
                assert!(plan.issue_client_task().is_err());
                assert!(plan.issue_upstream_task().is_err());
                assert!(plan.issue_stats_task().is_err());
                assert!(plan.issue_diagnostic_task().is_err());
                plan.validate_internal().unwrap();
            }
        }
    }

    #[test]
    fn task_body_budget_tampering_and_overflow_cannot_mint_permits() {
        let mut plan = planned(1, WorkerFlowMode::SharedFlow);
        plan.bytes.worker_and_printer_task_bodies += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.issue_client_task().is_err());
        assert!(plan.issue_upstream_task().is_err());
        assert!(plan.issue_stats_task().is_err());
        assert!(plan.issue_diagnostic_task().is_err());
        assert_eq!(plan.remaining_task_bodies.clients, 1);
        assert!(task_body_bytes(usize::MAX).is_err());
        let mut plan = planned(1, WorkerFlowMode::SharedFlow);
        plan.remaining_task_bodies.clients = 2;
        assert!(plan.issue_client_task().is_err());
    }
}
