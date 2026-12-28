use super::{
    ControlClientFlowTransitionsV1, ControlPlanePreparationV1, PendingWorkerLifecycleV1,
    PendingWorkerPublicationV1, RuntimeFailure, WorkerPublicationGenerationBindingV1,
    WorkerPublicationRetiredPermitV1, preparation,
};
use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::net::sock_mgr::transaction_lock::MANAGER_RESERVATION_TIMEOUT;

impl PendingWorkerPublicationV1 {
    pub(super) fn new(
        lifecycle: PendingWorkerLifecycleV1,
        binding: WorkerPublicationGenerationBindingV1,
    ) -> Self {
        Self {
            lifecycle,
            binding,
            deadline: MonotonicDeadlineV1::after(
                SystemMonotonicClockV1,
                MANAGER_RESERVATION_TIMEOUT,
            ),
        }
    }

    pub(super) fn complete_after_exact_retirement(
        self,
        retirement: WorkerPublicationRetiredPermitV1,
        client_flows: &mut ControlClientFlowTransitionsV1,
        preparation: Option<&mut ControlPlanePreparationV1>,
    ) -> Result<Option<preparation::PublishedTopologyV1>, RuntimeFailure> {
        if retirement.identity != self.binding.identity {
            return Err(RuntimeFailure::fatal_static(
                "worker publication activation received a foreign retirement permit",
            ));
        }
        match self.lifecycle {
            PendingWorkerLifecycleV1::Handshake(publication) => {
                publication.complete().map(|()| None)
            }
            PendingWorkerLifecycleV1::ClientFlow(publication) => {
                publication.complete_after_worker_ack(client_flows)?;
                Ok(None)
            }
            PendingWorkerLifecycleV1::Watchdog(publication) => {
                publication.complete().map(|()| None)
            }
            PendingWorkerLifecycleV1::Topology(publication) => publication
                .complete(preparation.ok_or_else(|| {
                    RuntimeFailure::fatal_static(
                        "prepared topology completion lost its preparation owner",
                    )
                })?)
                .map(Some),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            PendingWorkerLifecycleV1::ModeledGate { gate } => {
                gate.reopen().map_err(|_| {
                    RuntimeFailure::fatal_static("actual model gate changed before retirement")
                })?;
                Ok(None)
            }
        }
    }

    pub(in crate::control_plane) fn deadline_reached(&self) -> bool {
        self.deadline.reached()
    }

    pub(in crate::control_plane) const fn deadline(&self) -> std::time::Instant {
        self.deadline.instant()
    }
}

#[cfg(all(test, not(loom), not(miri)))]
pub(in crate::control_plane::publication) mod weakened_test_support {
    use super::{
        ControlClientFlowTransitionsV1, PendingWorkerLifecycleV1, PendingWorkerPublicationV1,
        RuntimeFailure, WorkerPublicationRetiredPermitV1, preparation,
    };

    /// Exact weakened control: omit only the retirement-identity validation
    /// while exercising the same lifecycle terminal branches.
    pub(in crate::control_plane::publication) fn complete_without_exact_retirement(
        pending: PendingWorkerPublicationV1,
        retirement: WorkerPublicationRetiredPermitV1,
        client_flows: &mut ControlClientFlowTransitionsV1,
    ) -> Result<Option<preparation::PublishedTopologyV1>, RuntimeFailure> {
        // This negative control weakens only identity comparison. It still
        // consumes the exact retirement permit, so the test cannot obtain a
        // second terminal from the omitted validation.
        drop(retirement);
        match pending.lifecycle {
            PendingWorkerLifecycleV1::Handshake(publication) => {
                publication.complete().map(|()| None)
            }
            PendingWorkerLifecycleV1::ClientFlow(publication) => {
                publication.complete_after_worker_ack(client_flows)?;
                Ok(None)
            }
            PendingWorkerLifecycleV1::Watchdog(publication) => {
                publication.complete().map(|()| None)
            }
            PendingWorkerLifecycleV1::Topology(_) => Err(RuntimeFailure::fatal_static(
                "weakened topology publication requires a preparation owner",
            )),
        }
    }
}
