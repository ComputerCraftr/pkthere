//! A staged topology retains its complete visibility and physical update plan
//! through generation creation; no independently bindable generation escapes.
use super::{
    ActivatedWorkerPublicationGenerationV1, PendingWorkerLifecycleV1, PendingWorkerPublicationV1,
    PreparedWorkerPublicationResourcesV1, RuntimeFailure, WorkerSendPublicationCoordinatorV1,
    preparation::StagedPreparedTopologyV1,
};
use crate::control_plane::IcmpSequenceControlOwnersV1;
use std::mem::ManuallyDrop;

#[must_use = "the complete topology plan must publish or retain its exact owners on fatal exit"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct CompleteTopologyPublicationPlanV1 {
    topology: ManuallyDrop<Option<StagedPreparedTopologyV1>>,
}

impl StagedPreparedTopologyV1 {
    pub(in crate::control_plane) fn publish_worker_generation(
        self,
        coordinator: &mut WorkerSendPublicationCoordinatorV1,
        sequences: &IcmpSequenceControlOwnersV1,
    ) -> Result<PendingWorkerPublicationV1, RuntimeFailure> {
        CompleteTopologyPublicationPlanV1::new(self).publish(coordinator, sequences)
    }
}

impl CompleteTopologyPublicationPlanV1 {
    fn new(topology: StagedPreparedTopologyV1) -> Self {
        Self {
            topology: ManuallyDrop::new(Some(topology)),
        }
    }

    fn publish(
        mut self,
        coordinator: &mut WorkerSendPublicationCoordinatorV1,
        sequences: &IcmpSequenceControlOwnersV1,
    ) -> Result<PendingWorkerPublicationV1, RuntimeFailure> {
        let prepared = coordinator.prepare_generation_with_resources(
            PreparedWorkerPublicationResourcesV1::Topology { sequences },
        )?;
        let topology = self.topology.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "complete topology plan lost its exact staged owner",
            )
        });
        let bound = prepared.bind_complete(PendingWorkerLifecycleV1::Topology(topology))?;
        match bound.activate()? {
            ActivatedWorkerPublicationGenerationV1::Topology { pending } => Ok(pending),
            ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending } => {
                workspace.retire_control_plane();
                let _retained = std::mem::ManuallyDrop::new(pending);
                Err(RuntimeFailure::fatal_static(
                    "complete topology plan produced peer publication evidence",
                ))
            }
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ActivatedWorkerPublicationGenerationV1::Modeled { pending } => {
                let _retained = std::mem::ManuallyDrop::new(pending);
                Err(RuntimeFailure::fatal_static(
                    "complete topology plan produced modeled publication evidence",
                ))
            }
        }
    }
}

impl Drop for CompleteTopologyPublicationPlanV1 {
    #[doc = "pkthere-allocation-owner|complete-topology-plan-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.topology.is_some() {
            super::record_worker_activation_abandonment_v1(15);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CompleteTopologyPublicationPlanV1, StagedPreparedTopologyV1};
    use crate::allocation_test_support::{count_allocations, count_deallocations};

    #[test]
    #[doc = "pkthere-allocation-evidence|complete-topology-plan-abandonment-v1|drop"]
    fn abandoned_topology_plan_retains_pending_retirement_storage() {
        let topology = StagedPreparedTopologyV1::staged_retirement_for_test(0);
        assert_eq!(topology.packet_retirement_flows(), &[0]);
        let plan: CompleteTopologyPublicationPlanV1 =
            CompleteTopologyPublicationPlanV1::new(topology);
        let (((), allocations), deallocations) =
            count_deallocations(|| count_allocations(|| drop(plan)));
        assert_eq!(allocations, 0);
        assert_eq!(deallocations, 0);
    }
}
