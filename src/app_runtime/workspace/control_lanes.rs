use super::RuntimeWorkspacePlanV1;
use crate::cli::MAX_WORKER_PAIRS;
#[cfg(all(test, not(loom), not(miri)))]
use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
#[cfg(all(test, not(loom), not(miri)))]
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::runtime_support::RuntimeFailure;
use std::io;

/// The five packet-control allocation families, issued together exactly once.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlLaneWorkspaceDimensionsV1 {
    pub(crate) client_flow: ClientFlowLaneDimensionV1,
    pub(crate) stale_association: StaleAssociationLaneDimensionV1,
    pub(crate) deferred_upstream: DeferredUpstreamLaneDimensionV1,
    pub(crate) tx_pool: TxPoolLaneDimensionV1,
    pub(crate) rx: RxControlLaneDimensionV1,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use = "lane shape must be consumed by checked workspace accounting"]
struct LaneShapeV1 {
    worker_pairs: usize,
    slots: usize,
}

impl LaneShapeV1 {
    fn into_slots(self, directions: usize) -> Result<usize, RuntimeFailure> {
        if !(1..=MAX_WORKER_PAIRS).contains(&self.worker_pairs)
            || self.worker_pairs.checked_mul(directions) != Some(self.slots)
        {
            return Err(RuntimeFailure::fatal_static(
                "control lane dimension differs from its planned ownership domain",
            ));
        }
        Ok(self.slots)
    }
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ClientFlowLaneDimensionV1(LaneShapeV1);

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct StaleAssociationLaneDimensionV1(LaneShapeV1);

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct DeferredUpstreamLaneDimensionV1(LaneShapeV1);

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct TxPoolLaneDimensionV1(LaneShapeV1);

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct RxControlLaneDimensionV1(LaneShapeV1);

impl ClientFlowLaneDimensionV1 {
    pub(crate) fn into_slots(self) -> Result<usize, RuntimeFailure> {
        self.0.into_slots(1)
    }
}

impl StaleAssociationLaneDimensionV1 {
    pub(crate) fn into_slots(self) -> Result<usize, RuntimeFailure> {
        self.0.into_slots(2)
    }
}

impl DeferredUpstreamLaneDimensionV1 {
    pub(crate) fn into_slots(self) -> Result<usize, RuntimeFailure> {
        self.0.into_slots(2)
    }
}

impl TxPoolLaneDimensionV1 {
    pub(crate) fn into_slots(self) -> Result<usize, RuntimeFailure> {
        self.0.into_slots(2)
    }
}

impl RxControlLaneDimensionV1 {
    pub(crate) fn into_slots(self) -> Result<usize, RuntimeFailure> {
        self.0.into_slots(1)
    }
}

impl ControlLaneWorkspaceDimensionsV1 {
    fn checked(worker_pairs: usize, forwarders: usize) -> io::Result<Self> {
        if !(1..=MAX_WORKER_PAIRS).contains(&worker_pairs)
            || worker_pairs.checked_mul(2) != Some(forwarders)
        {
            return Err(io::Error::other(
                "control lane topology is not a checked worker topology",
            ));
        }
        let pairs = || LaneShapeV1 {
            worker_pairs,
            slots: worker_pairs,
        };
        let directions = || LaneShapeV1 {
            worker_pairs,
            slots: forwarders,
        };
        Ok(Self {
            client_flow: ClientFlowLaneDimensionV1(pairs()),
            stale_association: StaleAssociationLaneDimensionV1(directions()),
            deferred_upstream: DeferredUpstreamLaneDimensionV1(directions()),
            tx_pool: TxPoolLaneDimensionV1(directions()),
            rx: RxControlLaneDimensionV1(pairs()),
        })
    }

    #[cfg(all(test, not(loom), not(miri)))]
    pub(crate) fn for_test(worker_pairs: usize, mode: WorkerFlowMode) -> Self {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            worker_pairs,
            mode,
            MAX_RECEIVE_CAPTURE
                .checked_mul(worker_pairs)
                .unwrap()
                .checked_mul(2)
                .unwrap(),
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("actual control-lane workspace plan");
        plan.issue_control_lane_dimensions()
            .expect("one planned control-lane family")
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{ControlLaneWorkspaceDimensionsV1, RuntimeWorkspacePlanV1};
    use crate::allocation_test_support::count_allocations;
    use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
    use crate::control_plane::{
        client_flow_transition_lanes_from_workspace_v1,
        deferred_upstream_control_lanes_from_workspace_v1, pending_control_wake_v1,
        rx_control_lanes_from_workspace_v1, stale_association_transition_lanes_from_workspace_v1,
        tx_pool_control_lanes_from_workspace_v1,
    };
    use crate::net::params::MAX_RECEIVE_CAPTURE;

    #[test]
    fn control_lane_dimensions_are_issued_once_in_the_exact_five_domains() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
                3,
                mode,
                MAX_RECEIVE_CAPTURE * 6,
                false,
                default_icmp_ready_session_target(),
                0,
            )
            .unwrap();
            let dimensions = plan.issue_control_lane_dimensions().unwrap();
            assert!(plan.issue_control_lane_dimensions().is_err());
            assert_eq!(dimensions.client_flow.into_slots().unwrap(), 3);
            assert_eq!(dimensions.rx.into_slots().unwrap(), 3);
            assert_eq!(dimensions.stale_association.into_slots().unwrap(), 6);
            assert_eq!(dimensions.deferred_upstream.into_slots().unwrap(), 6);
            assert_eq!(dimensions.tx_pool.into_slots().unwrap(), 6);
            plan.validate_internal().unwrap();
        }
        assert!(ControlLaneWorkspaceDimensionsV1::checked(0, 0).is_err());
        assert!(ControlLaneWorkspaceDimensionsV1::checked(1, 1).is_err());
        assert!(ControlLaneWorkspaceDimensionsV1::checked(usize::MAX, 1).is_err());
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|control-lane-invalid-shape-v1"]
    fn all_five_constructors_reject_corrupted_shapes_before_allocation() {
        let mut dimensions =
            ControlLaneWorkspaceDimensionsV1::for_test(1, WorkerFlowMode::SharedFlow);
        dimensions.client_flow.0.slots = 2;
        dimensions.rx.0.slots = 2;
        dimensions.stale_association.0.slots = 1;
        dimensions.deferred_upstream.0.slots = 1;
        dimensions.tx_pool.0.slots = 1;
        let (wake, _consumer) = pending_control_wake_v1();
        let ((client, rx, stale, deferred, pool), allocations) = count_allocations(|| {
            (
                client_flow_transition_lanes_from_workspace_v1(dimensions.client_flow, &[], &wake),
                rx_control_lanes_from_workspace_v1(dimensions.rx, &wake),
                stale_association_transition_lanes_from_workspace_v1(
                    dimensions.stale_association,
                    &wake,
                ),
                deferred_upstream_control_lanes_from_workspace_v1(
                    dimensions.deferred_upstream,
                    &wake,
                ),
                tx_pool_control_lanes_from_workspace_v1(dimensions.tx_pool, &wake),
            )
        });
        assert!(
            client.is_err() && rx.is_err() && stale.is_err() && deferred.is_err() && pool.is_err()
        );
        assert_eq!(allocations, 0);
        wake.terminal_release();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|control-lane-flow-count-mismatch-v1"]
    fn client_flow_constructor_rejects_foreign_inventory_before_allocation() {
        let dimensions = ControlLaneWorkspaceDimensionsV1::for_test(1, WorkerFlowMode::SharedFlow);
        let (wake, _consumer) = pending_control_wake_v1();
        let (result, allocations) = count_allocations(|| {
            client_flow_transition_lanes_from_workspace_v1(dimensions.client_flow, &[], &wake)
        });
        assert!(result.is_err());
        assert_eq!(allocations, 0);
        wake.terminal_release();
    }
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_control_lane_dimensions(
        &mut self,
    ) -> io::Result<ControlLaneWorkspaceDimensionsV1> {
        self.validate_internal()?;
        if !self.unissued_control_lanes {
            return Err(io::Error::other(
                "control lane dimensions were already consumed",
            ));
        }
        let dimensions =
            ControlLaneWorkspaceDimensionsV1::checked(self.worker_pairs, self.forwarding_threads)?;
        self.unissued_control_lanes = false;
        Ok(dimensions)
    }
}
