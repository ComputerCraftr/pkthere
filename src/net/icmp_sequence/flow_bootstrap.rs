use super::IcmpSequenceArenaOwnerV1;
use crate::app_runtime::SequenceArenaDimensionV1;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, sequence_emergency_failure_code};
use crate::flow_state::FlowRuntimeStateV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;
use std::sync::Arc;

/// Construction owns the not-yet-shared flow. Its two directional permits
/// cannot be minted again from the resulting Arc or from a copied flow ID.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct FlowSequenceBootstrapV1 {
    flow: Option<ManuallyDrop<Arc<FlowRuntimeStateV1>>>,
    client: Option<ManuallyDrop<ClientSequenceBootstrapV1>>,
    upstream: Option<ManuallyDrop<UpstreamSequenceBootstrapV1>>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ClientSequenceBootstrapV1 {
    flow: Option<ManuallyDrop<Arc<FlowRuntimeStateV1>>>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct UpstreamSequenceBootstrapV1 {
    flow: Option<ManuallyDrop<Arc<FlowRuntimeStateV1>>>,
}

impl FlowSequenceBootstrapV1 {
    pub(crate) fn new(flow: FlowRuntimeStateV1) -> Self {
        let flow = Arc::new(flow);
        Self {
            client: Some(ManuallyDrop::new(ClientSequenceBootstrapV1 {
                flow: Some(ManuallyDrop::new(clone_shared_owner(&flow))),
            })),
            upstream: Some(ManuallyDrop::new(UpstreamSequenceBootstrapV1 {
                flow: Some(ManuallyDrop::new(clone_shared_owner(&flow))),
            })),
            flow: Some(ManuallyDrop::new(flow)),
        }
    }

    pub(crate) fn into_parts(
        mut self,
    ) -> (
        Arc<FlowRuntimeStateV1>,
        ClientSequenceBootstrapV1,
        UpstreamSequenceBootstrapV1,
    ) {
        // Fields are private and extraction consumes the whole bootstrap.
        if self.flow.is_none() || self.client.is_none() || self.upstream.is_none() {
            fatal_invariant_or_shutdown_static("flow sequence bootstrap lost paired custody");
        }
        let flow = ManuallyDrop::into_inner(self.flow.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("flow sequence bootstrap lost flow")
        }));
        let client = ManuallyDrop::into_inner(self.client.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("flow sequence bootstrap lost client permit")
        }));
        let upstream = ManuallyDrop::into_inner(self.upstream.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("flow sequence bootstrap lost upstream permit")
        }));
        (flow, client, upstream)
    }
}

impl ClientSequenceBootstrapV1 {
    fn flow(&self) -> &Arc<FlowRuntimeStateV1> {
        self.flow.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("client sequence bootstrap lost flow")
        })
    }

    fn finish_constructed(mut self) {
        drop(ManuallyDrop::into_inner(self.flow.take().unwrap_or_else(
            || {
                fatal_invariant_or_shutdown_static(
                    "constructed client sequence bootstrap lost flow",
                )
            },
        )));
    }
}

impl UpstreamSequenceBootstrapV1 {
    fn flow(&self) -> &Arc<FlowRuntimeStateV1> {
        self.flow.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream sequence bootstrap lost flow")
        })
    }

    fn finish_constructed(mut self) {
        drop(ManuallyDrop::into_inner(self.flow.take().unwrap_or_else(
            || {
                fatal_invariant_or_shutdown_static(
                    "constructed upstream sequence bootstrap lost flow",
                )
            },
        )));
    }
}

impl IcmpSequenceArenaOwnerV1 {
    pub(crate) fn new_client_from_bootstrap(
        bootstrap: ClientSequenceBootstrapV1,
        dimension: SequenceArenaDimensionV1,
    ) -> Self {
        let arena = Self::new_prepared_with_reply_wake(dimension, bootstrap.flow(), 0);
        bootstrap.finish_constructed();
        arena
    }

    pub(crate) fn new_upstream_from_bootstrap(
        bootstrap: UpstreamSequenceBootstrapV1,
        dimension: SequenceArenaDimensionV1,
    ) -> Self {
        let arena = Self::new_prepared_with_reply_wake(dimension, bootstrap.flow(), 1);
        bootstrap.finish_constructed();
        arena
    }
}

fn retain_abandoned_bootstrap() {
    #[cfg(not(test))]
    latch_emergency_failure_code(sequence_emergency_failure_code(31));
}

impl Drop for FlowSequenceBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-flow-bootstrap-paired-drop|drop"]
    fn drop(&mut self) {
        if self.flow.is_some() || self.client.is_some() || self.upstream.is_some() {
            retain_abandoned_bootstrap();
        }
    }
}

impl Drop for ClientSequenceBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-flow-bootstrap-client-drop|drop"]
    fn drop(&mut self) {
        if self.flow.is_some() {
            retain_abandoned_bootstrap();
        }
    }
}

impl Drop for UpstreamSequenceBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-flow-bootstrap-upstream-drop|drop"]
    fn drop(&mut self) {
        if self.flow.is_some() {
            retain_abandoned_bootstrap();
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{FlowRuntimeStateV1, FlowSequenceBootstrapV1, IcmpSequenceArenaOwnerV1};
    use crate::allocation_test_support::{count_allocations, count_deallocations};
    use crate::app_runtime::SequenceArenaDimensionV1;
    use crate::net::framing_shim::SessionId;
    use crate::net::icmp_sequence::{
        IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1, claim_prepared_outbound_session,
        install_outbound_request_session,
    };
    use crate::net::packet_transaction::StableProtocolReservationV1;
    use std::ptr::eq;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-flow-bootstrap-paired-drop|drop"]
    fn abandoned_paired_bootstrap_retains_all_three_exact_flow_handles() {
        let bootstrap = FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new());
        let weak = Arc::downgrade(bootstrap.flow.as_deref().unwrap());
        assert_eq!(weak.strong_count(), 3);
        let (((), frees), allocations) =
            count_allocations(|| count_deallocations(|| drop(bootstrap)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(weak.strong_count(), 3);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-flow-bootstrap-client-drop|drop"]
    fn abandoned_client_permit_retains_flow_after_upstream_construction() {
        let (flow, client, upstream) =
            FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new()).into_parts();
        let weak = Arc::downgrade(&flow);
        let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).unwrap();
        let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(1, replay).unwrap();
        let _arena = IcmpSequenceArenaOwnerV1::new_upstream_from_bootstrap(
            upstream,
            SequenceArenaDimensionV1::for_test(1, completion, replay),
        );
        assert_eq!(weak.strong_count(), 2);
        let (((), frees), allocations) = count_allocations(|| count_deallocations(|| drop(client)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(weak.strong_count(), 2);
        drop(flow);
        assert_eq!(weak.strong_count(), 1);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-flow-bootstrap-upstream-drop|drop"]
    fn abandoned_upstream_permit_retains_flow_after_client_construction() {
        let (flow, client, upstream) =
            FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new()).into_parts();
        let weak = Arc::downgrade(&flow);
        let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).unwrap();
        let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(1, replay).unwrap();
        let _arena = IcmpSequenceArenaOwnerV1::new_client_from_bootstrap(
            client,
            SequenceArenaDimensionV1::for_test(1, completion, replay),
        );
        assert_eq!(weak.strong_count(), 2);
        let (((), frees), allocations) =
            count_allocations(|| count_deallocations(|| drop(upstream)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(weak.strong_count(), 2);
        drop(flow);
        assert_eq!(weak.strong_count(), 1);
    }

    #[test]
    fn paired_bootstrap_reuses_one_directional_arena_across_shared_workers() {
        let (flow, client, upstream) =
            FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new()).into_parts();
        let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).unwrap();
        let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(2, replay).unwrap();
        let client = IcmpSequenceArenaOwnerV1::new_client_from_bootstrap(
            client,
            SequenceArenaDimensionV1::for_test(1, completion, replay),
        );
        let upstream = IcmpSequenceArenaOwnerV1::new_upstream_from_bootstrap(
            upstream,
            SequenceArenaDimensionV1::for_test(1, completion, replay),
        );
        assert_eq!(
            Arc::strong_count(&flow),
            1,
            "both successful constructors release only their own bootstrap handles"
        );
        let session = SessionId::for_tests();
        install_outbound_request_session(&client, session).unwrap();
        install_outbound_request_session(&upstream, session).unwrap();
        let first = client.worker_capability();
        let second = client.worker_capability();
        let reverse = upstream.worker_capability();
        assert!(eq(first.tx(), second.tx()));
        assert!(!eq(first.tx(), reverse.tx()));
        assert_eq!(first.tx().flow_owner, flow.ownership_id());
        assert_eq!(reverse.tx().flow_owner, flow.ownership_id());
        for (worker, expected_sequence) in [(&first, 0), (&second, 1), (&reverse, 0)] {
            let reservation = claim_prepared_outbound_session(worker, session)
                .unwrap()
                .acquire_protocol()
                .unwrap();
            assert_eq!(reservation.sequence(), expected_sequence);
            assert!(
                reservation
                    .arm_data_evidence()
                    .unwrap()
                    .complete_success_for_test()
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(client.retire_outbound_sessions(&[session]), 1);
        assert_eq!(upstream.retire_outbound_sessions(&[session]), 1);
        first.retire_control_plane();
        second.retire_control_plane();
        reverse.retire_control_plane();
    }
}
