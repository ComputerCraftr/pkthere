use super::ReceivedWirePacket;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::flow_state::WorkerFlowSharedV1;
use crate::flow_state::{
    DeferredPeerControl, FlowOwnershipIdV1, ReplyIdHandshakeInvariantError,
    VerifiedTxControlObservationV1,
};
use crate::net::framing_shim::{IcmpTunnelControl, SessionActivated};
use crate::net::icmp_sequence::{BoundReceivedSessionActivationV1, WorkerIcmpSequenceCapabilityV1};
use crate::net::packet_transaction::CLIENT_TO_UPSTREAM;
use crate::net::packet_transaction::PacketDisposition::DropStaleAuthority;
use crate::net::packet_transaction::ReceiveMutationAuthority;
use crate::net::packet_transaction::SocketLeg::ClientFacing;
use crate::net::packet_transaction::SocketLeg::UpstreamFacing;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;

impl<'state, 'pool> ReceivedWirePacket<'state, 'pool> {
    pub(crate) fn into_client_authorized(
        mut self,
        context: &mut ClientWorkerContext<'state>,
        handles: &WorkerSocketBundleV1,
    ) -> ClientAuthorityTransformV1<'state, 'pool> {
        let flow_read = self.flow_read.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("received packet lost its topology-read ownership")
        });
        let current_flow_epoch = context.flow_state.flow_epoch();
        if flow_read.transaction_epoch() == self.authority.flow_epoch
            && self.authority.matches(
                handles,
                ClientFacing,
                current_flow_epoch,
                self.authority.receiver_generation,
            )
        {
            return ClientAuthorityTransformV1::Authorized(ClientAuthorizedPacketV1 {
                packet: self,
                authority: ReceiveMutationAuthority::new(flow_read),
            });
        }
        flow_read.release();
        context.stats.stale_authority_drop(CLIENT_TO_UPSTREAM);
        if let Some(trace) = self.trace() {
            log_packet_disposition(context.cfg, trace, DropStaleAuthority);
        }
        ClientAuthorityTransformV1::Rejected(self)
    }

    pub(crate) fn into_upstream_authorized(
        mut self,
        flow_state: &'state WorkerFlowSharedV1,
        handles: &WorkerSocketBundleV1,
        current_flow_epoch: u64,
    ) -> UpstreamAuthorityTransformV1<'state, 'pool> {
        let flow_read = self.flow_read.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "received packet lost its upstream topology-read ownership",
            )
        });
        if flow_read.transaction_epoch() == self.authority.flow_epoch
            && self.authority.matches(
                handles,
                UpstreamFacing,
                current_flow_epoch,
                self.authority.receiver_generation,
            )
            && flow_state.flow_epoch() == current_flow_epoch
        {
            return UpstreamAuthorityTransformV1::Authorized(UpstreamAuthorizedPacketV1 {
                packet: self,
                flow_read,
                flow_state,
            });
        }
        flow_read.release();
        UpstreamAuthorityTransformV1::Rejected(self)
    }
}

#[must_use]
pub(crate) struct ClientAuthorizedPacketV1<'state, 'pool> {
    packet: ReceivedWirePacket<'state, 'pool>,
    authority: ReceiveMutationAuthority<'state>,
}

#[must_use]
pub(crate) enum ClientAuthorityTransformV1<'state, 'pool> {
    Authorized(ClientAuthorizedPacketV1<'state, 'pool>),
    Rejected(ReceivedWirePacket<'state, 'pool>),
}

impl<'state, 'pool> ClientAuthorizedPacketV1<'state, 'pool> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        ReceivedWirePacket<'state, 'pool>,
        ReceiveMutationAuthority<'state>,
    ) {
        (self.packet, self.authority)
    }
}

#[must_use]
pub(crate) struct UpstreamAuthorizedPacketV1<'state, 'pool> {
    packet: ReceivedWirePacket<'state, 'pool>,
    flow_read: FlowTopologyReadPermitV1<'state>,
    flow_state: &'state WorkerFlowSharedV1,
}

/// A borrowed exact receive owner, not a caller-provided session or flow tuple.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net) struct AuthorizedActivationPacketV1<'a, 'state, 'pool> {
    authorized: &'a UpstreamAuthorizedPacketV1<'state, 'pool>,
    activated: SessionActivated,
    observation: VerifiedTxControlObservationV1<'state>,
}

impl AuthorizedActivationPacketV1<'_, '_, '_> {
    pub(in crate::net) fn matches_completion_owner(&self, owner: FlowOwnershipIdV1) -> bool {
        self.authorized.flow_read.matches_sequence_owner(owner)
            && self
                .authorized
                .packet
                .flow_snapshot
                .upstream_active_session_key
                == Some(self.activated.session_key())
    }

    pub(in crate::net) fn control(&self) -> DeferredPeerControl {
        DeferredPeerControl::SessionActivated {
            control: self.activated,
            observed_at: self.observation.observed_at(),
        }
    }

    pub(in crate::net) fn finish(self) -> Result<(), ReplyIdHandshakeInvariantError> {
        self.observation.finish_session_activation()
    }
}

#[must_use]
pub(crate) enum UpstreamAuthorityTransformV1<'state, 'pool> {
    Authorized(UpstreamAuthorizedPacketV1<'state, 'pool>),
    Rejected(ReceivedWirePacket<'state, 'pool>),
}

impl<'state, 'pool> UpstreamAuthorizedPacketV1<'state, 'pool> {
    /// Capture completion custody before exposing or releasing this exact read.
    /// The returned operation borrows only the worker's sequence owner, so no
    /// topology lease can escape into the later worker wait.
    pub(crate) fn bind_session_activation<'sequence>(
        &mut self,
        sequence: &'sequence WorkerIcmpSequenceCapabilityV1,
    ) -> Option<Result<BoundReceivedSessionActivationV1<'sequence>, ReplyIdHandshakeInvariantError>>
    {
        let icmp = self.packet.admitted().event.icmp_meta().copied()?;
        let IcmpTunnelControl::SessionActivated(activated) = icmp.control()? else {
            return None;
        };
        let observation = match self
            .packet
            .validate_tx_control_observation(self.flow_state, icmp)
        {
            Ok(observation) => observation,
            Err(error) => return Some(Err(error)),
        };
        Some(
            sequence.bind_received_activation(AuthorizedActivationPacketV1 {
                authorized: self,
                activated,
                observation,
            }),
        )
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        ReceivedWirePacket<'state, 'pool>,
        FlowTopologyReadPermitV1<'state>,
    ) {
        (self.packet, self.flow_read)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod activation_tests;

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use crate::allocation_test_support::count_allocations;
    use crate::flow_state::{FlowReaderLane, FlowTopologyV1};
    use crate::net::packet_transaction::ReceiveMutationAuthority;

    #[test]
    #[doc = "pkthere-allocation-supplement|receive-mutation-authority-unwind-retention-v1"]
    #[doc = "pkthere-evidence|receive-mutation-authority-unwind-retention|LIFECYCLE-API-SURFACE-001|production-core|native|net::packet_transaction::receive::authority::tests::unwinding_receive_mutation_authority_allocates_nothing_and_retains_its_lane"]
    fn unwinding_receive_mutation_authority_allocates_nothing_and_retains_its_lane() {
        let topology = FlowTopologyV1::with_reader_lanes(1);
        let lane = FlowReaderLane::new(0);
        let read = topology
            .try_read_lane(lane)
            .expect("acquire receive mutation lane");
        let authority = ReceiveMutationAuthority::new(read);

        let ((), allocations) = count_allocations(|| {
            drop(authority);
        });
        assert_eq!(allocations, 0, "receive mutation abandonment allocated");
        assert!(
            topology.try_read_lane(lane).is_err(),
            "abandonment must fail closed by retaining the exact read lane",
        );
    }

    #[test]
    #[doc = "pkthere-evidence|receive-mutation-authority-panic-retention|LIFECYCLE-API-SURFACE-001|production-core|native|net::packet_transaction::receive::authority::tests::panic_unwind_retains_receive_mutation_lane"]
    fn panic_unwind_retains_receive_mutation_lane() {
        let topology = FlowTopologyV1::with_reader_lanes(1);
        let lane = FlowReaderLane::new(0);
        std::thread::scope(|scope| {
            let actor = scope.spawn(|| {
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire receive mutation lane");
                let _authority = ReceiveMutationAuthority::new(read);
                panic!("modeled receive mutation panic");
            });
            assert!(actor.join().is_err(), "fixture must unwind");
        });
        assert!(
            topology.try_read_lane(lane).is_err(),
            "panic abandonment must never reopen partially mutated state",
        );
    }
}
