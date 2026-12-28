use super::{
    ArmedRelayReplyV1, RelayReplyRejectionV1, RelayTransportArmPublicationV1,
    RelayTransportObservationPublicationV1,
};
use crate::flow_state::worker_capability::WorkerFlowSharedV1;
#[cfg(test)]
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::{
    AdmittedReplySequenceV1, OutboundDataSendIdentityV1, RelayReplyBindingAuthorityV1,
};
use crate::net::payload::PayloadEvent;
use crate::worker_support::{
    AcquiredRelayTransportPublicationV1, ObservedRelayTransportPublicationV1,
};
use std::time::{Duration, Instant};

impl WorkerFlowSharedV1 {
    fn relay_reply_tick(&self, observed_at: Instant) -> Result<u64, RelayReplyRejectionV1> {
        let nanos = observed_at
            .saturating_duration_since(self.maintenance_origin)
            .as_nanos();
        u64::try_from(nanos).map_err(|_| RelayReplyRejectionV1::GenerationExhausted)
    }

    pub(crate) fn arm_relay_reply(
        &self,
        authority: RelayReplyBindingAuthorityV1,
        origin: AdmittedReplySequenceV1,
        downstream: Option<OutboundDataSendIdentityV1>,
        transport_publication: AcquiredRelayTransportPublicationV1,
        received_at: Instant,
        freshness: Duration,
    ) -> Result<ArmedRelayReplyV1<'_>, RelayReplyRejectionV1> {
        authority.consume();
        let transport_socket = RelayTransportArmPublicationV1::from_acquired_upstream_publication(
            transport_publication,
        )?;
        let deadline_at = received_at
            .checked_add(freshness)
            .ok_or(RelayReplyRejectionV1::GenerationExhausted)?;
        let deadline = self.relay_reply_tick(deadline_at)?;
        let now = self.relay_reply_tick(received_at)?;
        match downstream {
            Some(identity) => self
                .relay_replies
                .arm_keyed(
                    origin,
                    identity.expected_response_session_id(),
                    identity.sequence(),
                    deadline,
                    now,
                )
                .map(ArmedRelayReplyV1::Keyed),
            None => self
                .relay_replies
                .arm_transport(origin, transport_socket, deadline, now)
                .map(ArmedRelayReplyV1::Transport),
        }
    }

    #[cfg(test)]
    pub(crate) fn arm_keyed_relay_reply_for_test(
        &self,
        origin: AdmittedReplySequenceV1,
        downstream_session: SessionId,
        downstream_sequence: u16,
        received_at: Instant,
        freshness: Duration,
    ) -> Result<ArmedRelayReplyV1<'_>, RelayReplyRejectionV1> {
        let deadline_at = received_at
            .checked_add(freshness)
            .ok_or(RelayReplyRejectionV1::GenerationExhausted)?;
        let deadline = self.relay_reply_tick(deadline_at)?;
        let now = self.relay_reply_tick(received_at)?;
        self.relay_replies
            .arm_keyed(
                origin,
                downstream_session,
                downstream_sequence,
                deadline,
                now,
            )
            .map(ArmedRelayReplyV1::Keyed)
    }

    /// Consumes correlation using identity observed from the exact admitted
    /// response event. Production callers cannot independently pair a packet
    /// with session/sequence scalars or select keyed versus transport lookup.
    pub(crate) fn consume_relay_reply_for_event(
        &self,
        event: &PayloadEvent<'_>,
        transport_publication: ObservedRelayTransportPublicationV1,
        observed_at: Instant,
    ) -> Result<AdmittedReplySequenceV1, RelayReplyRejectionV1> {
        let now = self.relay_reply_tick(observed_at)?;
        let transport_socket =
            RelayTransportObservationPublicationV1::from_observed_upstream_publication(
                transport_publication,
            )?;
        match event.icmp_meta() {
            Some(icmp) => self
                .relay_replies
                .consume_keyed(icmp.session_id(), icmp.seq(), now),
            None => self.relay_replies.consume_transport(transport_socket, now),
        }
    }
}
