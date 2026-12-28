#[cfg(test)]
use super::{CompletedDeferredPeerControlV1, RekeyRequired};
use super::{IcmpSequenceTxArenaV1, TransmitSequenceWindow, session_binding};
use crate::authority::AuthorityScope;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::authority::tags::ProtocolTransmit;
#[cfg(test)]
use crate::flow_state::DeferredPeerControl;
#[cfg(test)]
use crate::net::icmp_sequence::OutboundDataSendCompletionV1;
use std::mem::ManuallyDrop;

pub(crate) struct OutboundReplySequence {
    pub(super) sequence: u16,
    pub(super) _authority: AuthorityScope<ProtocolTransmit>,
}

impl OutboundReplySequence {
    #[inline]
    pub(in crate::net) const fn framing_sequence(&self) -> u16 {
        self.sequence
    }

    /// Consumes the packet-bound reply sequence after its enclosing backend
    /// transaction has produced terminal syscall evidence.
    pub(in crate::net) fn terminal_release(self) {
        self._authority.terminal_release();
    }
}

#[must_use = "armed ICMP data evidence must be completed or dropped as a failed send"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ArmedOutboundDataSequenceV1<'session> {
    pub(super) arena: &'session IcmpSequenceTxArenaV1,
    pub(super) window_index: usize,
    pub(super) sequence: u16,
    pub(super) session: &'session TransmitSequenceWindow,
    pub(super) binding: Option<
        ManuallyDrop<
            session_binding::SessionBindingLeaseV1<
                'session,
                session_binding::ProductionSessionBindingAtomic,
            >,
        >,
    >,
    pub(super) completion: Option<ManuallyDrop<super::ProductionArmedCompletionV1<'session>>>,
    pub(super) authority: Option<ManuallyDrop<AuthorityScope<ProtocolTransmit>>>,
}

pub(super) use super::transmit_completion_window::BoundArmedOutboundDataSequenceV1;

impl ArmedOutboundDataSequenceV1<'_> {
    #[cfg(test)]
    pub(crate) fn complete_success_for_test(
        self,
    ) -> Result<Option<DeferredPeerControl>, RekeyRequired> {
        self.complete_success_with_control_for_test()
            .map(|control| control.map(CompletedDeferredPeerControlV1::into_control_for_test))
    }

    #[cfg(test)]
    pub(crate) fn complete_success_with_control_for_test(
        self,
    ) -> Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired> {
        BoundArmedOutboundDataSequenceV1::bind(self, OutboundDataSendCompletionV1::modeled_sent())
            .terminalize()
    }

    #[cfg(test)]
    pub(crate) fn complete_failure_for_test(
        self,
    ) -> Result<Option<DeferredPeerControl>, RekeyRequired> {
        BoundArmedOutboundDataSequenceV1::bind(self, OutboundDataSendCompletionV1::modeled_failed())
            .terminalize()
            .map(|control| control.map(CompletedDeferredPeerControlV1::into_control_for_test))
    }
}

impl Drop for ArmedOutboundDataSequenceV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-armed-data-armedoutbounddatasequence-drop|drop"]
    fn drop(&mut self) {
        // Abandonment never performs the normal completion protocol. The
        // supervisor owns fatal finality and the armed slot remains retained.
        if self.binding.is_some() || self.completion.is_some() || self.authority.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(1));
        }
    }
}
