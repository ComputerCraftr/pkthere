use super::{PacketTraceId, ReplyIdHandshakeCommitTokenV1};
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyIdControlSendCompletion {
    RetryScheduled,
    HandshakeAdvanced,
    AcknowledgedLeaseSuperseded,
    ResetWon,
    Stale,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use = "handshake admission must be matched to its exact lifecycle outcome"]
pub(crate) enum ReplyIdHandshakeBegin {
    Started {
        expected_ack_destination_id: u16,
        instance: u64,
        buffered_len: usize,
        buffered_trace: Option<PacketTraceId>,
    },
    PendingReused {
        expected_ack_destination_id: u16,
        instance: u64,
        started_s: u64,
        buffered_len: usize,
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
    Ignored,
}

#[cfg(test)]
impl ReplyIdHandshakeBegin {
    pub(crate) fn assert_started_for_test(self) {
        if !matches!(self, Self::Started { .. }) {
            fatal_invariant_or_shutdown_static("test handshake did not enter the started state");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyIdHandshakeAckIgnored {
    NoPending {
        trigger_trace: Option<PacketTraceId>,
    },
    AlreadyAcked {
        trigger_trace: Option<PacketTraceId>,
    },
    WrongDestinationId {
        expected_ack_destination_id: u16,
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
    WrongInstance {
        expected_instance: u64,
        observed_instance: u64,
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
    UnsentSequence {
        observed_sequence: u16,
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
    CommitInProgress {
        trigger_trace: Option<PacketTraceId>,
    },
    Expired {
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyIdHandshakeAck {
    Matched {
        token: ReplyIdHandshakeCommitTokenV1,
        instance: u64,
        expected_ack_destination_id: u16,
        buffered_len: usize,
        buffered_trace: Option<PacketTraceId>,
        trigger_trace: Option<PacketTraceId>,
    },
    ReserveReady {
        instance: u64,
        expected_ack_destination_id: u16,
        trigger_trace: Option<PacketTraceId>,
    },
    Ignored(ReplyIdHandshakeAckIgnored),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ExpiredReplyIdHandshakeV1 {
    pub(crate) expected_ack_destination_id: u16,
    pub(crate) instance: u64,
    pub(crate) started_s: u64,
    pub(crate) buffered_len: usize,
    pub(crate) buffered_trace: Option<PacketTraceId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct DroppedReplyIdHandshakeV1 {
    pub(crate) expected_ack_destination_id: u16,
    pub(crate) instance: u64,
    pub(crate) buffered_len: usize,
    pub(crate) buffered_trace: Option<PacketTraceId>,
}

#[cfg(test)]
impl DroppedReplyIdHandshakeV1 {
    pub(crate) const fn confirm(self) {}
}
