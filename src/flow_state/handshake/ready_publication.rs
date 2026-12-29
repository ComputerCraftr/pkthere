use super::{FlowSessionState, Instant, PacketTraceId, ReplyIdHandshakeAck};
use crate::flow_state::{ReadySession, ReserveReplyIdHandshake, SessionKey};

/// Borrow the exact owner until accounting has consumed this publication.
/// No caller can supply a timestamp or pair it with a different pool.
#[must_use]
struct ReadyPublishedEvidenceV1<'a> {
    sessions: &'a mut FlowSessionState,
    key: SessionKey,
    published_at: Instant,
    ack_latency_ns: u128,
    destination: u16,
}

pub(super) fn publish(
    sessions: &mut FlowSessionState,
    observed_at: Instant,
    trigger_trace: Option<PacketTraceId>,
) -> ReplyIdHandshakeAck {
    let Some(ReserveReplyIdHandshake {
        expected_ack_destination_id,
        session_key,
        started_at,
        control,
        ..
    }) = sessions.upstream_pool.upstream_reserve_handshake.take()
    else {
        crate::runtime_support::fatal_invariant_or_shutdown(format_args!(
            "validated reserve lost under session authority"
        ));
    };
    // The ACK can belong to an earlier attempt. Fence a leased retry before
    // its control is recycled: by the time it returns, even the ready entry
    // may have been promoted and subsequently drained.
    if control.in_flight() {
        sessions.invalidate_control_leases();
    }
    sessions.upstream_pool.recycle_control_send(control);
    // One outstanding candidate. Ordinals restart at zero on rollover.
    sessions
        .upstream_pool
        .upstream_ready_sessions
        .push_back(ReadySession { session_key });
    sessions.publish_upstream_pool_change();
    // The queue and epoch are committed under one session lock. Measure the
    // commit here, before another handoff can consume this entry.
    ReadyPublishedEvidenceV1 {
        sessions,
        key: session_key,
        published_at: Instant::now(),
        ack_latency_ns: observed_at.saturating_duration_since(started_at).as_nanos(),
        destination: expected_ack_destination_id,
    }
    .finish(trigger_trace)
}

impl ReadyPublishedEvidenceV1<'_> {
    fn finish(self, trigger_trace: Option<PacketTraceId>) -> ReplyIdHandshakeAck {
        let pool = &mut self.sessions.upstream_pool;
        let metrics = &mut self.sessions.metrics;
        let elapsed = |start| {
            self.published_at
                .saturating_duration_since(start)
                .as_nanos()
        };
        metrics.candidate_negotiation_latency_ns_total = metrics
            .candidate_negotiation_latency_ns_total
            .saturating_add(self.ack_latency_ns);
        metrics.candidate_negotiations_completed =
            metrics.candidate_negotiations_completed.saturating_add(1);
        if let Some(last) = pool.last_ready_publication.replace(self.published_at) {
            metrics.max_ready_gap_ns = metrics.max_ready_gap_ns.max(elapsed(last));
        }
        let due = pool.replenishment_due.take().unwrap_or(self.published_at);
        metrics.max_replenishment_ns = metrics.max_replenishment_ns.max(elapsed(due));
        if pool.upstream_ready_sessions.len() < pool.session_pool_target {
            pool.replenishment_due = Some(self.published_at);
        }
        ReplyIdHandshakeAck::ReserveReady {
            instance: self.key.session_id().get(),
            expected_ack_destination_id: self.destination,
            trigger_trace,
        }
    }
}
