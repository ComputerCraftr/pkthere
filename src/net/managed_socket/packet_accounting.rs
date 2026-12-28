//! Actual socket completion stays opaque until its consuming accounting sink.
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_forwarded_packet;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::DiagnosticReasonV1::SocketTransition;
use crate::deferred_observability::publish_worker_reason;
use crate::diagnostics::PacketTraceId;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::payload::PayloadEvent;
use crate::net::session::HandledSendOutcome;
use crate::net::session::HandledSendOutcome::Failed;
use crate::net::session::HandledSendOutcome::Sent;
use crate::net::session::PacketSendFinalityV1;
use crate::net::session::SendTraceKind;
use crate::net::session::SendTraceKind::Forward;
use crate::net::session::SendTraceKind::ReplySessionControl;
use crate::stats::ForwardedPacketStatsEvidenceV1;
use crate::worker_support::StableSendPurposeV1;
use crate::worker_support::{PacketContext, PacketDisposition, log_packet_send_disposition};

#[must_use = "backend send execution must become packet terminal evidence"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct SendOutcome<'destination> {
    event: PacketSendEventIdentityV1,
    c2u: bool,
    backend: ManagedPacketBackendCompletionV1,
    account_success: bool,
    destination: &'destination socket2::SockAddr,
    trace: Option<PacketTraceId>,
    trace_kind: SendTraceKind,
}

#[must_use = "the backend outcome and exact packet context must terminalize together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundSendOutcomeV1<'context, 'destination, 'state, 'stats> {
    outcome: SendOutcome<'destination>,
    context: &'context mut PacketContext<'state, 'stats>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct HandledPacketBackendV1 {
    finality: PacketSendFinalityV1,
    outcome: HandledSendOutcome,
}

impl HandledPacketBackendV1 {
    pub(crate) fn into_parts(self) -> (HandledSendOutcome, PacketSendFinalityV1) {
        (self.outcome, self.finality)
    }
}

#[must_use = "sealed backend stats evidence must become packet finality"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct PacketBackendStatsEvidenceV1 {
    forwarded: Option<ForwardedPacketStatsEvidenceV1>,
}

impl PacketBackendStatsEvidenceV1 {
    pub(crate) fn into_forwarded_stats(self) -> Option<ForwardedPacketStatsEvidenceV1> {
        self.forwarded
    }
}

/// Immutable packet/accounting authority prepared before terminal result
/// classification. Direction, destination, trace semantics, and whether this
/// send may advance forwarding counters move together.
#[must_use = "packet send accounting authority must consume backend evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PacketSendAccountingPermitV1<'destination> {
    event: PacketSendEventIdentityV1,
    c2u: bool,
    account_success: bool,
    destination: &'destination socket2::SockAddr,
    trace: Option<PacketTraceId>,
    trace_kind: SendTraceKind,
}

#[derive(Clone, Copy)]
#[must_use]
pub(crate) struct PacketSendEventIdentityV1 {
    is_user_payload: bool,
    payload_len: usize,
}

impl PacketSendEventIdentityV1 {
    pub(crate) const fn from_event(event: &PayloadEvent<'_>) -> Self {
        Self {
            is_user_payload: event.is_user_payload(),
            payload_len: event.payload_len(),
        }
    }

    pub(crate) const fn is_user_payload(self) -> bool {
        self.is_user_payload
    }

    pub(crate) const fn payload_len(self) -> usize {
        self.payload_len
    }
}

impl<'destination> PacketSendAccountingPermitV1<'destination> {
    pub(crate) const fn retained_c2u(
        event: PacketSendEventIdentityV1,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
        purpose: StableSendPurposeV1,
    ) -> Self {
        Self {
            event,
            c2u: true,
            account_success: purpose.account_success(),
            destination,
            trace,
            trace_kind: Forward,
        }
    }

    const fn c2u_forward_with_accounting(
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
        account_success: bool,
    ) -> Self {
        Self {
            event: PacketSendEventIdentityV1::from_event(event),
            c2u: true,
            account_success,
            destination,
            trace,
            trace_kind: Forward,
        }
    }

    pub(crate) const fn c2u_forward_accounted(
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
    ) -> Self {
        Self::c2u_forward_with_accounting(event, destination, trace, true)
    }

    #[cfg(test)]
    pub(crate) const fn c2u_forward_unaccounted(
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
    ) -> Self {
        Self::retained_c2u(
            PacketSendEventIdentityV1::from_event(event),
            destination,
            trace,
            StableSendPurposeV1::Sync,
        )
    }

    pub(crate) const fn u2c_forward(
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
    ) -> Self {
        Self {
            event: PacketSendEventIdentityV1::from_event(event),
            c2u: false,
            account_success: true,
            destination,
            trace,
            trace_kind: Forward,
        }
    }

    pub(crate) const fn reply_to_client(
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
        trace: Option<PacketTraceId>,
    ) -> Self {
        Self {
            event: PacketSendEventIdentityV1::from_event(event),
            c2u: false,
            account_success: true,
            destination,
            trace,
            trace_kind: ReplySessionControl,
        }
    }

    pub(crate) fn complete_backend(
        self,
        backend: ManagedPacketBackendCompletionV1,
    ) -> SendOutcome<'destination> {
        let Self {
            event,
            c2u,
            account_success,
            destination,
            trace,
            trace_kind,
        } = self;
        SendOutcome {
            event,
            c2u,
            backend,
            account_success,
            destination,
            trace,
            trace_kind,
        }
    }
}

impl<'destination> SendOutcome<'destination> {
    pub(crate) fn bind_context<'context, 'state, 'stats>(
        self,
        context: &'context mut PacketContext<'state, 'stats>,
    ) -> BoundSendOutcomeV1<'context, 'destination, 'state, 'stats> {
        BoundSendOutcomeV1 {
            outcome: self,
            context,
        }
    }
}

impl BoundSendOutcomeV1<'_, '_, '_, '_> {
    pub(crate) fn terminalize(self) -> HandledPacketBackendV1 {
        let BoundSendOutcomeV1 { outcome, context } = self;
        let SendOutcome {
            event,
            c2u,
            backend,
            account_success,
            destination,
            trace,
            trace_kind,
        } = outcome;
        let ManagedPacketBackendCompletionV1 {
            result,
            attempted_at,
            completed_at,
        } = backend;
        let _exact_destination = destination;
        let PacketContext {
            worker_id,
            cfg,
            stats,
            ..
        } = context;
        if cfg.debug_logs.packets {
            publish_worker_reason(
                Debug,
                ProtocolState,
                [
                    u64::from(event.is_user_payload()),
                    u64::try_from(event.payload_len()).unwrap_or(u64::MAX),
                    u64::from(c2u),
                    u64::try_from(*worker_id).unwrap_or(u64::MAX),
                ],
            )
            .discard_observational();
        }

        let handled = match result {
            Ok(result) => {
                #[cfg(any(test, feature = "authority-audit"))]
                if account_success && event.is_user_payload() && trace_kind == Forward {
                    record_forwarded_packet(c2u);
                }
                if cfg.debug_logs.packets {
                    publish_worker_reason(
                        Debug,
                        ProtocolState,
                        [u64::try_from(result.length()).unwrap_or(u64::MAX), 1, 0, 0],
                    )
                    .discard_observational();
                }
                if account_success && let Some(trace) = trace {
                    log_packet_send_disposition(
                        cfg,
                        trace,
                        match trace_kind {
                            Forward => PacketDisposition::Forwarded,
                            ReplySessionControl => PacketDisposition::ReplySessionControl,
                        },
                        result.used_unconnected_send(),
                    );
                }
                Sent {
                    retried_unconnected: false,
                    used_unconnected: result.used_unconnected_send(),
                }
            }
            Err(error) => {
                if cfg.debug_logs.drops {
                    publish_worker_reason(
                        Debug,
                        SocketTransition,
                        [
                            error.raw_os_error().map_or(u64::MAX, |code| {
                                u64::from_ne_bytes(i64::from(code).to_ne_bytes())
                            }),
                            u64::from(event.is_user_payload()),
                            u64::from(c2u),
                            0,
                        ],
                    )
                    .discard_observational();
                }
                if event.is_user_payload() {
                    stats.user_send_error(c2u);
                } else {
                    stats.control_send_error(c2u);
                }
                if let Some(trace) = trace {
                    log_packet_send_disposition(
                        cfg,
                        trace,
                        match trace_kind {
                            Forward => PacketDisposition::SendFailed,
                            ReplySessionControl => PacketDisposition::ReplyFailed,
                        },
                        false,
                    );
                }
                Failed
            }
        };
        let backend_stats_evidence = PacketBackendStatsEvidenceV1 {
            forwarded: if matches!(
                handled,
                crate::net::session::HandledSendOutcome::Sent { .. }
            ) && event.is_user_payload()
            {
                Some(ForwardedPacketStatsEvidenceV1::from_backend_send(
                    c2u,
                    event.payload_len() as u64,
                    attempted_at,
                    completed_at,
                ))
            } else {
                None
            },
        };
        let finality = PacketSendFinalityV1::from_backend_evidence(backend_stats_evidence);
        HandledPacketBackendV1 {
            finality,
            outcome: handled,
        }
    }
}
