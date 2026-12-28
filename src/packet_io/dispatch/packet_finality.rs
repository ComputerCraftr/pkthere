use self::finality::C2uDispatchTerminalV1;
use super::{
    BoundPayloadEventBackendV1, PacketContext, PacketTraceId, PayloadSendFailureV1,
    PayloadSendResult, StableSendPurposeV1, StableSendResourcesV1, SyncSendAttemptV1,
    SyncSendFailureEvidenceV1, UserPayloadRoute, WorkerSendCapabilityV1, WorkerSocketBundleV1,
    record_user_payload_route, reply_id_negotiation_for_c2u,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::control_plane::WorkerSyncPayloadPermitV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticLevelV1::Warning;
use crate::deferred_observability::DiagnosticReasonV1::ProtocolState;
use crate::deferred_observability::publish_worker_reason;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::SequenceAdmissionError;
use crate::net::icmp_sequence::SequenceAdmissionError::WrongSession;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::bind_admitted_reply_sequence;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::payload::BoundPacketStatsObligationV1;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::session::BoundPacketSendTransactionV1;
use crate::net::session::CompletedPacketSendV1;
use crate::net::session::CompletedPacketWithoutSendV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;

#[must_use = "the exact pre-bound packet/backend operation must be executed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedPacketBackendSendV1<'a, 'state, 'stats, 'flow, Owner>
where
    Owner: PacketSendOwnerV1,
{
    bound: std::mem::ManuallyDrop<Option<BoundPacketSendTransactionV1<'state, 'stats, Owner>>>,
    handles: &'a WorkerSocketBundleV1,
    send_capability: &'a mut WorkerSendCapabilityV1,
    upstream_sequence_capability: &'a WorkerIcmpSequenceCapabilityV1,
    relay_reply_origin: Option<AdmittedReplySequenceV1>,
    trace: Option<PacketTraceId>,
    purpose: StableSendPurposeV1,
    stable_permit: std::mem::ManuallyDrop<Option<StableForwardPermitV1<'flow>>>,
}

/// One received packet and the reply origin derived from that packet's own
/// admitted ICMP identity. The origin cannot be supplied independently.
#[must_use = "the packet-bound relay origin must enter its exact backend transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PacketBoundRelayReplyV1<Owner>
where
    Owner: PacketSendOwnerV1,
{
    packet: PacketSendTransactionV1<Owner>,
    origin: AdmittedReplySequenceV1,
}

impl WorkerIcmpSequenceCapabilityV1 {
    /// Admits and binds the packet's own reply identity in one operation on
    /// the exact worker capability. No independently pairable origin permit
    /// is exposed to the caller.
    pub(crate) fn bind_packet_relay_reply<Owner>(
        &self,
        packet: PacketSendTransactionV1<Owner>,
    ) -> Result<
        PacketBoundRelayReplyV1<Owner>,
        (PacketSendTransactionV1<Owner>, SequenceAdmissionError),
    >
    where
        Owner: PacketSendOwnerV1,
    {
        let origin = match packet.event().icmp_meta() {
            Some(icmp) => bind_admitted_reply_sequence(self, icmp),
            None => Err(WrongSession),
        };
        match origin {
            Ok(origin) => Ok(PacketBoundRelayReplyV1 { packet, origin }),
            Err(error) => Err((packet, error)),
        }
    }
}

#[must_use = "packet backend authorities must enter the prepared transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PacketBackendSendInputsV1<'a, 'flow> {
    pub(crate) handles: &'a WorkerSocketBundleV1,
    pub(crate) send_capability: &'a mut WorkerSendCapabilityV1,
    pub(crate) upstream_sequence_capability: &'a WorkerIcmpSequenceCapabilityV1,
    pub(crate) trace: Option<PacketTraceId>,
    pub(crate) purpose: StableSendPurposeV1,
    pub(crate) stable_permit: StableForwardPermitV1<'flow>,
}

#[must_use = "the completed packet owner must be consumed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct CompletedPacketBackendSendV1<Owner> {
    completed: CompletedPacketSendV1<Owner>,
    observation: Result<PayloadSendResult, PayloadSendFailureV1>,
}

#[path = "../client_dispatch/finality.rs"]
pub(in crate::net::packet_transaction) mod finality;

#[must_use = "packet-bound handshake evidence must enter its exact C2U continuation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(in crate::net::packet_transaction) struct CompletedPacketHandshakeV1<Owner> {
    completed: CompletedPacketWithoutSendV1<Owner>,
    negotiation: ReplyIdNegotiation,
}

impl<'a, 'state, 'stats, 'flow, Owner> PreparedPacketBackendSendV1<'a, 'state, 'stats, 'flow, Owner>
where
    Owner: PacketSendOwnerV1,
{
    pub(crate) fn bind(
        packet: PacketSendTransactionV1<Owner>,
        context: PacketContext<'state, 'stats>,
        inputs: PacketBackendSendInputsV1<'a, 'flow>,
    ) -> Self {
        let PacketBackendSendInputsV1 {
            handles,
            send_capability,
            upstream_sequence_capability,
            trace,
            purpose,
            stable_permit,
        } = inputs;
        Self {
            bound: std::mem::ManuallyDrop::new(Some(packet.bind_context(context))),
            handles,
            send_capability,
            upstream_sequence_capability,
            relay_reply_origin: None,
            trace,
            purpose,
            stable_permit: std::mem::ManuallyDrop::new(Some(stable_permit)),
        }
    }

    pub(crate) fn bind_relay_reply(
        relay: PacketBoundRelayReplyV1<Owner>,
        context: PacketContext<'state, 'stats>,
        inputs: PacketBackendSendInputsV1<'a, 'flow>,
    ) -> Self {
        let PacketBoundRelayReplyV1 { packet, origin } = relay;
        let mut prepared = Self::bind(packet, context, inputs);
        prepared.relay_reply_origin = Some(origin);
        prepared
    }

    #[cfg(all(test, not(miri), not(loom)))]
    pub(crate) fn retains_exact_packet_owner(&self) -> bool {
        self.bound
            .as_ref()
            .is_some_and(|bound| bound.packet.is_some())
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute|hot"]
    pub(crate) fn execute(mut self) -> CompletedPacketBackendSendV1<Owner> {
        let mut bound = self.bound.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "prepared packet/backend operation lost its exact packet owner",
            )
        });
        let terminal = {
            let event = bound
                .packet
                .as_ref()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "bound packet send lost its exact packet owner",
                    )
                })
                .event();
            let context = bound.context.as_mut().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("bound packet send lost its stats context")
            });
            BoundPayloadEventBackendV1::bind(
                StableSendResourcesV1::bind(
                    context,
                    &event,
                    self.handles,
                    self.send_capability,
                    self.upstream_sequence_capability,
                ),
                self.trace,
                self.purpose,
                self.relay_reply_origin.take(),
                self.stable_permit.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "prepared packet/backend operation lost stable flow authority",
                    )
                }),
            )
            .execute()
        };
        match terminal {
            Ok(terminal) => {
                let (result, finality) = terminal.into_parts();
                let packet = bound.packet.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "bound packet/backend terminal lost its exact packet owner",
                    )
                });
                let _context = bound.context.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "bound packet/backend terminal lost its stats context",
                    )
                });
                let owner =
                    BoundPacketStatsObligationV1::bind(packet.into_stats_obligation(), finality)
                        .terminalize();
                let completed = CompletedPacketSendV1::from_stats_completion(owner);
                CompletedPacketBackendSendV1 {
                    completed,
                    observation: Ok(result),
                }
            }
            Err(error) => {
                let error = error.into_failure();
                if let Some(trace) = self.trace {
                    let context = bound.context.as_mut().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "failed packet send lost its stats context",
                        )
                    });
                    record_closed_packet_error(context, trace, &error);
                }
                CompletedPacketBackendSendV1 {
                    completed: bound.complete_without_send().into_completed(),
                    observation: Err(error),
                }
            }
        }
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute-user-payload|hot"]
    pub(in crate::net::packet_transaction) fn execute_user_payload(
        mut self,
    ) -> C2uDispatchTerminalV1<Owner> {
        let trace = self.trace.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("user-payload transaction lost its packet trace")
        });
        let negotiation = {
            let bound = self.bound.as_ref().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "user-payload transaction lost its exact packet owner",
                )
            });
            let event = bound
                .packet
                .as_ref()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "user-payload transaction lost its packet event",
                    )
                })
                .event();
            let permit = self.stable_permit.as_ref().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "user-payload transaction lost its exact flow authority",
                )
            });
            reply_id_negotiation_for_c2u(
                &event,
                permit.snapshot().upstream_reply_id_acked,
                self.handles.route.upstream.upstream_local_filter.id(),
            )
        };
        match negotiation {
            Ok(Some(negotiation)) if negotiation.is_negotiate() => {
                self.stable_permit
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "handshake transition lost its exact flow authority",
                        )
                    })
                    .release();
                let completed = self
                    .bound
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "handshake transition lost its exact packet owner",
                        )
                    })
                    .complete_without_send();
                return C2uDispatchTerminalV1::begin_handshake(
                    CompletedPacketHandshakeV1 {
                        completed,
                        negotiation,
                    },
                    trace,
                );
            }
            Err(_) => {
                self.stable_permit
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "rejected negotiation lost its exact flow authority",
                        )
                    })
                    .release();
                let completed = self
                    .bound
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "rejected negotiation lost its exact packet owner",
                        )
                    })
                    .complete_without_send();
                return C2uDispatchTerminalV1::from_no_send(completed, trace);
            }
            Ok(_) => {}
        }
        if let Some(bound) = self.bound.as_mut() {
            let context = bound.context.as_mut().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "user-payload transaction lost its stats context",
                )
            });
            record_user_payload_route(context, UserPayloadRoute::ForwardNow);
        }
        C2uDispatchTerminalV1::from_user_backend(self.execute(), trace)
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-worker-support-dispatch-preparedpacketbackendsend-execute-stable-payload|hot"]
    pub(in crate::net::packet_transaction) fn execute_stable_payload(
        self,
    ) -> C2uDispatchTerminalV1<Owner> {
        let trace = self.trace.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stable payload transaction lost its packet trace")
        });
        C2uDispatchTerminalV1::from_stable_backend(self.execute(), trace)
    }
}

impl CompletedPacketBackendSendV1<WorkerSyncPayloadPermitV1> {
    /// Couple the actual backend terminal to the packet's original send task.
    /// Neither the packet owner nor the raw backend result leaves this step.
    pub(crate) fn into_sync_attempt(self) -> SyncSendAttemptV1 {
        let task = self.completed.into_owner().restore();
        match self.observation {
            Ok(result) => {
                SyncSendAttemptV1::Complete(task.bind_backend(result.into_sync_backend_terminal()))
            }
            Err(failure) => SyncSendAttemptV1::Failed(SyncSendFailureEvidenceV1 { task, failure }),
        }
    }
}

impl<Owner: PacketSendOwnerV1> Drop for PreparedPacketBackendSendV1<'_, '_, '_, '_, Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-dispatch-packet-finality-preparedpacketbackendsend-drop|drop"]
    fn drop(&mut self) {
        if self.bound.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(48));
        }
    }
}

fn record_closed_packet_error(
    context: &mut PacketContext<'_, '_>,
    trace: PacketTraceId,
    error: &PayloadSendFailureV1,
) {
    match error {
        PayloadSendFailureV1::CompletionCapacity(capacity) => {
            publish_worker_reason(
                Warning,
                ProtocolState,
                [trace.packet_id, capacity.session_id().get(), 0, 0],
            )
            .discard_observational();
        }
        PayloadSendFailureV1::RelayReply(error) => {
            publish_worker_reason(
                Warning,
                ProtocolState,
                [trace.packet_id, *error as u64, 0, 0],
            )
            .discard_observational();
        }
        PayloadSendFailureV1::Io(error) => {
            publish_worker_reason(
                Error,
                ProtocolState,
                [
                    trace.packet_id,
                    error
                        .raw_os_error()
                        .and_then(|code| u64::try_from(code).ok())
                        .unwrap_or(0),
                    0,
                    0,
                ],
            )
            .discard_observational();
            context.stats.invariant_failure(true);
            publish_process_fatal_static("client dispatch failed fatally");
        }
        _ => {}
    }
}
