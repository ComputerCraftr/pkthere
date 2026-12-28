//! CLIENT_TO_UPSTREAM dispatch owns its finality sink before backend execution.
use super::{CompletedPacketBackendSendV1, CompletedPacketHandshakeV1};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::{
    DeferredControl, HandshakeTransition, RecoveryRetention, RekeyTransition,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, stats_emergency_failure_code};
use crate::control_plane::RecoveryRetentionPublicationV1;
use crate::diagnostics::PacketTraceId;
#[cfg(all(test, not(loom)))]
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::{CompletedDeferredPeerControlV1, RekeyRequired};
use crate::net::managed_socket::AssociationStale;
use crate::net::packet_transaction::CLIENT_TO_UPSTREAM;
use crate::net::packet_transaction::ClientLoopState;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_dispatch::{
    C2uDispatchPacketV1, C2uDispatchResourcesV1, dispatch_c2u_event,
};
use crate::net::packet_transaction::client_loop::transitions::restore_activated_payload_after_publication_race;
use crate::net::packet_transaction::client_loop::{sync_custody_mut, sync_payload_mut};
use crate::net::packet_transaction::client_process::ClientPacketProcessor;
use crate::net::packet_transaction::client_process_outbound::{
    OutboundHandshakeResourcesV1, begin_outbound_handshake_with_worker_packet,
    retain_recovery_packet_and_build_control_proxy,
};
use crate::net::packet_transaction::dispatch::PayloadSendFailureV1::{
    AssociationStale as PayloadAssociationStale, CompletionCapacity, Io, RealtimeWindowClosed,
    Rekey, RelayReply,
};
use crate::net::packet_transaction::dispatch::{PayloadSendFailureV1, RecoveryPayloadRetentionV1};
use crate::net::packet_transaction::receive::ReceivedAdmittedPacketV1;
use crate::net::packet_transaction::{
    SequenceContext, StableForwardPermitV1, WorkerPublishedSendStateV1,
};
use crate::net::payload::BufferedPayload;
use crate::net::session::{CompletedPacketSendV1, CompletedPacketWithoutSendV1};
use crate::net::sock_mgr::ManagerError;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use std::mem::ManuallyDrop;

#[must_use = "the exact CLIENT_TO_UPSTREAM packet terminal must be consumed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct C2uDispatchTerminalV1<Owner> {
    state: C2uDispatchStateV1<Owner>,
}

#[must_use = "private dispatch state retains the exact unconsumed packet"]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
enum C2uDispatchStateV1<Owner> {
    Complete {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
    },
    Failed {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
        error: RuntimeFailure,
    },
    Sent {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
        recovery: std::mem::ManuallyDrop<Option<RecoveryPayloadRetentionV1>>,
        deferred_control: std::mem::ManuallyDrop<Option<CompletedDeferredPeerControlV1>>,
    },
    Rekey {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
        evidence: std::mem::ManuallyDrop<Option<RekeyRequired>>,
    },
    AssociationStale {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
        evidence: AssociationStale,
    },
    BeginHandshake {
        owner: std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>,
        trace: PacketTraceId,
        evidence: ReplyIdNegotiation,
    },
}

#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
enum ConsumedC2uDispatchTerminalV1<Owner> {
    Complete {
        owner: Owner,
    },
    Failed {
        owner: Owner,
        error: RuntimeFailure,
    },
    Sent {
        owner: Owner,
        trace: PacketTraceId,
        recovery: Option<RecoveryPayloadRetentionV1>,
        deferred_control: Option<CompletedDeferredPeerControlV1>,
    },
    Rekey {
        owner: Owner,
        trace: PacketTraceId,
        evidence: RekeyRequired,
    },
    AssociationStale {
        owner: Owner,
        evidence: AssociationStale,
    },
    BeginHandshake {
        owner: Owner,
        trace: PacketTraceId,
        evidence: ReplyIdNegotiation,
    },
}

#[must_use = "CLIENT_TO_UPSTREAM packet owner must reach its exact continuation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct C2uPacketOwnerV1<Owner> {
    owner: std::mem::ManuallyDrop<Option<Owner>>,
}

impl<Owner> C2uPacketOwnerV1<Owner> {
    fn into_owner(mut self) -> Owner {
        self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "CLIENT_TO_UPSTREAM terminal lost its exact packet owner",
            )
        })
    }
}

impl<Owner> Drop for C2uPacketOwnerV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-dispatch-c2upacketowner-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(45));
        }
    }
}

impl<Owner> C2uDispatchTerminalV1<Owner> {
    fn new(state: C2uDispatchStateV1<Owner>) -> Self {
        Self { state }
    }

    const fn trace(&self) -> PacketTraceId {
        match &self.state {
            C2uDispatchStateV1::Complete { trace, .. }
            | C2uDispatchStateV1::Failed { trace, .. }
            | C2uDispatchStateV1::Sent { trace, .. }
            | C2uDispatchStateV1::Rekey { trace, .. }
            | C2uDispatchStateV1::AssociationStale { trace, .. }
            | C2uDispatchStateV1::BeginHandshake { trace, .. } => *trace,
        }
    }

    pub(in crate::net::packet_transaction) fn from_no_send(
        completed: CompletedPacketWithoutSendV1<Owner>,
        trace: PacketTraceId,
    ) -> Self {
        Self::complete(completed.into_owner(), trace)
    }

    fn complete(owner: Owner, trace: PacketTraceId) -> Self {
        Self::new(C2uDispatchStateV1::Complete {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(owner)),
            })),
            trace,
        })
    }

    fn failed(
        completed: CompletedPacketSendV1<Owner>,
        trace: PacketTraceId,
        error: RuntimeFailure,
    ) -> Self {
        Self::new(C2uDispatchStateV1::Failed {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(completed.into_owner())),
            })),
            trace,
            error,
        })
    }

    fn sent(
        completed: CompletedPacketSendV1<Owner>,
        trace: PacketTraceId,
        recovery: Option<RecoveryPayloadRetentionV1>,
        deferred_control: Option<CompletedDeferredPeerControlV1>,
    ) -> Self {
        let owner = completed.into_owner();
        Self::new(C2uDispatchStateV1::Sent {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(owner)),
            })),
            trace,
            recovery: std::mem::ManuallyDrop::new(recovery),
            deferred_control: std::mem::ManuallyDrop::new(deferred_control),
        })
    }

    fn rekey(
        completed: CompletedPacketSendV1<Owner>,
        trace: PacketTraceId,
        evidence: RekeyRequired,
    ) -> Self {
        let owner = completed.into_owner();
        Self::new(C2uDispatchStateV1::Rekey {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(owner)),
            })),
            trace,
            evidence: std::mem::ManuallyDrop::new(Some(evidence)),
        })
    }

    fn association_stale(
        completed: CompletedPacketSendV1<Owner>,
        trace: PacketTraceId,
        evidence: AssociationStale,
    ) -> Self {
        let owner = completed.into_owner();
        Self::new(C2uDispatchStateV1::AssociationStale {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(owner)),
            })),
            trace,
            evidence,
        })
    }

    pub(in crate::net::packet_transaction) fn begin_handshake(
        evidence: CompletedPacketHandshakeV1<Owner>,
        trace: PacketTraceId,
    ) -> Self {
        let CompletedPacketHandshakeV1 {
            completed,
            negotiation: evidence,
        } = evidence;
        let owner = completed.into_owner();
        Self::new(C2uDispatchStateV1::BeginHandshake {
            owner: std::mem::ManuallyDrop::new(Some(C2uPacketOwnerV1 {
                owner: std::mem::ManuallyDrop::new(Some(owner)),
            })),
            trace,
            evidence,
        })
    }

    pub(in crate::net::packet_transaction) fn from_user_backend(
        completed: CompletedPacketBackendSendV1<Owner>,
        trace: PacketTraceId,
    ) -> Self {
        let CompletedPacketBackendSendV1 {
            completed: packet,
            observation: result,
        } = completed;
        match result {
            Ok(result) => {
                let (recovery, deferred_control) = result.into_dispatch_continuations();
                Self::sent(packet, trace, recovery, deferred_control)
            }
            Err(Rekey(evidence)) => Self::rekey(packet, trace, evidence),
            Err(PayloadAssociationStale {
                stale: evidence, ..
            }) => Self::association_stale(packet, trace, evidence),
            Err(PayloadSendFailureV1::Runtime(error)) => Self::failed(packet, trace, error),
            Err(CompletionCapacity(_))
            | Err(RelayReply(_))
            | Err(RealtimeWindowClosed)
            | Err(Io(_)) => Self::complete(packet.into_owner(), trace),
        }
    }

    pub(in crate::net::packet_transaction) fn from_stable_backend(
        completed: CompletedPacketBackendSendV1<Owner>,
        trace: PacketTraceId,
    ) -> Self {
        let CompletedPacketBackendSendV1 {
            completed: packet,
            observation: result,
        } = completed;
        match result {
            Err(Rekey(evidence)) => Self::rekey(packet, trace, evidence),
            Err(PayloadAssociationStale {
                stale: evidence, ..
            }) => Self::association_stale(packet, trace, evidence),
            Err(PayloadSendFailureV1::Runtime(error)) => Self::failed(packet, trace, error),
            Ok(_) | Err(_) => Self::complete(packet.into_owner(), trace),
        }
    }

    fn consume(mut self) -> ConsumedC2uDispatchTerminalV1<Owner> {
        let take_owner = |owner: &mut std::mem::ManuallyDrop<Option<C2uPacketOwnerV1<Owner>>>| {
            owner
                .take()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "CLIENT_TO_UPSTREAM terminal packet owner was already consumed",
                    )
                })
                .into_owner()
        };
        match &mut self.state {
            C2uDispatchStateV1::Complete { owner, .. } => ConsumedC2uDispatchTerminalV1::Complete {
                owner: take_owner(owner),
            },
            C2uDispatchStateV1::Failed { owner, error, .. } => {
                ConsumedC2uDispatchTerminalV1::Failed {
                    owner: take_owner(owner),
                    error: *error,
                }
            }
            C2uDispatchStateV1::Sent {
                owner,
                trace,
                recovery,
                deferred_control,
            } => ConsumedC2uDispatchTerminalV1::Sent {
                owner: take_owner(owner),
                trace: *trace,
                recovery: recovery.take(),
                deferred_control: deferred_control.take(),
            },
            C2uDispatchStateV1::Rekey {
                owner,
                trace,
                evidence,
            } => {
                let evidence = evidence.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "CLIENT_TO_UPSTREAM rekey terminal lost sealed evidence",
                    )
                });
                ConsumedC2uDispatchTerminalV1::Rekey {
                    owner: take_owner(owner),
                    trace: *trace,
                    evidence,
                }
            }
            C2uDispatchStateV1::AssociationStale {
                owner,
                trace: _,
                evidence,
            } => ConsumedC2uDispatchTerminalV1::AssociationStale {
                owner: take_owner(owner),
                evidence: *evidence,
            },
            C2uDispatchStateV1::BeginHandshake {
                owner,
                trace,
                evidence,
            } => ConsumedC2uDispatchTerminalV1::BeginHandshake {
                owner: take_owner(owner),
                trace: *trace,
                evidence: *evidence,
            },
        }
    }
}

impl<Owner> Drop for C2uDispatchTerminalV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-dispatch-c2udispatchterminal-drop|drop"]
    fn drop(&mut self) {
        let armed = match &self.state {
            C2uDispatchStateV1::Complete { owner, .. }
            | C2uDispatchStateV1::Failed { owner, .. }
            | C2uDispatchStateV1::Sent { owner, .. }
            | C2uDispatchStateV1::Rekey { owner, .. }
            | C2uDispatchStateV1::AssociationStale { owner, .. }
            | C2uDispatchStateV1::BeginHandshake { owner, .. } => (**owner).is_some(),
        };
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(46));
        }
    }
}

#[must_use = "bound CLIENT_TO_UPSTREAM dispatch must execute with its exact packet and worker"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct BoundClientDispatchFinalityV1<
    'borrow,
    'processor,
    'context,
    Owner,
> {
    processor: Option<&'borrow mut ClientPacketProcessor<'processor, 'context>>,
    packet: ManuallyDrop<Option<Owner>>,
}

impl<'borrow, 'processor, 'context, 'packet, 'lease>
    BoundClientDispatchFinalityV1<
        'borrow,
        'processor,
        'context,
        ReceivedAdmittedPacketV1<'packet, 'lease>,
    >
{
    pub(in crate::net::packet_transaction) fn bind(
        processor: &'borrow mut ClientPacketProcessor<'processor, 'context>,
        packet: ReceivedAdmittedPacketV1<'packet, 'lease>,
    ) -> Self {
        Self {
            processor: Some(processor),
            packet: ManuallyDrop::new(Some(packet)),
        }
    }

    pub(in crate::net::packet_transaction) fn execute(mut self) -> Result<(), ManagerError> {
        let processor = self.processor.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound client dispatch lost its exact worker authority",
            )
        });
        let admitted = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound client dispatch lost its exact packet")
        });
        let Some(trace) = admitted.trace() else {
            processor.release_stable_authority();
            admitted.bind_no_send(processor.context.stats).terminalize();
            return Err(ManagerError::Runtime(RuntimeFailure::fatal_static(
                "bound client dispatch lost its packet trace",
            )));
        };
        let flow_read = processor.flow_read.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "stable client dispatch lost its flow-read authority",
            )
        });
        let permit = StableForwardPermitV1::for_upstream_packet(
            flow_read,
            &processor.flow_snapshot,
            processor.handles,
        );
        let terminal = dispatch_c2u_event(
            C2uDispatchResourcesV1 {
                context: processor.context,
                handles: processor.handles,
                send_capability: processor.send_capability,
                sequences: SequenceContext::new(
                    processor.client_sequence_capability,
                    processor.upstream_sequence_capability,
                ),
            },
            C2uDispatchPacketV1 {
                packet: admitted.into_send_transaction(),
                trace,
                received_at: processor.received_at,
                // Promotion consumes its packet before this path. Ordinary locked
                // dispatch must perform sequence admission in the backend core.
                sequence_already_admitted: false,
            },
            permit,
        );
        match terminal.consume() {
            ConsumedC2uDispatchTerminalV1::Complete {
                owner: admitted, ..
            } => {
                admitted.bind_no_send(processor.context.stats).terminalize();
                Ok(())
            }
            ConsumedC2uDispatchTerminalV1::Failed {
                owner: admitted,
                error,
            } => {
                admitted.bind_no_send(processor.context.stats).terminalize();
                Err(ManagerError::Runtime(error))
            }
            ConsumedC2uDispatchTerminalV1::Sent {
                owner: admitted,
                trace,
                recovery,
                deferred_control,
            } => {
                if let Some(recovery) = recovery {
                    #[cfg(any(test, feature = "authority-audit"))]
                    record_worker_phase(RecoveryRetention);
                    let payload = match admitted.into_buffered_payload(processor.context.stats) {
                        Ok(payload) => payload,
                        Err(error) => {
                            return Err(ManagerError::io("own activation-recovery payload", error));
                        }
                    };
                    let proxy = match ClientDispatchContinuationV1::from_execution(
                        retain_recovery_packet_and_build_control_proxy(
                            processor.sync_payload,
                            processor.receive_returns,
                            processor.handles,
                            payload,
                            trace,
                            processor.context.stats,
                            processor.context.cfg,
                        ),
                    ) {
                        ClientDispatchContinuationV1::Continue(proxy) => proxy,
                        ClientDispatchContinuationV1::Failed(error) => return Err(error),
                    };
                    if matches!(
                        processor
                            .recovery_retention
                            .bind_retention(proxy, recovery)
                            .terminalize(),
                        RecoveryRetentionPublicationV1::Rejected
                    ) {
                        return Err(ManagerError::io(
                            "publish recovery retention",
                            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
                        ));
                    }
                } else {
                    admitted.bind_no_send(processor.context.stats).terminalize();
                }
                if let Some(control) = deferred_control {
                    #[cfg(any(test, feature = "authority-audit"))]
                    record_worker_phase(DeferredControl);
                    match ClientDispatchContinuationV1::from_execution(
                        processor.handle_deferred_peer_control(control),
                    ) {
                        ClientDispatchContinuationV1::Continue(()) => {}
                        ClientDispatchContinuationV1::Failed(error) => return Err(error),
                    }
                }
                Ok(())
            }
            ConsumedC2uDispatchTerminalV1::Rekey {
                owner: admitted,
                trace,
                evidence: rekey,
            } => {
                #[cfg(any(test, feature = "authority-audit"))]
                record_worker_phase(RekeyTransition);
                processor.handle_outbound_rekey(admitted, trace, rekey)
            }
            ConsumedC2uDispatchTerminalV1::AssociationStale {
                owner: admitted,
                evidence: stale,
                ..
            } => processor.publish_stale_association(admitted, stale),
            ConsumedC2uDispatchTerminalV1::BeginHandshake {
                owner: admitted,
                trace,
                evidence: negotiation,
            } => {
                #[cfg(any(test, feature = "authority-audit"))]
                record_worker_phase(HandshakeTransition);
                let payload = match admitted.into_buffered_payload(processor.context.stats) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return Err(ManagerError::io("own handshake payload", error));
                    }
                };
                processor.handle_outbound_handshake(payload, trace, negotiation)
            }
        }
    }
}

enum ClientDispatchContinuationV1<T> {
    Continue(T),
    Failed(ManagerError),
}

impl<T> ClientDispatchContinuationV1<T> {
    fn from_execution(result: Result<T, ManagerError>) -> Self {
        result.map_or_else(Self::Failed, Self::Continue)
    }
}

impl<Owner> Drop for BoundClientDispatchFinalityV1<'_, '_, '_, Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-process-boundclientdispatchfinality-drop|drop"]
    fn drop(&mut self) {
        if self.packet.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(49));
        }
    }
}
#[must_use = "activated CLIENT_TO_UPSTREAM dispatch must execute with its exact worker finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct BoundActivatedDispatchV1<'borrow, 'runtime, 'manager>
{
    context: &'borrow mut ClientWorkerContext<'runtime>,
    state: &'borrow mut ClientLoopState<'manager>,
    send: &'borrow mut WorkerPublishedSendStateV1,
    packet: ManuallyDrop<Option<BufferedPayload>>,
}

impl<'borrow, 'runtime, 'manager> BoundActivatedDispatchV1<'borrow, 'runtime, 'manager> {
    pub(in crate::net::packet_transaction) fn bind(
        context: &'borrow mut ClientWorkerContext<'runtime>,
        state: &'borrow mut ClientLoopState<'manager>,
        send: &'borrow mut WorkerPublishedSendStateV1,
        packet: BufferedPayload,
    ) -> Self {
        Self {
            context,
            state,
            send,
            packet: ManuallyDrop::new(Some(packet)),
        }
    }

    pub(in crate::net::packet_transaction) fn execute(mut self) -> Result<(), RuntimeFailure> {
        let context = &mut *self.context;
        let state = &mut *self.state;
        let send = &mut *self.send;
        let payload = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("activated dispatch lost its exact packet")
        });
        let Some(trace) = payload.trace() else {
            if send
                .receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .is_err()
            {
                context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            }
            return Err(RuntimeFailure::fatal_static(
                "activated dispatch lost its packet trace",
            ));
        };
        let flow_read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(flow_read) => flow_read,
            Err(error) if !error.class().is_fatal() => {
                restore_activated_payload_after_publication_race(
                    &mut state.activated_client_packet,
                    payload,
                )?;
                return Ok(());
            }
            Err(error) => {
                if send
                    .receiver
                    .bind_terminal_payload_v1(payload, context.stats)
                    .terminalize()
                    .is_err()
                {
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                }
                return Err(RuntimeFailure::fatal(format_args!(
                    "activated dispatch topology read failed: {error}"
                )));
            }
        };
        let snapshot = match context.flow_state.admission_snapshot_with_read(&flow_read) {
            Ok(snapshot) => snapshot.for_packet(None),
            Err(error) if !error.class().is_fatal() => {
                flow_read.release();
                restore_activated_payload_after_publication_race(
                    &mut state.activated_client_packet,
                    payload,
                )?;
                return Ok(());
            }
            Err(error) => {
                flow_read.release();
                if send
                    .receiver
                    .bind_terminal_payload_v1(payload, context.stats)
                    .terminalize()
                    .is_err()
                {
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                }
                return Err(RuntimeFailure::fatal(format_args!(
                    "activated dispatch topology snapshot failed: {error}"
                )));
            }
        };
        let permit = StableForwardPermitV1::for_upstream_packet(flow_read, &snapshot, &send.bundle);
        let received_at = payload.received_at();
        let terminal = dispatch_c2u_event(
            C2uDispatchResourcesV1 {
                context,
                handles: &mut send.bundle,
                send_capability: &mut send.primary,
                sequences: SequenceContext::new(
                    &mut send.client_sequence,
                    &mut send.upstream_sequence,
                ),
            },
            C2uDispatchPacketV1 {
                packet: payload.into_send_transaction(),
                trace,
                received_at,
                sequence_already_admitted: true,
            },
            permit,
        );
        if terminal.trace() != trace {
            fatal_invariant_or_shutdown_static(
                "activated CLIENT_TO_UPSTREAM dispatch changed its packet-bound trace identity",
            );
        }
        match terminal.consume() {
            ConsumedC2uDispatchTerminalV1::Complete { owner: payload, .. } => send
                .receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "activated payload return duplicated receive-buffer ownership",
                    )
                }),
            ConsumedC2uDispatchTerminalV1::Failed {
                owner: payload,
                error,
            } => {
                if send
                    .receiver
                    .bind_terminal_payload_v1(payload, context.stats)
                    .terminalize()
                    .is_err()
                {
                    // The backend failure is the causal terminal. Reclamation
                    // failure adds evidence; it must never replace that cause.
                    context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
                }
                Err(error)
            }
            ConsumedC2uDispatchTerminalV1::Sent {
                owner: payload,
                recovery,
                deferred_control,
                ..
            } => {
                if let Some(recovery) = recovery {
                    let proxy = retain_recovery_packet_and_build_control_proxy(
                        sync_payload_mut(&mut state.sync_payload),
                        &mut state.receive_returns,
                        &send.bundle,
                        payload,
                        trace,
                        context.stats,
                        context.cfg,
                    )
                    .map_err(|_| {
                        RuntimeFailure::fatal_static("activated recovery retention failed")
                    })?;
                    if matches!(
                        sync_custody_mut(&mut state.sync_payload)
                            .ordinary_packet_resources()
                            .2
                            .bind_retention(proxy, recovery)
                            .terminalize(),
                        RecoveryRetentionPublicationV1::Rejected
                    ) {
                        return Err(RuntimeFailure::fatal_static(
                            "reserved activated recovery lane rejected metadata",
                        ));
                    }
                } else {
                    send.receiver
                        .bind_terminal_payload_v1(payload, context.stats)
                        .terminalize()
                        .map_err(|_| {
                            RuntimeFailure::fatal_static(
                                "sent payload return duplicated receive-buffer ownership",
                            )
                        })?;
                }
                if deferred_control.is_some() {
                    return Err(RuntimeFailure::fatal_static(
                        "fresh client-flow send unexpectedly produced deferred peer control",
                    ));
                }
                Ok(())
            }
            ConsumedC2uDispatchTerminalV1::BeginHandshake {
                owner: payload,
                evidence: negotiation,
                ..
            } => {
                let (pending, control) = sync_custody_mut(&mut state.sync_payload).packet_control();
                begin_outbound_handshake_with_worker_packet(
                    context,
                    OutboundHandshakeResourcesV1 {
                        tx_pool_control: control,
                        pending,
                        returns: &mut state.receive_returns,
                        handles: &send.bundle,
                    },
                    payload,
                    trace,
                    negotiation,
                )
                .map_err(|_| RuntimeFailure::fatal_static("activated client-flow handshake failed"))
            }
            ConsumedC2uDispatchTerminalV1::Rekey { owner: payload, .. }
            | ConsumedC2uDispatchTerminalV1::AssociationStale { owner: payload, .. } => {
                send.receiver
                    .bind_terminal_payload_v1(payload, context.stats)
                    .terminalize()
                    .map_err(|_| {
                        RuntimeFailure::fatal_static(
                            "stale activated payload return duplicated receive ownership",
                        )
                    })?;
                Err(RuntimeFailure::fatal_static(
                    "fresh client-flow publication produced stale send state",
                ))
            }
        }
    }
}

impl Drop for BoundActivatedDispatchV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-activated-client-dispatch|drop"]
    fn drop(&mut self) {
        if self.packet.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(49));
        }
    }
}
#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests {
    use crate::net::packet_transaction::client_dispatch::C2uDispatchTerminalV1;

    use crate::allocation_test_support::count_allocations;
    use crate::diagnostics::PacketTraceId;
    use crate::net::session::test_support::completed_without_send;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-dispatch-c2upacketowner-drop|drop"]
    fn armed_c2u_packet_owner_drop_is_fixed_and_retains_exact_packet() {
        let packet = Arc::new(());
        let owner = super::C2uPacketOwnerV1 {
            owner: std::mem::ManuallyDrop::new(Some(Arc::clone(&packet))),
        };
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&packet), 2);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-dispatch-c2udispatchterminal-drop|drop"]
    fn armed_c2u_dispatch_terminal_drop_is_fixed_and_retains_exact_packet() {
        let packet = Arc::new(());
        let terminal = C2uDispatchTerminalV1::from_no_send(
            completed_without_send(Arc::clone(&packet)),
            PacketTraceId {
                worker_id: 1,
                c2u: true,
                packet_id: 7,
            },
        );
        let ((), allocations) = count_allocations(|| drop(terminal));
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&packet), 2);
    }
}

#[cfg(all(test, miri))]
mod miri_owner_tests {
    use super::ConsumedC2uDispatchTerminalV1::Complete;
    use crate::net::packet_transaction::client_dispatch::C2uDispatchTerminalV1;

    use crate::diagnostics::PacketTraceId;
    use crate::net::session::test_support::completed_without_send;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-miri|CLIENT_TO_UPSTREAM dispatch normal terminal releases its exact stats-completed packet owner once|pkthere|--bin|pkthere|net::packet_transaction::dispatch::packet_finality::finality::miri_owner_tests::normal_terminal_releases_exact_packet_owner_once"]
    fn normal_terminal_releases_exact_packet_owner_once() {
        let packet = Arc::new(());
        let terminal = C2uDispatchTerminalV1::from_no_send(
            completed_without_send(Arc::clone(&packet)),
            PacketTraceId {
                worker_id: 1,
                c2u: true,
                packet_id: 9,
            },
        );
        let Complete { owner } = terminal.consume() else {
            panic!("stats-completed packet selected a foreign terminal state");
        };
        drop(owner);
        assert_eq!(Arc::strong_count(&packet), 1);
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod bound_allocation_tests {
    use super::BoundClientDispatchFinalityV1;
    use crate::allocation_test_support::count_allocations;
    use std::mem::ManuallyDrop;
    use std::sync::Arc;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-process-boundclientdispatchfinality-drop|drop"]
    fn unexecuted_bound_dispatch_retains_its_exact_packet_without_allocation() {
        let packet = Arc::new(());
        let bound = BoundClientDispatchFinalityV1 {
            processor: None,
            packet: ManuallyDrop::new(Some(Arc::clone(&packet))),
        };
        let ((), allocations) = count_allocations(|| drop(bound));
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&packet), 2);
    }
}

#[cfg(all(test, not(loom)))]
impl<Owner> C2uDispatchTerminalV1<Owner> {
    pub(in crate::net::packet_transaction) fn assert_plain_backend_terminal_for_test(
        self,
        user_payload: bool,
    ) {
        match self.consume() {
            ConsumedC2uDispatchTerminalV1::Sent {
                owner,
                recovery,
                deferred_control,
                ..
            } => {
                assert!(recovery.is_none());
                assert!(deferred_control.is_none());
                drop(owner);
            }
            ConsumedC2uDispatchTerminalV1::Complete { owner } if !user_payload => drop(owner),
            _ => panic!("production UDP backend did not produce its sealed send finality"),
        }
    }

    pub(in crate::net::packet_transaction) fn retain_recovery_and_terminalize_for_test(
        self,
        flow_state: &FlowRuntimeStateV1,
        received_at: std::time::Instant,
    ) {
        let ConsumedC2uDispatchTerminalV1::Sent {
            owner,
            recovery,
            deferred_control,
            ..
        } = self.consume()
        else {
            panic!("production ICMP backend did not produce sent finality");
        };
        if let Some(recovery) = recovery {
            assert_eq!(
                flow_state.retain_upstream_recovery_packet_claim(
                    crate::net::payload::ControlPacketProxyV1::from_received_packet(
                        None,
                        received_at
                    ),
                    recovery,
                ),
                crate::flow_state::RecoveryPayloadRetention::Retained,
                "actual backend recovery evidence must retain in its active session",
            );
        }
        assert!(deferred_control.is_none());
        drop(owner);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "loom_tests.rs"]
mod loom_tests;
