#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::WorkerRecoveryRetentionV1;
use crate::control_plane::WorkerReplyPayloadV1;
use crate::control_plane::WorkerSyncPayloadClaimV1::Absent;
use crate::control_plane::WorkerSyncPayloadClaimV1::Present;
use crate::flow_state::ReplyPayloadSendTaskV1;
#[cfg(test)]
use crate::flow_state::{ReplyIdHandshakeInvariantError, ReplyPayloadDisposition};
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::session::HandledSendOutcome;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::ClientWorkerContext;
use crate::worker_support::PacketBackendSendInputsV1;
use crate::worker_support::PacketReceiver;
use crate::worker_support::PreparedPacketBackendSendV1;
use crate::worker_support::ReceiveBufferLocalReturnsV1;
use crate::worker_support::StableSendPurposeV1::Sync;
use crate::worker_support::SyncSendAttemptV1;
use crate::worker_support::WorkerSyncPayloadFinalityV1;
use crate::worker_support::prepared_upstream_permit;
use crate::worker_support::retain_recovery_packet_and_build_control_proxy;
use crate::worker_support::{PacketContext, PacketDisposition, WorkerSendCapabilityV1};
use std::mem::ManuallyDrop;

#[path = "handshake_payload/handshake_trace.rs"]
pub(crate) mod handshake_trace;

#[cfg(test)]
static REPLY_PAYLOAD_ABANDONMENTS_V1: [std::sync::atomic::AtomicU64; 2] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

fn record_reply_payload_abandonment_v1(kind: usize) {
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(match kind {
        0 => 26,
        _ => 27,
    }));
    #[cfg(test)]
    REPLY_PAYLOAD_ABANDONMENTS_V1[kind].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(all(test, not(loom)))]
fn reset_reply_payload_abandonments_v1() {
    for count in &REPLY_PAYLOAD_ABANDONMENTS_V1 {
        count.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(all(test, not(loom)))]
fn reply_payload_abandonments_v1() -> [u64; 2] {
    REPLY_PAYLOAD_ABANDONMENTS_V1
        .each_ref()
        .map(|count| count.load(std::sync::atomic::Ordering::Relaxed))
}

use super::ReplyPayloadSendTerminalV1;
pub(crate) use super::{CompletedReplyPayloadSendV1, ReplyPayloadSendCompletionV1};

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct ClassifiedReplyPayloadBackendV1<'publisher, Terminal> {
    terminal: Terminal,
    completion: BoundReplyPayloadCompletionV1<'publisher>,
}

trait ReplyPayloadBackendSourceV1: Sized {
    fn bind_reply_payload_task<'publisher>(
        self,
        task: BoundReplyPayloadTaskV1<'publisher>,
    ) -> ClassifiedReplyPayloadBackendV1<'publisher, Self>;
}

impl ReplyPayloadBackendSourceV1 for CompletedWorkerSyncSendV1 {
    fn bind_reply_payload_task<'publisher>(
        self,
        task: BoundReplyPayloadTaskV1<'publisher>,
    ) -> ClassifiedReplyPayloadBackendV1<'publisher, Self> {
        let disposition = classify_reply_backend(self.result());
        bind_reply_backend(self, task, disposition)
    }
}

fn classify_reply_backend(
    result: &crate::worker_support::PayloadSendResult,
) -> ReplyPayloadSendTerminalV1 {
    if result.has_recovery() {
        ReplyPayloadSendTerminalV1::TransferredToRecovery
    } else if matches!(result.outcome(), HandledSendOutcome::Sent { .. }) {
        ReplyPayloadSendTerminalV1::Submitted
    } else {
        ReplyPayloadSendTerminalV1::NotSubmitted
    }
}

fn bind_reply_backend<Terminal>(
    terminal: Terminal,
    task: BoundReplyPayloadTaskV1<'_>,
    disposition: ReplyPayloadSendTerminalV1,
) -> ClassifiedReplyPayloadBackendV1<'_, Terminal> {
    ClassifiedReplyPayloadBackendV1 {
        terminal,
        completion: BoundReplyPayloadCompletionV1 {
            owner: Some(std::mem::ManuallyDrop::new(task)),
            completion: Some(std::mem::ManuallyDrop::new(ReplyPayloadSendCompletionV1 {
                terminal: disposition,
            })),
        },
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ReplyPayloadBackendSourceV1 for crate::worker_support::SyncBackendTerminalV1 {
    fn bind_reply_payload_task<'publisher>(
        self,
        task: BoundReplyPayloadTaskV1<'publisher>,
    ) -> ClassifiedReplyPayloadBackendV1<'publisher, Self> {
        let disposition = classify_reply_backend(self.result());
        bind_reply_backend(self, task, disposition)
    }
}

#[must_use = "bound reply-payload task must publish one exact completion"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReplyPayloadTaskV1<'publisher> {
    publisher: &'publisher mut WorkerReplyPayloadV1,
    task: Option<std::mem::ManuallyDrop<ReplyPayloadSendTaskV1>>,
}

#[must_use = "bound reply-payload completion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundReplyPayloadCompletionV1<'publisher> {
    owner: Option<std::mem::ManuallyDrop<BoundReplyPayloadTaskV1<'publisher>>>,
    completion: Option<std::mem::ManuallyDrop<ReplyPayloadSendCompletionV1>>,
}

impl<'publisher> BoundReplyPayloadTaskV1<'publisher> {
    pub(crate) fn bind_lane_task(
        publisher: &'publisher mut WorkerReplyPayloadV1,
        task: ReplyPayloadSendTaskV1,
    ) -> Self {
        Self {
            publisher,
            task: Some(std::mem::ManuallyDrop::new(task)),
        }
    }

    fn terminalize_without_submission(mut self) -> Result<(), RuntimeFailure> {
        let task = std::mem::ManuallyDrop::into_inner(self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound reply-payload task lost its exact task owner")
        }));
        self.publisher.complete(CompletedReplyPayloadSendV1 {
            task,
            completion: ReplyPayloadSendCompletionV1 {
                terminal: ReplyPayloadSendTerminalV1::NotSubmitted,
            },
            recovery: None,
        })
    }

    #[cfg(all(test, not(loom)))]
    fn bind_failed_completion_for_test(self) -> BoundReplyPayloadCompletionV1<'publisher> {
        BoundReplyPayloadCompletionV1 {
            owner: Some(std::mem::ManuallyDrop::new(self)),
            completion: Some(std::mem::ManuallyDrop::new(
                ReplyPayloadSendCompletionV1::modeled_failed_for_state_test(),
            )),
        }
    }

    #[cfg(all(test, not(loom)))]
    fn bind_submitted_completion_for_test(self) -> BoundReplyPayloadCompletionV1<'publisher> {
        BoundReplyPayloadCompletionV1 {
            owner: Some(std::mem::ManuallyDrop::new(self)),
            completion: Some(std::mem::ManuallyDrop::new(
                ReplyPayloadSendCompletionV1::modeled_sent_for_state_test(),
            )),
        }
    }
}

impl BoundReplyPayloadCompletionV1<'_> {
    /// Only the actual recovery-retention rejection path can invoke this
    /// private transition. A failed transfer is not a recovery success.
    fn terminalize_recovery_rejection(mut self) -> Result<(), RuntimeFailure> {
        let completion = ManuallyDrop::into_inner(self.completion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected recovery lost reply completion")
        }));
        if !matches!(
            completion.terminal,
            ReplyPayloadSendTerminalV1::TransferredToRecovery
        ) {
            fatal_invariant_or_shutdown_static("rejected recovery did not own a transfer terminal");
        }
        let mut owner = ManuallyDrop::into_inner(self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected recovery lost reply owner")
        }));
        let task = ManuallyDrop::into_inner(owner.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected recovery lost reply task")
        }));
        owner.publisher.complete(CompletedReplyPayloadSendV1 {
            task,
            completion: ReplyPayloadSendCompletionV1 {
                terminal: ReplyPayloadSendTerminalV1::NotSubmitted,
            },
            recovery: None,
        })
    }

    fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let mut owner =
            std::mem::ManuallyDrop::into_inner(self.owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound reply-payload completion lost its exact task owner",
                )
            }));
        let task = std::mem::ManuallyDrop::into_inner(owner.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound reply-payload completion lost its task")
        }));
        let completion =
            std::mem::ManuallyDrop::into_inner(self.completion.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound reply-payload completion lost sealed backend evidence",
                )
            }));
        owner.publisher.complete(CompletedReplyPayloadSendV1 {
            task,
            completion,
            recovery: None,
        })
    }
}

impl Drop for BoundReplyPayloadTaskV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-handshake-payload-boundreplypayloadtask-drop|drop"]
    fn drop(&mut self) {
        if self.task.is_some() {
            record_reply_payload_abandonment_v1(0);
        }
    }
}

impl Drop for BoundReplyPayloadCompletionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-handshake-payload-boundreplypayloadcompletion-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            record_reply_payload_abandonment_v1(1);
        }
    }
}

impl ReplyPayloadSendCompletionV1 {
    #[cfg(test)]
    pub(crate) const fn modeled_sent_for_state_test() -> Self {
        Self {
            terminal: ReplyPayloadSendTerminalV1::Submitted,
        }
    }

    #[cfg(test)]
    pub(crate) const fn modeled_failed_for_state_test() -> Self {
        Self {
            terminal: ReplyPayloadSendTerminalV1::NotSubmitted,
        }
    }
}

impl CompletedReplyPayloadSendV1 {
    pub(crate) fn cancel_task(task: ReplyPayloadSendTaskV1) -> Self {
        Self {
            task,
            completion: ReplyPayloadSendCompletionV1 {
                terminal: ReplyPayloadSendTerminalV1::NotSubmitted,
            },
            recovery: None,
        }
    }
}

pub(crate) fn finish_reply_payload_for_worker_shutdown(
    publisher: &mut WorkerReplyPayloadV1,
) -> Result<(), RuntimeFailure> {
    while let Some(task) = publisher.try_bind_task()? {
        task.terminalize_without_submission()?;
    }
    Ok(())
}

#[must_use = "bound buffered reply payload must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BufferedPayloadSendTransaction<'borrow, 'runtime, 'publisher> {
    context: &'borrow mut ClientWorkerContext<'runtime>,
    task: BoundReplyPayloadTaskV1<'publisher>,
    handles: &'borrow WorkerSocketBundleV1,
    c2u_send_capability: &'borrow mut WorkerSendCapabilityV1,
    client_sequence_capability: &'borrow mut WorkerIcmpSequenceCapabilityV1,
    upstream_sequence_capability: &'borrow mut WorkerIcmpSequenceCapabilityV1,
    pending_payload: &'borrow mut PendingIcmpDatagramV1,
    receive_returns: &'borrow mut ReceiveBufferLocalReturnsV1,
    receiver: &'borrow mut PacketReceiver,
    recovery_retention: &'borrow mut WorkerRecoveryRetentionV1,
}

impl BufferedPayloadSendTransaction<'_, '_, '_> {
    pub(crate) fn execute(self) -> BufferedPayloadSendOutcomeV1 {
        let Self {
            context,
            task,
            handles,
            c2u_send_capability,
            client_sequence_capability,
            upstream_sequence_capability,
            pending_payload,
            receive_returns,
            receiver,
            recovery_retention,
        } = self;
        let pending_task = match pending_payload.bind_due_attempt().finalize_before_prepare(
            WorkerSyncPayloadFinalityV1::for_receiver(receiver, context.stats),
            context.cfg,
        ) {
            Ok(task) if task.payload().is_some() => task,
            Ok(empty_pending_task) => {
                if pending_payload.complete(empty_pending_task).is_err() {
                    publish_process_fatal_static(
                        "empty handshake send failed to close its worker-local lease",
                    );
                }
                if task.terminalize_without_submission().is_err() {
                    publish_process_fatal_static(
                        "empty handshake packet completion lost control ownership",
                    );
                }
                return BufferedPayloadSendOutcomeV1 { deferred: None };
            }
            Err(_) => {
                publish_process_fatal_static(
                    "handshake send could not claim its worker-local packet",
                );
                return BufferedPayloadSendOutcomeV1 { deferred: None };
            }
        };
        let payload = match pending_task.claim_payload_for_send() {
            Present(payload) => payload,
            Absent(absent) => {
                let _pending_task = absent.into_task();
                fatal_invariant_or_shutdown_static(
                    "claimed handshake packet disappeared before send",
                )
            }
        };
        let payload_trace = payload.payload().trace();
        let payload_received_at = payload.payload().received_at();
        let packet = payload.into_send_transaction();
        let stable_permit = match prepared_upstream_permit(
            context.flow_state,
            context.flow_lane,
            handles,
            upstream_sequence_capability,
        ) {
            Ok(permit) => permit,
            Err(_) => {
                let pending_task = packet.defer().restore();
                if pending_payload.complete(pending_task).is_err() {
                    publish_process_fatal_static(
                        "handshake preflight failed to restore worker-local packet",
                    );
                }
                if task.terminalize_without_submission().is_err() {
                    publish_process_fatal_static(
                        "reply-payload preflight completion lost control ownership",
                    );
                }
                return BufferedPayloadSendOutcomeV1 { deferred: None };
            }
        };
        let send_context = PacketContext::new(
            context.worker_id,
            context.t_start,
            payload_received_at,
            context.cfg,
            context.stats,
            context.flow_state,
        );
        let send_inputs = PacketBackendSendInputsV1 {
            handles,
            send_capability: c2u_send_capability,
            upstream_sequence_capability,
            trace: payload_trace,
            purpose: Sync,
            stable_permit,
        };
        let prepared = if packet.event().icmp_meta().is_some() {
            let relay = match client_sequence_capability.bind_packet_relay_reply(packet) {
                Ok(relay) => relay,
                Err((packet, _)) => {
                    let pending_task = packet.defer().restore();
                    if pending_payload.complete(pending_task).is_err() {
                        publish_process_fatal_static(
                            "buffered ICMP relay binding failed to restore worker-local packet",
                        );
                    }
                    if task.terminalize_without_submission().is_err() {
                        publish_process_fatal_static(
                            "buffered ICMP relay binding lost control-plane completion",
                        );
                    }
                    return BufferedPayloadSendOutcomeV1 { deferred: None };
                }
            };
            PreparedPacketBackendSendV1::bind_relay_reply(relay, send_context, send_inputs)
        } else {
            PreparedPacketBackendSendV1::bind(packet, send_context, send_inputs)
        };
        let send_result = match prepared.execute().into_sync_attempt() {
            SyncSendAttemptV1::Complete(completed) => Ok(completed.bind_reply_payload_task(task)),
            SyncSendAttemptV1::Failed(failure) => Err((failure, task)),
        };
        if let Ok(backend) = &send_result
            && let HandledSendOutcome::Sent {
                used_unconnected, ..
            } = backend.terminal.result().outcome()
            && let Some(trace) = payload_trace
        {
            crate::worker_support::log_packet_send_disposition(
                context.cfg,
                trace,
                PacketDisposition::Forwarded,
                used_unconnected,
            );
        }
        let (terminal_payload, completion, recovery, deferred_control) = match send_result {
            Ok(backend) => {
                let ClassifiedReplyPayloadBackendV1 {
                    terminal,
                    completion,
                } = backend;
                let packet_completion = pending_payload.complete_from_actual_send(terminal);
                let (payload, result) = match packet_completion {
                    Ok(completed) => completed.into_terminal_parts(),
                    Err(_) => fatal_invariant_or_shutdown_static(
                        "handshake send lost worker-local packet finality",
                    ),
                };
                let (recovery, deferred) = result.into_dispatch_continuations();
                (payload, completion, recovery, deferred)
            }
            Err((failure, task)) => {
                if failure.finish_pending(pending_payload).is_err() {
                    publish_process_fatal_static(
                        "failed handshake send could not restore worker-local packet",
                    );
                }
                if task.terminalize_without_submission().is_err() {
                    publish_process_fatal_static(
                        "failed reply-payload completion lost control-plane ownership",
                    );
                }
                return BufferedPayloadSendOutcomeV1 { deferred: None };
            }
        };
        if terminal_payload.is_none() && recovery.is_some() {
            // A concurrent reset can retire the packet before recovery is
            // published. Keep its recovery evidence inert and do not report
            // a transfer that never reached the recovery owner.
            let _retained_recovery = ManuallyDrop::new(recovery);
            publish_process_fatal_static("handshake recovery lost its packet before publication");
            if completion.terminalize_recovery_rejection().is_err() {
                context.stats.invariant_failure(true);
                publish_process_fatal_static("unpublished handshake recovery lost reply finality");
            }
            return BufferedPayloadSendOutcomeV1 {
                deferred: deferred_control,
            };
        }
        if let Some(payload) = terminal_payload {
            if let Some(recovery) = recovery {
                let trace = payload.trace().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "handshake recovery packet lost trace identity",
                    )
                });
                let proxy = match retain_recovery_packet_and_build_control_proxy(
                    pending_payload,
                    receive_returns,
                    handles,
                    payload,
                    trace,
                    context.stats,
                    context.cfg,
                ) {
                    Ok(proxy) => proxy,
                    Err(_) => {
                        publish_process_fatal_static(
                            "handshake recovery could not retain its worker-local packet",
                        );
                        if completion.terminalize_recovery_rejection().is_err() {
                            context.stats.invariant_failure(true);
                            publish_process_fatal_static(
                                "rejected handshake recovery lost reply finality",
                            );
                        }
                        return BufferedPayloadSendOutcomeV1 {
                            deferred: deferred_control,
                        };
                    }
                };
                if matches!(
                    recovery_retention
                        .bind_retention(proxy, recovery)
                        .terminalize(),
                    crate::control_plane::RecoveryRetentionPublicationV1::Rejected
                ) {
                    publish_process_fatal_static(
                        "reserved handshake recovery lane rejected metadata",
                    );
                    if completion.terminalize_recovery_rejection().is_err() {
                        context.stats.invariant_failure(true);
                        publish_process_fatal_static(
                            "rejected handshake recovery lost reply finality",
                        );
                    }
                    return BufferedPayloadSendOutcomeV1 {
                        deferred: deferred_control,
                    };
                }
            } else if receiver
                .bind_terminal_payload_v1(payload, context.stats)
                .terminalize()
                .is_err()
            {
                publish_process_fatal_static("handshake completion duplicated receive ownership");
            }
        }
        if completion.terminalize().is_err() {
            context.stats.invariant_failure(true);
            publish_process_fatal_static("reply-payload completion lost control-plane ownership");
            return BufferedPayloadSendOutcomeV1 { deferred: None };
        }
        BufferedPayloadSendOutcomeV1 {
            deferred: deferred_control,
        }
    }
}

#[cfg(test)]
pub(crate) fn resolve_reply_payload_for_test(
    task: ReplyPayloadSendTaskV1,
    sent: bool,
) -> Result<ReplyPayloadDisposition, ReplyIdHandshakeInvariantError> {
    CompletedReplyPayloadSendV1 {
        task,
        completion: if sent {
            ReplyPayloadSendCompletionV1::modeled_sent_for_state_test()
        } else {
            ReplyPayloadSendCompletionV1::modeled_failed_for_state_test()
        },
        recovery: None,
    }
    .terminalize_control_plane()
    .map(|(resolution, _)| resolution.disposition())
}

#[must_use]
pub(crate) struct ReplyPayloadSendResourcesV1<'borrow, 'runtime> {
    pub(crate) context: &'borrow mut ClientWorkerContext<'runtime>,
    pub(crate) handles: &'borrow WorkerSocketBundleV1,
    pub(crate) c2u_send_capability: &'borrow mut WorkerSendCapabilityV1,
    pub(crate) client_sequence_capability: &'borrow mut WorkerIcmpSequenceCapabilityV1,
    pub(crate) upstream_sequence_capability: &'borrow mut WorkerIcmpSequenceCapabilityV1,
    pub(crate) pending_payload: &'borrow mut PendingIcmpDatagramV1,
    pub(crate) receive_returns: &'borrow mut ReceiveBufferLocalReturnsV1,
    pub(crate) receiver: &'borrow mut PacketReceiver,
    pub(crate) recovery_retention: &'borrow mut WorkerRecoveryRetentionV1,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "buffered payload send outcome must be consumed by the worker"]
pub(crate) struct BufferedPayloadSendOutcomeV1 {
    deferred: Option<CompletedDeferredPeerControlV1>,
}

impl BufferedPayloadSendOutcomeV1 {
    pub(crate) fn into_deferred(self) -> Option<CompletedDeferredPeerControlV1> {
        self.deferred
    }
}

impl<'borrow, 'runtime> ReplyPayloadSendResourcesV1<'borrow, 'runtime> {
    pub(crate) fn bind_task<'publisher>(
        self,
        task: BoundReplyPayloadTaskV1<'publisher>,
    ) -> BufferedPayloadSendTransaction<'borrow, 'runtime, 'publisher> {
        let ReplyPayloadSendResourcesV1 {
            context,
            handles,
            c2u_send_capability,
            client_sequence_capability,
            upstream_sequence_capability,
            pending_payload,
            receive_returns,
            receiver,
            recovery_retention,
        } = self;
        BufferedPayloadSendTransaction {
            context,
            task,
            handles,
            c2u_send_capability,
            client_sequence_capability,
            upstream_sequence_capability,
            pending_payload,
            receive_returns,
            receiver,
            recovery_retention,
        }
    }
}

#[cfg(test)]
#[path = "handshake_payload/allocation_tests.rs"]
mod allocation_tests;
