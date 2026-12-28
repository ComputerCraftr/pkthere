//! Consuming packet finality after a retained send has released serving guards.
//!
//! The retained owner carries the task and its original receive/stats frontier.
//! The recorder is borrowed only here, after submission, never while waiting for
//! an absolute slot. No caller receives a split task/result/frontier tuple.

use super::retained_backend::{
    CompletedRetainedBackendObservationV1, RetainedDataPayloadSendOutputV1,
};
use super::send_outcome::PacketSendEventIdentityV1;
use super::{
    BoundSyncBackendResultV1, PayloadBackendTerminalV1, SyncSendAttemptV1,
    SyncSendFailureEvidenceV1,
};
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::control_plane::WorkerSyncPayloadClaimV1::{Absent, Present};
use crate::control_plane::WorkerSyncSendTaskV1;
use crate::diagnostics::PacketTraceId;
use crate::net::packet_transaction::PacketContext;
use crate::net::packet_transaction::{PacketDisposition, log_packet_send_disposition};
use crate::net::payload::BoundPacketStatsObligationV1;
use crate::net::session::HandledSendOutcome;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use socket2::SockAddr;
use std::mem::ManuallyDrop;
use std::time::Instant;

#[must_use = "retained backend evidence must complete its exact packet task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct PersistentSyncBackendCompletionV1 {
    pub(super) task: ManuallyDrop<Option<WorkerSyncSendTaskV1>>,
    pub(super) backend: ManuallyDrop<Option<RetainedDataPayloadSendOutputV1>>,
    pub(super) event: PacketSendEventIdentityV1,
    pub(super) destination: SockAddr,
    pub(super) received_at: Instant,
    pub(super) trace: Option<PacketTraceId>,
}

impl PersistentSyncBackendCompletionV1 {
    pub(in crate::net::packet_transaction) fn finish(
        mut self,
        context: &mut PacketContext<'_, '_>,
    ) -> SyncSendAttemptV1 {
        let task = self.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained completion lost its exact packet task")
        });
        let backend = self.backend.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained completion lost its backend evidence")
        });
        let mut accounting_context = PacketContext {
            worker_id: context.worker_id,
            t_start: context.t_start,
            t_event: self.received_at,
            cfg: context.cfg,
            stats: context.stats,
            flow_state: context.flow_state,
            flow_lane: context.flow_lane,
            flow_snapshot: context.flow_snapshot,
        };
        let terminal = CompletedRetainedBackendObservationV1 {
            runtime: (&mut accounting_context, self.event, &self.destination),
            trace: self.trace,
            backend,
        }
        .terminalize();
        match terminal {
            Ok(PayloadBackendTerminalV1 { result, finality }) => {
                let task = match task.claim_payload_for_send() {
                    Present(payload) => {
                        let packet = payload.into_send_transaction();
                        let task = BoundPacketStatsObligationV1::bind(
                            packet.into_stats_obligation(),
                            finality,
                        )
                        .terminalize()
                        .into_owner()
                        .restore();
                        // Sync accounting deliberately defers success projection
                        // until the exact retained packet obligation completes.
                        // No-payload cadence and failed/deferred backends cannot
                        // mint this packet's successful terminal disposition.
                        if let HandledSendOutcome::Sent {
                            used_unconnected, ..
                        } = result.outcome()
                            && let Some(trace) = self.trace
                        {
                            log_packet_send_disposition(
                                accounting_context.cfg,
                                trace,
                                PacketDisposition::Forwarded,
                                used_unconnected,
                            );
                        }
                        task
                    }
                    Absent(absent) => {
                        drop(finality);
                        absent.into_task()
                    }
                };
                SyncSendAttemptV1::Complete(
                    task.bind_backend(BoundSyncBackendResultV1 { result }.terminalize()),
                )
            }
            Err(failure) => SyncSendAttemptV1::Failed(SyncSendFailureEvidenceV1 { task, failure }),
        }
    }
}

impl Drop for PersistentSyncBackendCompletionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-persistent-sync-backend-completion|drop"]
    fn drop(&mut self) {
        if self.task.is_some() || self.backend.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{PacketSendEventIdentityV1, PersistentSyncBackendCompletionV1};
    use crate::allocation_test_support::count_allocations;
    #[cfg(not(miri))]
    use crate::app_runtime::ReceiveWorkspaceDimensionV1;
    #[cfg(not(miri))]
    use crate::cli::IcmpReplyIdRequest;
    use crate::cli::SupportedProtocol::ICMP;
    use crate::control_plane::sync_payload_lanes_v1;
    use crate::control_plane::test_support::begin_due_attempt;
    #[cfg(not(miri))]
    use crate::deferred_observability::{
        DiagnosticCodeV1, DiagnosticRuntimeV1, install_worker_diagnostics_v1,
    };
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::ClientFlowKey::Udp;
    #[cfg(not(miri))]
    use crate::flow_state::FlowRuntimeStateV1;
    #[cfg(not(miri))]
    use crate::net::framing_shim::SessionId;
    use crate::net::managed_socket::{
        ManagedPacketBackendCompletionV1, ModeledManagedSendBackendV1,
    };
    use crate::net::packet_transaction::AdmittedPacketIdentityV1;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::admission_test_support::test_config;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::client_loop::test_support::unused_manager;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::dispatch::SyncSendAttemptV1;
    use crate::net::packet_transaction::dispatch::retained_backend::RetainedDataPayloadSendOutputV1;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::{PacketContext, PacketDisposition, PacketReceiver};
    use crate::net::payload::{BufferedPayload, PayloadEvent};
    #[cfg(not(miri))]
    use crate::net::sock_mgr::ReceiverRole;
    #[cfg(not(miri))]
    use crate::stats::{ProducerSealResult, Stats};
    use socket2::SockAddr;
    use std::mem::{ManuallyDrop, forget};
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-supplement|persistent-success-terminal-trace-v1"]
    fn retained_success_terminal_emits_one_original_trace_without_allocating_or_tracing_cadence() {
        for (has_payload, unconnected) in [(true, false), (true, true), (false, false)] {
            let mut cfg = test_config(IcmpReplyIdRequest::Default);
            cfg.debug_logs.packet_dump = true;
            let mut manager = unused_manager("127.0.0.1:43199".parse().unwrap());
            let mut receiver = PacketReceiver::new(
                manager.claim_receiver(ReceiverRole::Listener, 0).unwrap(),
                ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
            )
            .unwrap();
            let flow = FlowRuntimeStateV1::new();
            let mut stats = Stats::with_worker_shards(1);
            let mut recorder = stats.recorder(0);
            let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
            let mut worker = bootstrap.take_worker(0).unwrap();
            let control = bootstrap.take_control_plane().unwrap();
            let trace = if has_payload {
                let payload = receiver.retained_payload_for_shutdown_test(&mut recorder);
                let trace = payload.trace();
                worker
                    .admit_or_supersede(payload)
                    .expect_admitted("retain original packet");
                trace
            } else {
                None
            };
            let task = begin_due_attempt(&mut worker).unwrap();
            let event = PacketSendEventIdentityV1::from_event(&task.payload().map_or_else(
                || PayloadEvent::cadence_packet(7, 0, SessionId::for_tests()),
                |payload| payload.as_event(),
            ));
            let now = Instant::now();
            let owner = PersistentSyncBackendCompletionV1 {
                task: ManuallyDrop::new(Some(task)),
                backend: ManuallyDrop::new(Some(RetainedDataPayloadSendOutputV1 {
                    backend: ManagedPacketBackendCompletionV1::modeled_for_packet(
                        Ok(if unconnected {
                            ModeledManagedSendBackendV1::unconnected(17)
                        } else {
                            ModeledManagedSendBackendV1::connected(17)
                        }
                        .execute()),
                        now,
                        now,
                    ),
                    deferred: Ok(None),
                    submission: None,
                })),
                event,
                destination: SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 41078))),
                received_at: now,
                trace,
            };
            let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).unwrap();
            let installed =
                install_worker_diagnostics_v1(diagnostics.take_worker(0).unwrap()).unwrap();
            let mut consumer = diagnostics.take_consumer().unwrap();
            diagnostics.take_supervisor().unwrap().finish();
            diagnostics.take_stats_output().unwrap().terminal_release();
            diagnostics.seal_unclaimed().unwrap();
            let ((), allocations) = count_allocations(|| {
                let completed = match owner.finish(&mut PacketContext::new(
                    0,
                    now,
                    now,
                    &cfg,
                    &mut recorder,
                    &flow,
                )) {
                    SyncSendAttemptV1::Complete(completed) => completed,
                    _ => panic!("successful actual backend must complete its exact packet"),
                };
                let (payload, _) = worker
                    .complete_from_actual_send(completed)
                    .unwrap()
                    .into_terminal_parts();
                if let Some(payload) = payload {
                    receiver
                        .bind_terminal_payload_v1(payload, &mut recorder)
                        .terminalize()
                        .unwrap();
                }
            });
            assert_eq!(allocations, 0);
            installed.finish().unwrap().seal();
            let terminals: Vec<_> = consumer
                .drain_record_values_for_test()
                .into_iter()
                .filter(|record| record.code == DiagnosticCodeV1::PacketDisposition)
                .map(|record| (record.packet, record.values[0], record.values[1]))
                .collect();
            let expected = if has_payload {
                vec![(
                    1,
                    PacketDisposition::Forwarded.wire_code(),
                    if unconnected { 2 } else { 1 },
                )]
            } else {
                vec![]
            };
            assert_eq!(terminals, expected);
            assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
            receiver.assert_all_buffers_returned_for_test();
            consumer.finish_for_test();
            let _empty = worker.finish_for_worker_shutdown().unwrap();
            control.finish_for_shutdown();
            stats.terminal_release();
        }
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-persistent-sync-backend-completion|drop"]
    fn abandoned_retained_completion_keeps_exact_packet_task_without_cleanup() {
        let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).expect("sync lane");
        let mut worker = bootstrap.take_worker(0).expect("worker owner");
        let _control = bootstrap.take_control_plane().expect("control owner");
        let peer = SocketAddr::from(([127, 0, 0, 1], 41078));
        let received_at = Instant::now();
        let event = PayloadEvent::user_payload_plain(ICMP, b"retained-completion");
        let identity = PacketSendEventIdentityV1::from_event(&event);
        let payload = BufferedPayload::from_event_at_with_identity_for_test(
            &event,
            None,
            received_at,
            Some(AdmittedPacketIdentityV1::for_test_exact(
                Udp(LogicalEndpoint::from_socket_addr(peer)),
                None,
                1,
                1,
            )),
        );
        assert!(
            worker
                .admit_or_supersede(payload)
                .expect_admitted("admit")
                .is_none()
        );
        let task = begin_due_attempt(&mut worker).expect("exact packet task");
        let owner = PersistentSyncBackendCompletionV1 {
            task: ManuallyDrop::new(Some(task)),
            backend: ManuallyDrop::new(Some(RetainedDataPayloadSendOutputV1 {
                backend: ManagedPacketBackendCompletionV1::modeled_for_packet(
                    Ok(ModeledManagedSendBackendV1::connected(19).execute()),
                    received_at,
                    received_at,
                ),
                deferred: Ok(None),
                submission: None,
            })),
            event: identity,
            destination: SockAddr::from(peer),
            received_at,
            trace: None,
        };
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert!(worker.active_send_blocks_shutdown_for_test());
        // The abandonment contract deliberately retains the physical task;
        // normal packet cleanup must not be simulated after this fatal path.
        forget(worker);
        forget(bootstrap);
    }
}
