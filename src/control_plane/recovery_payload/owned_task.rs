//! Retained recovery tasks own their exact completion endpoint across iterations.
use super::WorkerRecoveryRetentionV1;
use super::{
    BoundRecoveryCompletionPublicationV1, RecoveryCompletionRequestV1, WorkerRecoveryPayloadV1,
    record_recovery_completion_publication_abandonment_v1,
};
use crate::control_plane::CompletedWorkerSyncSendV1;
use crate::flow_state::RecoveryPayloadSendTaskV1;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use std::mem::ManuallyDrop;

#[must_use = "owned recovery task must return its exact completion endpoint"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct OwnedRecoveryPayloadSendTaskV1 {
    worker: ManuallyDrop<Option<WorkerRecoveryPayloadV1>>,
    task: ManuallyDrop<Option<RecoveryPayloadSendTaskV1>>,
}

#[must_use = "route-bound recovery task retains its exact completion endpoint"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct PreparedOwnedRecoveryPayloadSendTaskV1 {
    owner: OwnedRecoveryPayloadSendTaskV1,
    expected_ack_destination: ExpectedUpstreamAckDestinationV1,
}

#[must_use = "owned recovery completion must publish before its endpoint returns"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct OwnedRecoveryCompletionPublicationV1 {
    worker: ManuallyDrop<Option<WorkerRecoveryPayloadV1>>,
    request: ManuallyDrop<Option<RecoveryCompletionRequestV1>>,
}

impl WorkerRecoveryPayloadV1 {
    pub(crate) fn claim_owned_task(
        slot: &mut Option<Self>,
    ) -> Result<Option<OwnedRecoveryPayloadSendTaskV1>, RuntimeFailure> {
        let worker = slot
            .as_mut()
            .ok_or_else(|| RuntimeFailure::fatal_static("recovery endpoint is already retained"))?;
        let task = worker
            .tasks
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("recovery task lane was corrupted"))?;
        Ok(task.map(|task| OwnedRecoveryPayloadSendTaskV1 {
            worker: ManuallyDrop::new(slot.take()),
            task: ManuallyDrop::new(Some(task)),
        }))
    }
}

impl OwnedRecoveryPayloadSendTaskV1 {
    pub(crate) fn bind_expected_ack_destination(
        self,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    ) -> PreparedOwnedRecoveryPayloadSendTaskV1 {
        PreparedOwnedRecoveryPayloadSendTaskV1 {
            owner: self,
            expected_ack_destination,
        }
    }
    pub(crate) fn retention_mut(&mut self) -> &mut WorkerRecoveryRetentionV1 {
        self.worker
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("owned recovery lost endpoint"))
            .retention_mut()
    }

    pub(crate) fn cancel_before_submission(mut self) -> OwnedRecoveryCompletionPublicationV1 {
        let completion = self
            .task
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("owned recovery lost task"))
            .cancel_before_submission();
        OwnedRecoveryCompletionPublicationV1 {
            worker: ManuallyDrop::new(self.worker.take()),
            request: ManuallyDrop::new(Some(RecoveryCompletionRequestV1 {
                completion: Some(completion),
                expected_ack_destination: None,
                #[cfg(test)]
                retention_probe: None,
            })),
        }
    }
}

impl PreparedOwnedRecoveryPayloadSendTaskV1 {
    pub(crate) fn retention_mut(&mut self) -> &mut WorkerRecoveryRetentionV1 {
        self.owner.retention_mut()
    }

    pub(crate) fn cancel_before_submission(self) -> OwnedRecoveryCompletionPublicationV1 {
        self.owner.cancel_before_submission()
    }

    pub(crate) fn bind_actual_sync_backend(
        self,
        completed: &CompletedWorkerSyncSendV1,
    ) -> OwnedRecoveryCompletionPublicationV1 {
        let Self {
            mut owner,
            expected_ack_destination,
        } = self;
        let completion = owner
            .task
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("owned recovery lost task"))
            .complete_actual_sync_backend(completed);
        OwnedRecoveryCompletionPublicationV1 {
            worker: ManuallyDrop::new(owner.worker.take()),
            request: ManuallyDrop::new(Some(RecoveryCompletionRequestV1 {
                completion: Some(completion),
                expected_ack_destination: Some(expected_ack_destination),
                #[cfg(test)]
                retention_probe: None,
            })),
        }
    }
}

impl OwnedRecoveryCompletionPublicationV1 {
    pub(crate) fn terminalize(mut self) -> Result<WorkerRecoveryPayloadV1, RuntimeFailure> {
        let worker = self.worker.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned recovery publication lost endpoint")
        });
        let request = self.request.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned recovery publication lost request")
        });
        BoundRecoveryCompletionPublicationV1 {
            worker,
            request: Some(ManuallyDrop::new(request)),
        }
        .terminalize()?;
        Ok(self.worker.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned recovery publication lost returned endpoint")
        }))
    }
}

impl Drop for OwnedRecoveryPayloadSendTaskV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-owned-recovery-task|drop"]
    fn drop(&mut self) {
        if self.worker.is_some() || self.task.is_some() {
            record_recovery_completion_publication_abandonment_v1();
        }
    }
}

impl Drop for OwnedRecoveryCompletionPublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-owned-recovery-publication|drop"]
    fn drop(&mut self) {
        if self.worker.is_some() || self.request.is_some() {
            record_recovery_completion_publication_abandonment_v1();
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::WorkerRecoveryPayloadV1;
    use crate::allocation_test_support::count_allocations;
    #[cfg(not(miri))]
    use crate::app_runtime::ReceiveWorkspaceDimensionV1;
    #[cfg(not(miri))]
    use crate::cli::IcmpReplyIdRequest;
    use crate::cli::SupportedProtocol;
    #[cfg(not(miri))]
    use crate::control_plane::WorkerSyncPayloadClaimV1::Present;
    #[cfg(not(miri))]
    use crate::control_plane::{BoundRecoveryRetryV1, RecoveryBackendResourcesV1};
    #[cfg(not(miri))]
    use crate::control_plane::{deferred_upstream_control_lanes_v1, sync_payload_lanes_v1};
    use crate::control_plane::{pending_control_wake_v1, recovery_payload_lanes_v1};
    #[cfg(not(miri))]
    use crate::endpoint::LogicalEndpoint;
    #[cfg(not(miri))]
    use crate::flow_key::ClientFlowKey;
    #[cfg(not(miri))]
    use crate::flow_state::FlowReaderLane;
    #[cfg(not(miri))]
    use crate::flow_state::send_transaction_core::recovery_send::{
        RecoverySendResourcesV1, service_upstream_recovery_payload_task,
    };
    use crate::flow_state::{
        FlowRuntimeStateV1, RecoveryInitialSendCompletionV1, RecoveryPayloadSendTaskV1,
        activate_upstream_session,
    };
    use crate::net::framing_shim::SessionId;
    #[cfg(not(miri))]
    use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
    #[cfg(not(miri))]
    use crate::net::icmp_sequence::install_outbound_request_session;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::AdmittedPacketIdentityV1;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::admission_test_support::test_config;
    #[cfg(not(miri))]
    use crate::net::packet_transaction::test_support::{forwarding_handles, unused_manager};
    #[cfg(not(miri))]
    use crate::net::packet_transaction::{
        PacketContext, PacketReceiver, WorkerSendCapabilityV1, WorkerSyncPayloadFinalityV1,
    };
    #[cfg(not(miri))]
    use crate::net::payload::BufferedPayload;
    use crate::net::payload::PayloadEvent;
    #[cfg(not(miri))]
    use crate::net::sock_mgr::ReceiverRole;
    #[cfg(not(miri))]
    use crate::stats::{ProducerSealResult, Stats};
    #[cfg(not(miri))]
    use crate::worker_support::prepared_upstream_permit;
    #[cfg(not(miri))]
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    fn actual_recovery_task(state: &FlowRuntimeStateV1) -> RecoveryPayloadSendTaskV1 {
        activate_upstream_session(state, 41);
        let session = SessionId::new(41).expect("session");
        let now = Instant::now();
        let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"owned recovery");
        assert!(
            state
                .retain_first_upstream_recovery_payload(
                    &event,
                    None,
                    (now, now + Duration::from_secs(10)),
                    RecoveryInitialSendCompletionV1::scripted_failed(session, 7)
                )
                .owns_recovery()
        );
        state
            .take_due_upstream_recovery_payload_send_at_for_test(now + Duration::from_secs(1))
            .expect("due transaction")
            .expect("actual task")
    }

    #[cfg(not(miri))]
    #[derive(Clone, Copy)]
    enum RetryMeasurementV1 {
        AbandonBound,
        Execute,
        AbandonFailed,
    }

    #[cfg(not(miri))]
    fn measure_actual_bound_retry(measurement: RetryMeasurementV1) {
        let state = FlowRuntimeStateV1::new();
        let source = SocketAddr::from(([127, 0, 0, 1], 41281));
        let flow_key = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(source));
        state
            .reserve_client_flow()
            .publish_locked(flow_key)
            .expect("publish retry flow");
        let recovery = actual_recovery_task(&state);
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut lanes = recovery_payload_lanes_v1(1, &wake).unwrap();
        let mut worker = lanes.take_client_worker(0).unwrap();
        let mut control = lanes.take_control_plane().unwrap();
        control.lanes[0]
            .tasks
            .try_push(recovery)
            .unwrap_or_else(|_| panic!("publish actual recovery"));
        let peer = SocketAddr::from(([127, 0, 0, 1], 41282));
        let mut handles = forwarding_handles(
            SupportedProtocol::ICMP,
            SocketAddr::from(([127, 0, 0, 1], 41281)),
            peer,
        );
        let mut send = WorkerSendCapabilityV1::new(true, 0, &handles).unwrap();
        let expected = send.expected_upstream_ack_destination(&handles).unwrap();
        let mut manager = unused_manager(peer);
        let mut receiver = PacketReceiver::new(
            manager.claim_receiver(ReceiverRole::Upstream, 0).unwrap(),
            ReceiveWorkspaceDimensionV1::for_test(4),
        )
        .unwrap();
        let arena = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
        install_outbound_request_session(&arena, SessionId::new(41).unwrap()).unwrap();
        let mut sequence = arena.worker_capability();
        let mut pending_lanes = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
        let mut pending = pending_lanes.take_worker(0).unwrap();
        let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"owned recovery");
        let payload = BufferedPayload::from_event_at_with_identity_for_test(
            &event,
            None,
            Instant::now(),
            Some(AdmittedPacketIdentityV1::for_test(flow_key, None)),
        );
        assert!(
            pending
                .admit_or_supersede(payload)
                .expect_admitted("retain retry packet")
                .is_none()
        );
        let mut deferred_lanes = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
        let mut deferred = deferred_lanes.take_worker(0).unwrap();
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.upstream_proto = SupportedProtocol::ICMP;
        let stats = Stats::new(usize::MAX, false).unwrap();
        let mut recorder = stats.try_recorder(usize::MAX).unwrap();
        let pending_task = pending
            .bind_due_attempt()
            .finalize_before_prepare(
                WorkerSyncPayloadFinalityV1::for_receiver(&mut receiver, &mut recorder),
                &cfg,
            )
            .unwrap_or_else(|_| panic!("prepare exact recovery packet"));
        let Present(payload) = pending_task.claim_payload_for_send() else {
            panic!("recovery packet disappeared");
        };
        let stable =
            prepared_upstream_permit(&state, FlowReaderLane::new(0), &handles, &mut sequence)
                .expect("bind exact active sequence and flow");
        if matches!(measurement, RetryMeasurementV1::AbandonFailed) {
            // Simulate a mismatched publication after the exact stable permit
            // was captured. The production backend must reject the foreign
            // physical socket identity before attempting a syscall.
            assert_ne!(
                handles.route.upstream.evidence_key,
                handles.route.listener.evidence_key
            );
            handles.route.upstream.evidence_key = handles.route.listener.evidence_key;
        }
        let task = worker
            .try_bind_task()
            .unwrap()
            .expect("claim actual recovery task");
        let now = Instant::now();
        let mut context = PacketContext::new(0, now, now, &cfg, &mut recorder, &state);
        let owner: BoundRecoveryRetryV1<'_, '_, '_, '_, '_> = BoundRecoveryRetryV1::bind(
            task,
            payload.into_send_transaction(),
            stable,
            &mut pending,
            RecoveryBackendResourcesV1 {
                context: &mut context,
                handles: &handles,
                send: &mut send,
                sequence: &mut sequence,
                deferred: &mut deferred,
            },
            expected,
            None,
        );
        if matches!(measurement, RetryMeasurementV1::AbandonBound) {
            let (((), allocations), deallocations) =
                crate::allocation_test_support::count_deallocations(|| {
                    count_allocations(|| drop(owner))
                });
            assert_eq!(allocations, 0);
            assert_eq!(deallocations, 0);
            assert!(control.lanes[0].completions.try_pop().unwrap().is_none());
        } else if matches!(measurement, RetryMeasurementV1::AbandonFailed) {
            super::super::retry_backend::arm_failed_retry_probe_for_test();
            assert!(
                owner.execute().is_err(),
                "actual backend failure must be observed"
            );
            let (allocations, deallocations) =
                super::super::retry_backend::take_failed_retry_probe_for_test()
                    .expect("actual backend reached its failed owner");
            assert_eq!(allocations, 0);
            assert_eq!(deallocations, 0);
            assert!(control.lanes[0].completions.try_pop().unwrap().is_none());
        } else {
            let (result, allocations) = count_allocations(|| owner.execute());
            assert_eq!(allocations, 0);
            assert!(result.is_ok(), "actual retry backend failed: {result:?}");
            assert!(control.lanes[0].completions.try_pop().unwrap().is_some());
        }
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-bound-recovery-retry|drop"]
    fn abandoned_actual_bound_recovery_retry_retains_transaction_without_heap_work() {
        measure_actual_bound_retry(RetryMeasurementV1::AbandonBound);
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-evidence|allocation-hot-bound-recovery-retry-execute|invoke"]
    fn actual_bound_recovery_retry_executes_without_allocating() {
        measure_actual_bound_retry(RetryMeasurementV1::Execute);
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-evidence|recovery-failed-retry-abandonment-v1|drop"]
    fn abandoned_actual_failed_recovery_retains_both_exact_owners_without_heap_work() {
        measure_actual_bound_retry(RetryMeasurementV1::AbandonFailed);
    }

    #[test]
    #[cfg(not(miri))]
    fn recovery_service_with_missing_packet_completes_the_actual_task_without_abandonment() {
        let state = FlowRuntimeStateV1::new();
        let (wake, wake_consumer) = pending_control_wake_v1();
        let mut lanes = recovery_payload_lanes_v1(1, &wake).unwrap();
        let mut worker = lanes.take_client_worker(0).unwrap();
        let mut control = lanes.take_control_plane().unwrap();
        control.lanes[0]
            .tasks
            .try_push(actual_recovery_task(&state))
            .unwrap_or_else(|_| panic!("publish actual recovery task"));
        let peer = SocketAddr::from(([127, 0, 0, 1], 41282));
        let handles = forwarding_handles(
            SupportedProtocol::ICMP,
            SocketAddr::from(([127, 0, 0, 1], 41281)),
            peer,
        );
        let mut send = WorkerSendCapabilityV1::new(true, 0, &handles).unwrap();
        assert!(send.expected_upstream_ack_destination(&handles).is_ok());
        let mut manager = unused_manager(peer);
        let mut receiver = PacketReceiver::new(
            manager.claim_receiver(ReceiverRole::Upstream, 0).unwrap(),
            ReceiveWorkspaceDimensionV1::for_test(4),
        )
        .unwrap();
        let arena = IcmpSequenceArenaOwnerV1::new();
        let mut sequence = arena.worker_capability();
        let mut pending_lanes = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
        let mut pending = pending_lanes.take_worker(0).unwrap();
        let pending_control = pending_lanes.take_control_plane().unwrap();
        let mut deferred_lanes = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
        let mut deferred = deferred_lanes.take_worker(0).unwrap();
        let deferred_control = deferred_lanes.take_control_plane().unwrap();
        let cfg = test_config(IcmpReplyIdRequest::Default);
        let mut stats = Stats::with_worker_shards(1);
        let mut recorder = stats.recorder(0);
        let now = Instant::now();
        super::super::reset_recovery_completion_publication_abandonments_v1();
        let result = service_upstream_recovery_payload_task(RecoverySendResourcesV1 {
            context: &mut PacketContext::new(0, now, now, &cfg, &mut recorder, &state),
            handles: &handles,
            send_capability: &mut send,
            upstream_sequence_capability: &mut sequence,
            deferred_upstream_control: &mut deferred,
            recovery_payload: &mut worker,
            pending_payload: &mut pending,
            receiver: &mut receiver,
        });
        assert!(
            result.is_err(),
            "missing packet cannot be a successful send"
        );
        assert_eq!(
            super::super::recovery_completion_publication_abandonments_v1(),
            0
        );
        let mut completed = control.lanes[0]
            .completions
            .try_pop()
            .unwrap()
            .expect("claimed recovery task must publish cancellation");
        assert!(control.lanes[0].completions.try_pop().unwrap().is_none());
        let resolved = completed
            .completion
            .take()
            .unwrap()
            .bind_control_plane(&state)
            .execute()
            .expect("cancel the exact actual recovery task");
        assert!(!resolved.packet_retired());
        assert!(resolved.into_pending_reset().is_none());
        pending
            .finish_for_worker_shutdown()
            .unwrap()
            .bind_worker_finality(
                WorkerSyncPayloadFinalityV1::for_receiver(&mut receiver, &mut recorder),
                &cfg,
            )
            .terminalize()
            .unwrap();
        pending_control.finish_for_shutdown();
        let _reset = state.reset();
        worker.terminal_release();
        control.terminal_release().unwrap();
        deferred.terminal_release();
        deferred_control.terminal_release();
        sequence.retire_control_plane();
        send.retire().unwrap();
        let (retired, transport) = receiver.retire().into_parts();
        retired.unwrap();
        transport.retire();
        wake.terminal_release();
        drop(wake_consumer);
        assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    }

    #[test]
    #[doc = "pkthere-evidence|owned-recovery-endpoint-cancellation|LIFECYCLE-API-SURFACE-001|production-core|native|control_plane::recovery_payload::owned_task::tests::cancellation_returns_only_the_claimed_endpoint_and_completes_actual_task"]
    #[doc = "pkthere-allocation-supplement|owned-recovery-cancellation"]
    fn cancellation_returns_only_the_claimed_endpoint_and_completes_actual_task() {
        let (wake, wake_consumer) = pending_control_wake_v1();
        let mut lanes = recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
        let mut worker = Some(lanes.take_client_worker(0).expect("worker endpoint"));
        let mut control = lanes.take_control_plane().expect("control endpoint");
        assert!(
            WorkerRecoveryPayloadV1::claim_owned_task(&mut worker)
                .expect("empty task lane")
                .is_none()
        );
        assert!(worker.is_some());
        let state = FlowRuntimeStateV1::new();
        let task = actual_recovery_task(&state);
        control.lanes[0]
            .tasks
            .try_push(task)
            .unwrap_or_else(|_| panic!("publish exact task"));
        let (returned, allocations) = count_allocations(|| {
            let task = WorkerRecoveryPayloadV1::claim_owned_task(&mut worker)
                .expect("claim exact task")
                .expect("published task");
            assert!(
                worker.is_none(),
                "retained task owns the entire exact endpoint"
            );
            assert!(
                WorkerRecoveryPayloadV1::claim_owned_task(&mut worker).is_err(),
                "duplicate endpoint claim fails"
            );
            task.cancel_before_submission().terminalize()
        });
        assert_eq!(allocations, 0);
        worker = Some(returned.expect("publish cancellation and return endpoint"));
        let mut completion = control.lanes[0]
            .completions
            .try_pop()
            .expect("completion lane")
            .expect("one completion");
        assert!(
            control.lanes[0]
                .completions
                .try_pop()
                .expect("empty completion lane")
                .is_none()
        );
        let resolution = completion
            .completion
            .take()
            .expect("actual cancellation")
            .bind_control_plane(&state)
            .execute()
            .expect("resolve exact task");
        assert!(
            !resolution.packet_retired(),
            "cancelled retry retains the bounded recovery obligation"
        );
        assert!(resolution.into_pending_reset().is_none());
        assert!(
            WorkerRecoveryPayloadV1::claim_owned_task(&mut worker)
                .expect("returned endpoint reusable")
                .is_none()
        );
        let _reset = state.reset();
        worker.take().expect("returned endpoint").terminal_release();
        control.terminal_release().expect("control finality");
        wake.terminal_release();
        drop(wake_consumer);
    }

    #[test]
    #[cfg(not(miri))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-owned-recovery-task|drop"]
    #[doc = "pkthere-allocation-evidence|allocation-drop-owned-recovery-publication|drop"]
    fn abandonment_retains_task_and_endpoint_without_publishing_or_allocating() {
        for abandon_publication in [false, true] {
            let (wake, _wake_consumer) = pending_control_wake_v1();
            let mut lanes = recovery_payload_lanes_v1(1, &wake).expect("recovery lanes");
            let mut worker = Some(lanes.take_client_worker(0).expect("worker endpoint"));
            let mut control = lanes.take_control_plane().expect("control endpoint");
            let state = FlowRuntimeStateV1::new();
            control.lanes[0]
                .tasks
                .try_push(actual_recovery_task(&state))
                .unwrap_or_else(|_| panic!("publish actual task"));
            let task = WorkerRecoveryPayloadV1::claim_owned_task(&mut worker)
                .expect("exact claim")
                .expect("actual task");
            let ((), allocations) = if abandon_publication {
                let terminal = task.cancel_before_submission();
                count_allocations(|| drop(terminal))
            } else {
                count_allocations(|| drop(task))
            };
            assert_eq!(allocations, 0);
            assert!(
                worker.is_none(),
                "abandonment cannot release retained endpoint"
            );
            assert!(
                control.lanes[0]
                    .completions
                    .try_pop()
                    .expect("completion lane")
                    .is_none(),
                "abandonment cannot invent successful publication"
            );
            assert!(
                state
                    .take_due_upstream_recovery_payload_send_at_for_test(
                        Instant::now() + Duration::from_secs(2)
                    )
                    .expect("retained core")
                    .is_none(),
                "abandonment excludes a successor task"
            );
            control.terminal_release().expect("control lane finality");
            wake.terminal_release();
        }
    }
}
