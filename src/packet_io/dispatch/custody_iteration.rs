//! The loop's arbitration belongs to the complete retained custody owner.
use super::sync_custody::SyncWorkerCustodyV1;
use crate::runtime_support::RuntimeFailure;
use std::time::Instant;

#[must_use = "iteration service decision must be executed by the owning worker"]
pub(in crate::net::packet_transaction) enum SyncIterationServiceV1 {
    Slot,
    Background,
}

impl SyncWorkerCustodyV1<'_> {
    pub(in crate::net::packet_transaction) fn begin_loop_iteration(
        &mut self,
        now: Instant,
    ) -> Result<SyncIterationServiceV1, RuntimeFailure> {
        // A retained owner excludes ordinary work only at its narrow guard.
        // In particular, do not claim another control-lane task inside it.
        if let Some(prepared) = self.prepared_mut() {
            let immediate = prepared.requires_immediate_service(now).map_err(|_| {
                RuntimeFailure::fatal_static("retained synchronized slot poll failed")
            })?;
            if immediate {
                return Ok(SyncIterationServiceV1::Slot);
            }
        }
        if let Self::Idle(idle) = self
            && let Some(schedule) = idle.schedule_slot().as_mut()
        {
            let slot_ready = schedule
                .slot_ready_for_prestage(now)
                .map_err(|_| RuntimeFailure::fatal_static("synchronized slot poll failed"))?;
            if slot_ready {
                // One unsuccessful preparation probe must yield a bounded
                // background turn while it is still safe. This is a scheduling
                // preference only: once the first background stage no longer
                // fits, the immutable guard retains priority.
                if idle
                    .take_failed_prestage_background_if_safe(now)
                    .map_err(|_| {
                        RuntimeFailure::fatal_static(
                            "synchronized failed-prestage arbitration lost its slot",
                        )
                    })?
                {
                    return Ok(SyncIterationServiceV1::Background);
                }
                // Control publication is observed before choosing the next
                // slot's packet, preserving control/data/cadence priority.
                return Ok(SyncIterationServiceV1::Slot);
            }
        }
        // Control publication is non-slot-safe. It may only begin after the
        // immutable schedule has proved that the preparation interval and
        // narrow guard are not active for this sample.
        self.control().poll_control_send()?;
        Ok(SyncIterationServiceV1::Background)
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::SyncIterationServiceV1;
    #[cfg(not(loom))]
    use super::SyncWorkerCustodyV1;
    #[cfg(not(loom))]
    use crate::allocation_test_support::{count_allocations, count_deallocations};
    use crate::app_runtime::ReceiveWorkspaceDimensionV1;
    use crate::authority::{
        AuditDirection, AuditThreadRecord, IcmpRealtimeAuditEvidenceV1, WorkerAuditIdentity,
        WorkerAuditRegistry, record_worker_ready,
    };
    use crate::cli::{IcmpReplyIdRequest, RuntimeConfig, SupportedProtocol};
    use crate::control_plane::{
        ControlPlaneTxIdentityAuthorityV1, ControlTxPoolControlsV1, IcmpSequenceControlOwnersV1,
        deferred_upstream_control_lanes_v1, pending_control_wake_v1, recovery_payload_lanes_v1,
        reply_payload_lanes_v1, sync_payload_lanes_v1, tx_pool_control_lanes_v1,
    };
    use crate::deferred_observability::{DiagnosticRuntimeV1, install_worker_diagnostics_v1};
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::ClientFlowKey;
    use crate::flow_state::reset_client_flow_for_test;
    use crate::flow_state::{
        FlowReaderLane, FlowRuntimeStateV1, PacketFlowSnapshot, RelayReplyRejectionV1,
        ReplyIdHandshakeAck, TxHandshakeAckExecutionV1, WorkerFlowSharedV1,
        activate_upstream_session,
    };
    use crate::net::framing_shim::SessionId;
    use crate::net::icmp_sequence::{
        IcmpSequenceArenaOwnerV1, WorkerIcmpSequenceCapabilityV1,
        activate_receive_session_for_test, install_outbound_request_session,
    };
    use crate::net::packet_transaction::admission_test_support::test_config;
    use crate::net::packet_transaction::client::ClientWorkerContext;
    use crate::net::packet_transaction::client_loop::test_support::CompleteClientIterationFixtureV1;
    #[cfg(loom)]
    use crate::net::packet_transaction::client_loop::test_support::RetainedTerminalModelV1;
    use crate::net::packet_transaction::client_loop::test_support::retained_test_execution_context as execution_context;
    use crate::net::packet_transaction::dispatch::persistent_control::PersistentControlSendV1;
    #[cfg(not(loom))]
    use crate::net::packet_transaction::dispatch::persistent_sync::PersistentDataSendV1;
    use crate::net::packet_transaction::dispatch::sync_custody::PersistentSyncTerminalV1;
    #[cfg(not(loom))]
    use crate::net::packet_transaction::dispatch::sync_custody::prepared_owner_test_support::MiriCustodyGraphV1;
    use crate::net::packet_transaction::dispatch::{
        IdleSyncCustodyV1, PersistentPreparationResourcesV1, PersistentSyncSendV1,
    };
    use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
    use crate::net::packet_transaction::test_support::{forwarding_handles, unused_manager};
    use crate::net::packet_transaction::{
        AdmittedPacketIdentityV1, IcmpTimingSlotRecordV1, PacketReceiver,
        ReceiveBufferLocalReturnsV1, ScriptedControlAttemptV1, ScriptedControlSendHarnessV1,
        StableForwardPermitV1, WorkerPublishedSendStateV1, WorkerSendCapabilityV1,
        WorkerSyncPayloadFinalityV1,
    };
    use crate::net::payload::{BufferedPayload, PayloadEvent, classify_c2u_data_or_cadence_event};
    use crate::net::sock_mgr::ReceiverRole;
    use crate::net::sock_mgr::WorkerSocketBundleV1;
    use crate::runtime_support::ShutdownControllerV1;
    use crate::stats::Stats;
    use crate::worker_support::with_forced_realtime_poll_failure;
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1;
    #[cfg(not(loom))]
    use std::mem::ManuallyDrop;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn packet(bytes: &[u8], client: SocketAddr, generation: u64) -> BufferedPayload {
        BufferedPayload::from_event_at_with_identity_for_test(
            &PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, bytes),
            None,
            Instant::now(),
            Some(AdmittedPacketIdentityV1::for_test_exact(
                ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(client)),
                None,
                generation,
                generation,
            )),
        )
    }

    fn replace_generation(
        flow: &Arc<FlowRuntimeStateV1>,
        client: SocketAddr,
        old: PacketFlowSnapshot,
    ) {
        let replacement = Arc::clone(flow);
        let publish = move || {
            reset_client_flow_for_test(replacement.reserve_client_flow());
            replacement
                .reserve_client_flow()
                .publish_locked(ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(
                    client,
                )))
                .unwrap();
            activate_upstream_session(&replacement, 714);
        };
        #[cfg(loom)]
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(publish)
            .unwrap()
            .join()
            .unwrap();
        #[cfg(not(loom))]
        publish();
        let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
        let replacement = flow
            .admission_snapshot_with_read(&read)
            .unwrap()
            .for_packet(None);
        read.release();
        assert_ne!(
            old, replacement,
            "actual publication must replace the prepared generation"
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum Scenario {
        Progress,
        #[cfg(loom)]
        ContinuousWait,
        Reset,
        #[cfg(loom)]
        WeakenedReset,
        ExpiredSlot,
        ReadyPublication,
        #[cfg(loom)]
        WeakenedReadyPublication,
        ControlCancel,
        ControlExecute,
        PreparedDataPollFailure,
        PreparedControlPollFailure,
        RelayCancel,
        RelayExpiredSlot,
        RelayReset,
    }

    impl Scenario {
        fn is_relay(self) -> bool {
            matches!(
                self,
                Self::RelayCancel | Self::RelayExpiredSlot | Self::RelayReset
            )
        }

        fn is_control(self) -> bool {
            matches!(
                self,
                Self::ControlCancel | Self::ControlExecute | Self::PreparedControlPollFailure
            )
        }
        fn services_background(self) -> bool {
            match self {
                #[cfg(loom)]
                Self::ContinuousWait => false,
                _ => true,
            }
        }

        fn replaces_generation(self) -> bool {
            match self {
                Self::Reset | Self::RelayReset => true,
                #[cfg(loom)]
                Self::WeakenedReset => true,
                _ => false,
            }
        }
        fn executes(self) -> bool {
            self.replaces_generation()
                || self.publishes_ready()
                || matches!(
                    self,
                    Self::Progress
                        | Self::ExpiredSlot
                        | Self::RelayExpiredSlot
                        | Self::ControlExecute
                )
        }
        fn publishes_ready(self) -> bool {
            match self {
                Self::ReadyPublication => true,
                #[cfg(loom)]
                Self::WeakenedReadyPublication => true,
                _ => false,
            }
        }
        fn starts_with_expired_slot(self) -> bool {
            if self.publishes_ready() {
                return true;
            }
            match self {
                Self::Reset
                | Self::ExpiredSlot
                | Self::ControlExecute
                | Self::RelayReset
                | Self::RelayExpiredSlot => true,
                #[cfg(loom)]
                Self::WeakenedReset => true,
                _ => false,
            }
        }

        fn fails_prepared_poll(self) -> bool {
            matches!(
                self,
                Self::PreparedDataPollFailure | Self::PreparedControlPollFailure
            )
        }
    }

    fn publish_ready_beside_prepared_active(flow: &FlowRuntimeStateV1, old: PacketFlowSnapshot) {
        let now = Instant::now();
        let mut transport = ScriptedControlSendHarnessV1::at_for_flow(flow, now, 0);
        flow.begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(30))
            .execute(&mut transport)
            .expect("prepare actual reserve while the active data owner is retained");
        let ScriptedControlAttemptV1::Sent(exchange) = transport.execute_due(flow).unwrap() else {
            panic!("real reserve control send must be due");
        };
        let TxHandshakeAckExecutionV1::Observed(observation) =
            exchange.observe_peer_response().unwrap()
        else {
            panic!("real reserve response must be observed");
        };
        assert!(matches!(
            observation.into_parts().0,
            ReplyIdHandshakeAck::ReserveReady { .. }
        ));
        let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
        let publication = flow.admission_snapshot_with_read(&read).unwrap();
        assert_eq!(publication.session_pool.pool.transmit_ready, 1);
        let current = publication.for_packet(None);
        assert_ne!(
            current, old,
            "the real ready publication advances its epoch"
        );
        assert!(current.same_prepared_send_identity(&old));
        assert_eq!(current.upstream_transmit_session_id, SessionId::new(713));
        read.release();
    }

    fn prepare_scenario<'anchor>(
        scenario: Scenario,
        idle: IdleSyncCustodyV1,
        context: &mut ClientWorkerContext<'_>,
        (flow_state, anchor): (
            &'anchor WorkerFlowSharedV1,
            &'anchor WorkerIcmpSequenceCapabilityV1,
        ),
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
        returns: &mut ReceiveBufferLocalReturnsV1,
    ) -> Result<PersistentSyncSendV1<'anchor>, PersistentSyncTerminalV1> {
        if scenario.is_control() {
            return PersistentControlSendV1::prepare(idle, context, handles, send)
                .map(PersistentSyncSendV1::control);
        }
        let read = context
            .flow_state
            .try_topology_read(context.flow_lane)
            .unwrap();
        let snapshot = context
            .flow_state
            .admission_snapshot_with_read(&read)
            .unwrap()
            .for_packet(None);
        let permit = StableForwardPermitV1::for_upstream_packet(read, &snapshot, handles);
        PersistentSyncSendV1::prepare(
            idle,
            PersistentPreparationResourcesV1 {
                anchor,
                flow_state,
                client_sequence: anchor,
                snapshot,
                permit,
                handles,
                send,
                cfg: context.cfg,
                finality: WorkerSyncPayloadFinalityV1::for_local_returns(returns, context.stats),
            },
        )
    }

    fn publish_control_scenario(
        flow: &Arc<FlowRuntimeStateV1>,
        handles: &WorkerSocketBundleV1,
        send: &WorkerSendCapabilityV1,
        endpoint: &mut ControlTxPoolControlsV1,
    ) -> (ScriptedControlSendHarnessV1, SessionId, u64) {
        let now = Instant::now();
        let mut transport = ScriptedControlSendHarnessV1::at(now, 0);
        let expected = send.expected_upstream_ack_destination(handles).unwrap();
        flow.begin_tx_pool_maintenance_for_model(expected.id(), now, now + Duration::from_secs(30))
            .execute(&mut transport)
            .expect("prepare actual background reserve beside active session");
        let task = transport
            .reserve_due(flow)
            .unwrap()
            .unwrap()
            .into_prepared_for_allocation_test();
        let session = task.session_id();
        assert_ne!(session, SessionId::new(713).unwrap());
        assert!(
            task.is_background_reserve(),
            "synchronized control is not bootstrap negotiation"
        );
        assert_eq!(flow.upstream_session_id(), SessionId::new(713));
        let remaining = transport
            .sequence_owners()
            .0
            .observation()
            .remaining_outbound_sequences([session])
            .unwrap();
        assert_eq!(
            remaining,
            u64::from(USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get()) - 1
        );
        endpoint.publish_prepared_task_for_test(flow, task);
        (transport, session, remaining)
    }

    #[must_use = "control scenario proof must terminalize its retained owners"]
    struct ControlScenarioProofV1 {
        reservation: (ScriptedControlSendHarnessV1, SessionId, u64),
        sequences: IcmpSequenceControlOwnersV1,
        identity: ControlPlaneTxIdentityAuthorityV1,
    }

    impl ControlScenarioProofV1 {
        fn new(
            scenario: Scenario,
            flow: &Arc<FlowRuntimeStateV1>,
            handles: &WorkerSocketBundleV1,
            send: &WorkerSendCapabilityV1,
            endpoint: &mut ControlTxPoolControlsV1,
        ) -> Option<Self> {
            if !scenario.is_control() {
                return None;
            }
            let sequences = IcmpSequenceControlOwnersV1::new(
                vec![
                    IcmpSequenceArenaOwnerV1::new(),
                    IcmpSequenceArenaOwnerV1::new(),
                ],
                vec![[0, 1]],
                1,
            )
            .unwrap();
            let identity = ControlPlaneTxIdentityAuthorityV1::for_test();
            let reservation = publish_control_scenario(flow, handles, send, endpoint);
            Some(Self {
                reservation,
                sequences,
                identity,
            })
        }

        fn finish(
            mut self,
            endpoint: &mut ControlTxPoolControlsV1,
            flow: &Arc<FlowRuntimeStateV1>,
            cfg: &RuntimeConfig,
        ) {
            assert!(
                flow.reserve_control_in_flight_fixture_v1(),
                "worker published but control plane has not consumed completion"
            );
            endpoint.complete_one_send_for_test(
                std::slice::from_ref(flow),
                &mut self.sequences,
                &mut self.identity,
                cfg,
            );
            assert!(
                !flow.reserve_control_in_flight_fixture_v1(),
                "exact control completion consumed once"
            );
            let (transport, session, remaining) = &mut self.reservation;
            assert_eq!(
                transport
                    .sequence_owners()
                    .0
                    .observation()
                    .remaining_outbound_sequences([*session]),
                Some(*remaining),
                "retained control execution or cancellation must not reserve again"
            );
            let _reset = flow.reset();
        }
    }

    fn assert_timing_cardinality(
        records: &[IcmpTimingSlotRecordV1],
        audit: IcmpRealtimeAuditEvidenceV1,
    ) {
        assert!(!records.is_empty());
        assert_eq!(records[0].slot, 1);
        assert_eq!(records[0].slot_count, 1);
        assert_ne!(
            records[0].stage_presence & 1,
            0,
            "the first actual slot owns preparation"
        );
        // Reset publication can take longer than one real wall-clock period.
        // Count all skipped assignments, without pretending those slots were
        // prepared or reserving another sequence to catch up.
        let mut next_slot = 2;
        for skipped in &records[1..] {
            assert_eq!(skipped.slot, next_slot);
            assert!(skipped.slot_count > 0);
            assert_eq!(skipped.stage_presence, 0);
            assert_eq!(skipped.primary, 6);
            next_slot += skipped.slot_count;
        }
        assert_eq!(
            audit.assigned_slots,
            next_slot - 1,
            "every assigned slot, including skipped ranges, has exact terminal evidence"
        );
    }

    fn assert_expired_backend_stage_pair(record: &AuditThreadRecord) {
        assert_eq!(
            record.send_stage_count(),
            1,
            "actual backend execution was reached"
        );
        assert_eq!(
            record.completed_packet_count(),
            1,
            "actual backend stage completed exactly once"
        );
        assert_eq!(
            record.packet_count, 0,
            "the immutable expired-slot gate still forbids submission"
        );
    }

    fn terminal_observations(
        scenario: Scenario,
        slots: &[IcmpTimingSlotRecordV1],
        record: &AuditThreadRecord,
        timing: IcmpRealtimeAuditEvidenceV1,
    ) -> (bool, bool) {
        assert_timing_cardinality(slots, timing);
        let stale_excluded = slots[0].secondary & 2 != 0
            && slots[0].stage_presence & (1 << 5) == 0
            && record.send_stage_count() == 0;
        let ready_preserved = !scenario.publishes_ready()
            || (slots[0].secondary & 2 == 0
                && record.send_stage_count() == 1
                && record.completed_packet_count() == 1);
        if matches!(scenario, Scenario::ExpiredSlot | Scenario::RelayExpiredSlot) {
            assert_expired_backend_stage_pair(record);
            assert_eq!(slots[0].stage_presence & (1 << 8), 0);
            assert_eq!(timing.on_time_submissions, 0);
        }
        (stale_excluded, ready_preserved)
    }

    fn retained_iteration_composition(scenario: Scenario) -> bool {
        let stop = ShutdownControllerV1::new(1).expect("bounded test stop core");
        let invalidate_generation = scenario.replaces_generation();
        let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).unwrap();
        let mut diagnostic_consumer = diagnostics.take_consumer().unwrap();
        let installed = install_worker_diagnostics_v1(diagnostics.take_worker(0).unwrap()).unwrap();
        let client = SocketAddr::from(([127, 0, 0, 1], 41281));
        let handles = forwarding_handles(
            SupportedProtocol::ICMP,
            client,
            SocketAddr::from(([127, 0, 0, 1], 41282)),
        );
        let flow = Arc::new(FlowRuntimeStateV1::new());
        flow.reserve_client_flow()
            .publish_locked(ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(
                client,
            )))
            .expect("publish exact flow");
        activate_upstream_session(&flow, 713);
        let arena = IcmpSequenceArenaOwnerV1::new();
        let anchor = arena.worker_capability();
        let mut send = WorkerSendCapabilityV1::new(true, 0, &handles).expect("send owner");
        let mut manager = unused_manager(SocketAddr::from(([127, 0, 0, 1], 41282)));
        let receiver = PacketReceiver::new(
            manager.claim_receiver(ReceiverRole::Upstream, 0).unwrap(),
            ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
        )
        .unwrap();
        let mut finality_client_sequence = arena.worker_capability();
        let finality_upstream_sequence = arena.worker_capability();
        let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
        let mut pending = bootstrap.take_worker(0).unwrap();
        let mut reset = bootstrap.take_control_plane().unwrap();
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut controls = tx_pool_control_lanes_v1(1, &wake).unwrap();
        let mut control = controls
            .take_worker(0)
            .unwrap()
            .bind_flow_owner(Arc::clone(&flow));
        let mut control_endpoint = controls.take_control_plane().unwrap();
        let control_proof =
            ControlScenarioProofV1::new(scenario, &flow, &handles, &send, &mut control_endpoint);
        if control_proof.is_some() {
            control.poll_control_send().unwrap();
            assert!(control.has_pending_control_send());
        }
        let mut deferred = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
        let deferred_worker = deferred.take_worker(0).unwrap();
        let deferred_control = deferred.take_control_plane().unwrap();
        let mut recovery = recovery_payload_lanes_v1(1, &wake).unwrap();
        let recovery_control = recovery.take_control_plane().unwrap();
        let recovery = recovery.take_client_worker(0).unwrap();
        let mut replies = reply_payload_lanes_v1(1, &wake).unwrap();
        let reply_control = replies.take_control_plane().unwrap();
        let reply = replies.take_worker(0).unwrap();
        let stats = Stats::new(usize::MAX, false).unwrap();
        let mut recorder = stats.try_recorder(usize::MAX).unwrap();
        let mut returns = ReceiveBufferLocalReturnsV1::new(0).unwrap();
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.upstream_proto = SupportedProtocol::ICMP;
        cfg.options.icmp_sync_pps = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        install_outbound_request_session(&arena, SessionId::new(713).unwrap()).unwrap();
        let sequences = arena.observation();
        let remaining_before = sequences
            .remaining_outbound_sequences([SessionId::new(713).unwrap()])
            .unwrap();
        if !scenario.is_control() {
            let initial_packet = if scenario.is_relay() {
                let session = SessionId::new(811).unwrap();
                activate_receive_session_for_test(&arena, session);
                let event = PayloadEvent::icmp_user_payload(
                    2111,
                    2112,
                    37,
                    session,
                    SupportedProtocol::ICMP,
                    b"prepared",
                );
                classify_c2u_data_or_cadence_event(&event, &mut finality_client_sequence)
                    .expect("admit the exact tunneled client request before buffering");
                BufferedPayload::from_event_at_with_identity_for_test(
                    &event,
                    None,
                    Instant::now(),
                    Some(AdmittedPacketIdentityV1::for_test_exact(
                        ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(client)),
                        None,
                        1,
                        1,
                    )),
                )
            } else {
                packet(b"prepared", client, 1)
            };
            pending
                .admit_or_supersede(initial_packet)
                .expect_admitted("initial prepared packet");
        }
        let mut idle = IdleSyncCustodyV1::bootstrap(pending, control, recovery, reply);
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        #[cfg(not(loom))]
        let ready_wake = IdleSyncCustodyV1::ready_wake_for_test();
        // Begin in the production preparation interval, not a full period
        // early. The controlled iteration observation is inside that same
        // interval; explicit cancellation can also handle a later missed slot.
        let origin = if scenario.starts_with_expired_slot() {
            Instant::now() - period * 2
        } else {
            Instant::now() - period + period / 4
        };
        let schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, origin), origin)
                .unwrap();
        *idle.schedule_slot() = Some(if scenario.fails_prepared_poll() {
            with_forced_realtime_poll_failure(schedule)
        } else {
            schedule
        });
        let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
        let snapshot = flow
            .admission_snapshot_with_read(&read)
            .unwrap()
            .for_packet(None);
        read.release();
        #[cfg(not(loom))]
        let idle = if matches!(scenario, Scenario::Progress) {
            idle.observe_actual_idle_wait_for_test(&ready_wake)
        } else {
            idle
        };
        let prepare = || {
            let mut context = execution_context(origin, &cfg, &flow, &mut recorder, &anchor, &stop);
            prepare_scenario(
                scenario,
                idle,
                &mut context,
                (&flow, &anchor),
                &handles,
                &mut send,
                &mut returns,
            )
        };
        #[cfg(loom)]
        let prepared = prepare();
        #[cfg(not(loom))]
        let (prepared, preparation_allocations) = count_allocations(prepare);
        #[cfg(not(loom))]
        assert_eq!(
            preparation_allocations, 0,
            "preissued custody storage must not allocate while preparing"
        );
        let prepared = prepared.unwrap_or_else(|terminal| {
            let _returned = terminal.finish_cancelled().finish_for_worker_shutdown();
            panic!("actual production preparation failed");
        });
        assert_eq!(
            sequences.remaining_outbound_sequences([SessionId::new(713).unwrap()]),
            Some(remaining_before - u64::from(!scenario.is_control())),
            "actual retained preparation consumes exactly one wire sequence"
        );
        let mut custody = prepared.into_custody();
        let relay_identity = if scenario.is_relay() {
            let super::SyncWorkerCustodyV1::Data(data) = &custody else {
                panic!("tunneled request must retain actual data custody");
            };
            Some(data.send_identity_for_test())
        } else {
            None
        };
        custody
            .pending_mut()
            .admit_or_supersede(packet(b"queued-before-reset", client, 1))
            .expect_admitted("independent next ingress while prepared");
        if invalidate_generation {
            replace_generation(&flow, client, snapshot);
        }
        if scenario.publishes_ready() {
            publish_ready_beside_prepared_active(&flow, snapshot);
        }
        #[cfg(loom)]
        let reset = loom::thread::spawn(move || {
            reset.reset_flow(0).unwrap();
            reset
        })
        .join()
        .unwrap();
        #[cfg(not(loom))]
        let reset = {
            reset.reset_flow(0).unwrap();
            reset
        };
        let before_guard = origin + period - period / 8;
        let mut incoming = Some(packet(b"new-ingress", client, 2));
        let service = custody.begin_loop_iteration(before_guard);
        if scenario.fails_prepared_poll() {
            assert!(
                service.is_err(),
                "prepared schedule failure was converted into slot service"
            );
        }
        let service = service.unwrap_or(SyncIterationServiceV1::Background);
        let mut retired = None;
        if scenario.services_background() && matches!(service, SyncIterationServiceV1::Background) {
            // These are the same production packet-finality and ingress
            // transactions serviced by run_serving_iteration before the guard.
            retired = custody
                .pending_mut()
                .take_retired()
                .unwrap()
                .map(|owner| owner.into_parts_for_test().0);
            custody
                .pending_mut()
                .admit_or_supersede(incoming.take().unwrap())
                .expect_admitted("pre-guard ingress must remain eligible");
        }
        let reset_serviced = retired.as_ref().is_some_and(|payload| {
            matches!(payload.as_event(), PayloadEvent::UserPayload { bytes, .. }
                if bytes == b"queued-before-reset")
        });
        let ingress_serviced = incoming.is_none() && custody.pending().has_pending_payload();
        let mut whole_worker = CompleteClientIterationFixtureV1::new(
            execution_context(origin, &cfg, &flow, &mut recorder, &anchor, &stop),
            WorkerPublishedSendStateV1::new(
                receiver,
                handles,
                send,
                None,
                finality_client_sequence,
                finality_upstream_sequence,
            ),
            custody,
            deferred_worker,
        );
        let registry = WorkerAuditRegistry::new(1).unwrap();
        let identity = WorkerAuditIdentity {
            worker: 0,
            direction: AuditDirection::ClientToUpstream,
        };
        let worker = registry.register(0, identity).unwrap().begin().unwrap();
        record_worker_ready(identity);
        let (idle, published, deferred_worker) = {
            if scenario.executes() {
                #[cfg(not(loom))]
                if matches!(scenario, Scenario::Progress) {
                    whole_worker.execute_after_actual_readiness_wait();
                } else {
                    whole_worker.execute();
                }
                #[cfg(loom)]
                whole_worker.execute_retained_model(match scenario {
                    Scenario::WeakenedReset => RetainedTerminalModelV1::SkipSnapshotRevalidation,
                    Scenario::WeakenedReadyPublication => {
                        RetainedTerminalModelV1::RequirePublicationEpoch
                    }
                    _ => RetainedTerminalModelV1::Exact,
                });
            } else {
                whole_worker.cancel();
            }
            whole_worker.finish()
        };
        worker.seal_completed_for_test().unwrap();
        if let Some(identity) = relay_identity {
            assert!(
                matches!(
                    flow.relay_replies.consume_keyed(
                        identity.expected_response_session_id(),
                        identity.sequence(),
                        0,
                    ),
                    Err(RelayReplyRejectionV1::VacantAfterBackendFailure)
                ),
                "persistent tunneled DATA must bind relay custody before its real cancellation terminal"
            );
            assert!(!flow.relay_replies.abandonment_latched());
        }
        let records = registry.records().unwrap();
        assert_eq!(records.len(), 1);
        records[0].validate().unwrap();
        assert_eq!(
            sequences.remaining_outbound_sequences([SessionId::new(713).unwrap()]),
            Some(remaining_before - u64::from(!scenario.is_control())),
            "stale cancellation never reserves a second sequence or reuses the cancelled one"
        );
        let slot_records = diagnostic_consumer.drain_timing_records_for_test();
        #[cfg(not(loom))]
        if matches!(scenario, Scenario::Progress) {
            assert_eq!(
                slot_records[0].post_wait_presence, 15,
                "actual worker dispatch and serving acquisition must extend the retained wait capture"
            );
            assert_eq!(
                slot_records[0].stage_presence & 12,
                12,
                "idle wait survives preparation and exact terminal"
            );
        }
        let schedule_audit = idle.schedule().unwrap().audit_evidence();
        if scenario.fails_prepared_poll() {
            assert_eq!(schedule_audit.assigned_slots, 1);
            assert_eq!(schedule_audit.preparation_misses, 1);
            assert_eq!(schedule_audit.on_time_submissions, 0);
            assert_eq!(schedule_audit.wake_late, 0);
            assert_eq!(schedule_audit.revalidation_late, 0);
            assert_eq!(schedule_audit.descriptor_acquire_late, 0);
            assert_eq!(schedule_audit.backend_submission_misses, 0);
            assert_eq!(schedule_audit.missed_before_service, 0);
        }
        let (stale_excluded, ready_preserved) =
            terminal_observations(scenario, &slot_records, &records[0], schedule_audit);
        let returned = idle.finish_for_worker_shutdown().unwrap().into_payloads();
        let new_packet_returned = returned.iter().flatten().any(|payload| {
            matches!(payload.as_event(), PayloadEvent::UserPayload { bytes, .. }
                if bytes == b"new-ingress")
        });
        assert_eq!(
            returned.iter().flatten().count()
                + usize::from(retired.is_some())
                + usize::from(incoming.is_some()),
            3 - usize::from(scenario.is_control()),
            "the exact prepared, pre-reset and new ingress owners must all terminalize"
        );
        reset.finish_for_shutdown();
        if let Some(proof) = control_proof {
            proof.finish(&mut control_endpoint, &flow, &cfg);
        }
        control_endpoint.terminal_release().unwrap();
        recovery_control.terminal_release().unwrap();
        reply_control.terminal_release().unwrap();
        deferred_worker.terminal_release();
        deferred_control.terminal_release();
        published.retire_control_plane().unwrap();
        anchor.retire_control_plane();
        installed.finish().unwrap().seal();
        diagnostics.take_stats_output().unwrap().terminal_release();
        diagnostics.take_supervisor().unwrap().finish();
        diagnostics.seal_unclaimed().unwrap();
        diagnostic_consumer.finish_for_test();
        #[cfg(loom)]
        if matches!(scenario, Scenario::WeakenedReset) {
            assert_expired_backend_stage_pair(&records[0]);
        }
        reset_serviced
            && ingress_serviced
            && new_packet_returned
            && (!invalidate_generation || stale_excluded)
            && ready_preserved
    }

    #[cfg(not(loom))]
    fn actual_prepared_control_owner_for_allocation_test() -> PersistentControlSendV1 {
        let stop = ShutdownControllerV1::new(1).expect("bounded test stop core");
        let client = SocketAddr::from(([127, 0, 0, 1], 41291));
        let handles = forwarding_handles(
            SupportedProtocol::ICMP,
            client,
            SocketAddr::from(([127, 0, 0, 1], 41292)),
        );
        let flow = Arc::new(FlowRuntimeStateV1::new());
        flow.reserve_client_flow()
            .publish_locked(ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(
                client,
            )))
            .expect("publish exact control-flow fixture");
        activate_upstream_session(&flow, 713);
        let arena = IcmpSequenceArenaOwnerV1::new();
        let anchor = arena.worker_capability();
        let mut send = WorkerSendCapabilityV1::new(true, 0, &handles).expect("send owner");
        let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
        let pending = bootstrap.take_worker(0).unwrap();
        let _reset = bootstrap.take_control_plane().unwrap();
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut controls = tx_pool_control_lanes_v1(1, &wake).unwrap();
        let mut control = controls
            .take_worker(0)
            .unwrap()
            .bind_flow_owner(Arc::clone(&flow));
        let mut control_endpoint = controls.take_control_plane().unwrap();
        let _reservation = publish_control_scenario(&flow, &handles, &send, &mut control_endpoint);
        control.poll_control_send().unwrap();
        assert!(control.has_pending_control_send());
        let mut deferred = deferred_upstream_control_lanes_v1(1, &wake).unwrap();
        let deferred_worker = deferred.take_worker(0).unwrap();
        let _deferred_control = deferred.take_control_plane().unwrap();
        let mut recovery = recovery_payload_lanes_v1(1, &wake).unwrap();
        let _recovery_control = recovery.take_control_plane().unwrap();
        let recovery = recovery.take_client_worker(0).unwrap();
        let mut replies = reply_payload_lanes_v1(1, &wake).unwrap();
        let _reply_control = replies.take_control_plane().unwrap();
        let reply = replies.take_worker(0).unwrap();
        let origin = Instant::now() - Duration::from_micros(750);
        let mut idle = IdleSyncCustodyV1::bootstrap(pending, control, recovery, reply);
        *idle.schedule_slot() = Some(
            IcmpRealtimeScheduleV1::new(
                CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
                0,
                1,
                UtcPhaseAnchorV1::modeled(0, origin),
                origin,
            )
            .unwrap(),
        );
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.upstream_proto = SupportedProtocol::ICMP;
        cfg.options.icmp_sync_pps = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let stats = Stats::new(usize::MAX, false).unwrap();
        let mut recorder = stats.try_recorder(usize::MAX).unwrap();
        let context = execution_context(origin, &cfg, &flow, &mut recorder, &anchor, &stop);
        let owner = PersistentControlSendV1::prepare(idle, &context, &handles, &mut send)
            .unwrap_or_else(|_| panic!("actual persistent control preparation failed"));
        drop(context);
        drop(recorder);
        drop((
            control_endpoint,
            deferred_worker,
            stats,
            arena,
            handles,
            send,
        ));
        owner
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-retained-custody-ingress-progress-v1"]
    fn retained_iteration_services_real_reset_and_ingress_before_guard() {
        assert!(retained_iteration_composition(Scenario::Progress));
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-idle-sync-custody|drop"]
    fn armed_idle_custody_retains_its_control_lane_and_flow() {
        let flow = Arc::new(FlowRuntimeStateV1::new());
        let (idle, graph): (IdleSyncCustodyV1, MiriCustodyGraphV1) =
            MiriCustodyGraphV1::new(Arc::clone(&flow), None);
        let retained = Arc::strong_count(&flow);
        assert!(retained > 2, "fixture must include the worker's bound flow");
        let (((), frees), allocations) = count_allocations(|| count_deallocations(|| drop(idle)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(Arc::strong_count(&flow), retained);
        let _retained_peers = ManuallyDrop::new((graph, flow));
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-scheduler-poll-failure-propagation-v1"]
    fn failed_scheduler_poll_is_a_fatal_iteration_result() {
        let flow = Arc::new(FlowRuntimeStateV1::new());
        let (mut idle, graph) = MiriCustodyGraphV1::new(Arc::clone(&flow), None);
        let origin = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            UtcPhaseAnchorV1::modeled(0, origin),
            origin,
        )
        .unwrap();
        *idle.schedule_slot() = Some(with_forced_realtime_poll_failure(schedule));
        let mut custody = SyncWorkerCustodyV1::Idle(idle);
        let (poll, allocations) = count_allocations(|| custody.begin_loop_iteration(origin));
        assert_eq!(allocations, 0, "poll failure must use fixed evidence");
        assert!(
            poll.is_err(),
            "fatal schedule failure was converted into a background iteration"
        );
        let SyncWorkerCustodyV1::Idle(idle) = custody else {
            panic!("failed schedule poll moved worker custody")
        };
        assert!(
            graph
                .finish(idle)
                .into_iter()
                .all(|payload| payload.is_none())
        );
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-prepared-data-scheduler-failure-v1"]
    fn prepared_data_schedule_failure_is_a_fatal_iteration_result() {
        assert!(retained_iteration_composition(
            Scenario::PreparedDataPollFailure
        ));
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-prepared-control-scheduler-failure-v1"]
    fn prepared_control_schedule_failure_is_a_fatal_iteration_result() {
        assert!(retained_iteration_composition(
            Scenario::PreparedControlPollFailure
        ));
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-persistent-sync-send|drop"]
    fn actual_prepared_send_abandonment_is_fixed_and_retains_all_resources() {
        let client = SocketAddr::from(([127, 0, 0, 1], 41290));
        let handles = forwarding_handles(
            SupportedProtocol::ICMP,
            client,
            SocketAddr::from(([127, 0, 0, 1], 41293)),
        );
        let flow = Arc::new(FlowRuntimeStateV1::new());
        flow.reserve_client_flow()
            .publish_locked(ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(
                client,
            )))
            .expect("publish exact data-flow fixture");
        activate_upstream_session(&flow, 713);
        let arena = IcmpSequenceArenaOwnerV1::new();
        install_outbound_request_session(&arena, SessionId::new(713).unwrap()).unwrap();
        let anchor = arena.worker_capability();
        let mut send = WorkerSendCapabilityV1::new(true, 0, &handles).expect("send owner");
        let mut bootstrap = sync_payload_lanes_v1(1, Duration::from_secs(1)).unwrap();
        let mut pending = bootstrap.take_worker(0).unwrap();
        let _reset = bootstrap.take_control_plane().unwrap();
        pending
            .admit_or_supersede(packet(b"prepared-abandonment", client, 1))
            .expect_admitted("retain actual packet owner");
        let (wake, _wake_consumer) = pending_control_wake_v1();
        let mut controls = tx_pool_control_lanes_v1(1, &wake).unwrap();
        let control = controls
            .take_worker(0)
            .unwrap()
            .bind_flow_owner(Arc::clone(&flow));
        let _control_endpoint = controls.take_control_plane().unwrap();
        let mut recovery = recovery_payload_lanes_v1(1, &wake).unwrap();
        let _recovery_control = recovery.take_control_plane().unwrap();
        let recovery = recovery.take_client_worker(0).unwrap();
        let mut replies = reply_payload_lanes_v1(1, &wake).unwrap();
        let _reply_control = replies.take_control_plane().unwrap();
        let reply = replies.take_worker(0).unwrap();
        let origin = Instant::now() - Duration::from_micros(750);
        let mut idle = IdleSyncCustodyV1::bootstrap(pending, control, recovery, reply);
        *idle.schedule_slot() = Some(
            IcmpRealtimeScheduleV1::new(
                CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
                0,
                1,
                UtcPhaseAnchorV1::modeled(0, origin),
                origin,
            )
            .unwrap(),
        );
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.upstream_proto = SupportedProtocol::ICMP;
        cfg.options.icmp_sync_pps = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let stats = Stats::new(usize::MAX, false).unwrap();
        let mut recorder = stats.try_recorder(usize::MAX).unwrap();
        let mut returns = ReceiveBufferLocalReturnsV1::new(0).unwrap();
        let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
        let snapshot = flow
            .admission_snapshot_with_read(&read)
            .unwrap()
            .for_packet(None);
        let permit = StableForwardPermitV1::for_upstream_packet(read, &snapshot, &handles);
        let prepared: PersistentDataSendV1<'_> = PersistentDataSendV1::prepare(
            idle,
            PersistentPreparationResourcesV1 {
                anchor: &anchor,
                flow_state: &flow,
                client_sequence: &anchor,
                snapshot,
                permit,
                handles: &handles,
                send: &mut send,
                cfg: &cfg,
                finality: WorkerSyncPayloadFinalityV1::for_local_returns(
                    &mut returns,
                    &mut recorder,
                ),
            },
        )
        .unwrap_or_else(|_| panic!("actual persistent data preparation failed"));
        let (((), deallocations), allocations) =
            count_allocations(|| count_deallocations(|| drop(prepared)));
        assert_eq!(allocations, 0, "armed persistent-send Drop allocated");
        assert_eq!(
            deallocations, 0,
            "armed persistent-send Drop performed rich resource retirement"
        );
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-persistent-control-send|drop"]
    fn actual_prepared_control_abandonment_is_fixed_and_retains_all_resources() {
        let owner: PersistentControlSendV1 = actual_prepared_control_owner_for_allocation_test();
        let (((), deallocations), allocations) =
            count_allocations(|| count_deallocations(|| drop(owner)));
        assert_eq!(allocations, 0, "armed persistent-control Drop allocated");
        assert_eq!(
            deallocations, 0,
            "armed persistent-control Drop performed rich resource retirement"
        );
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-retained-custody-invalidation-v1"]
    fn stale_prepared_generation_and_expired_slot_keep_exact_normal_finality() {
        for scenario in [Scenario::Reset, Scenario::ExpiredSlot] {
            assert!(retained_iteration_composition(scenario));
        }
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|native-retained-custody-ready-publication-v1"]
    fn ready_reserve_publication_preserves_exact_active_prepared_send() {
        assert!(retained_iteration_composition(Scenario::ReadyPublication));
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-evidence|persistent-tunneled-data-relay-finality-native|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native"]
    #[doc = "pkthere-allocation-supplement|native-retained-custody-relay-cancellation-v1"]
    fn persistent_tunneled_data_cancellation_consumes_its_bound_relay_once() {
        for scenario in [
            Scenario::RelayCancel,
            Scenario::RelayExpiredSlot,
            Scenario::RelayReset,
        ] {
            assert!(retained_iteration_composition(scenario));
        }
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-tunneled-data-relay-finality|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom"]
    fn persistent_tunneled_data_retirement_keeps_exact_relay_finality() {
        for scenario in [
            Scenario::RelayCancel,
            Scenario::RelayExpiredSlot,
            Scenario::RelayReset,
        ] {
            let mut model = loom::model::Builder::new();
            model.max_branches = 2_000;
            model.check(move || {
                assert!(
                    loom::thread::Builder::new()
                        .stack_size(4 * 1024 * 1024)
                        .spawn(move || retained_iteration_composition(scenario))
                        .unwrap()
                        .join()
                        .unwrap()
                );
            });
        }
    }

    #[cfg(loom)]
    fn check_ready_publication(require_epoch: bool) {
        // The complete worker also constructs and retires its actual publication
        // and receive-control endpoints; retain all of those modeled operations.
        let mut model = loom::model::Builder::new();
        model.max_branches = 2_000;
        model.check(move || {
            let preserved = loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    retained_iteration_composition(if require_epoch {
                        Scenario::WeakenedReadyPublication
                    } else {
                        Scenario::ReadyPublication
                    })
                })
                .unwrap()
                .join()
                .unwrap();
            assert!(
                preserved,
                "ready-only publication invalidated the active prepared owner"
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-ready-publication-keeps-active-owner|ICMP-TIMING-CERTIFICATION-001|production-core|loom"]
    fn actual_ready_publication_preserves_active_prepared_backend_eligibility() {
        check_ready_publication(false);
    }

    #[cfg(loom)]
    #[test]
    #[should_panic(expected = "ready-only publication invalidated the active prepared owner")]
    #[doc = "pkthere-evidence|persistent-ready-aggregate-epoch-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom"]
    fn aggregate_epoch_equality_wrongly_invalidates_active_prepared_owner() {
        check_ready_publication(true);
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|retained-control-cancel-execute-v1"]
    fn retained_control_cancellation_and_execution_preserve_complete_custody() {
        for scenario in [Scenario::ControlCancel, Scenario::ControlExecute] {
            assert!(retained_iteration_composition(scenario));
        }
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-control-exact-task-completion|ICMP-TIMING-CERTIFICATION-001|production-core|loom"]
    fn retained_control_completion_consumes_exact_published_task() {
        for scenario in [Scenario::ControlCancel, Scenario::ControlExecute] {
            let mut model = loom::model::Builder::new();
            model.max_branches = 2_000;
            model.check(move || {
                let completed = loom::thread::Builder::new()
                    .stack_size(4 * 1024 * 1024)
                    .spawn(move || retained_iteration_composition(scenario))
                    .unwrap()
                    .join()
                    .unwrap();
                assert!(completed);
            });
        }
    }

    #[cfg(loom)]
    fn check_iteration_composition(restore_continuous_wait: bool) {
        loom::model(move || {
            let progress = loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    retained_iteration_composition(if restore_continuous_wait {
                        Scenario::ContinuousWait
                    } else {
                        Scenario::Progress
                    })
                })
                .expect("worker model")
                .join()
                .expect("consuming worker finality");
            assert!(
                progress,
                "persistent worker iteration left ready packet/control obligations unserviced"
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-actual-reset-stale-owner-exclusion|LIFECYCLE-API-SURFACE-001|production-core|loom"]
    fn actual_reset_publication_excludes_stale_prepared_generation_before_backend() {
        // Full setup, actual reset, and all diagnostic endpoint retirement
        // exceed Loom's default 1,000 branches; no actor or iteration is excluded.
        let mut model = loom::model::Builder::new();
        model.max_branches = 2_000;
        model.check(|| {
            let progress = loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(|| retained_iteration_composition(Scenario::Reset))
                .unwrap()
                .join()
                .unwrap();
            assert!(
                progress,
                "reset execution must return every exact packet owner"
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[should_panic(expected = "stale prepared generation reached actual backend execution")]
    #[doc = "pkthere-evidence|persistent-stale-revalidation-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom"]
    fn weakened_revalidation_allows_stale_preparation_to_reach_actual_backend() {
        let mut model = loom::model::Builder::new();
        model.max_branches = 2_000;
        model.check(|| {
            let excluded = loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(|| retained_iteration_composition(Scenario::WeakenedReset))
                .unwrap()
                .join()
                .unwrap();
            assert!(
                excluded,
                "stale prepared generation reached actual backend execution"
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-expired-backend-stage-finality|PIPELINE-PARTICIPATION-001|production-core|loom"]
    fn expired_actual_custody_backend_balances_send_stage_without_submission() {
        loom::model(|| {
            assert!(
                loom::thread::Builder::new()
                    .stack_size(4 * 1024 * 1024)
                    .spawn(|| retained_iteration_composition(Scenario::ExpiredSlot))
                    .unwrap()
                    .join()
                    .unwrap()
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|persistent-worker-iteration-composition|ICMP-TIMING-CERTIFICATION-001|production-core|loom"]
    fn persistent_worker_iteration_keeps_ready_packet_and_control_progress() {
        check_iteration_composition(false);
    }

    #[cfg(loom)]
    #[test]
    #[should_panic(
        expected = "persistent worker iteration left ready packet/control obligations unserviced"
    )]
    #[doc = "pkthere-evidence|persistent-worker-iteration-continuous-wait-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom"]
    fn continuous_wait_starves_real_packet_and_control_owners() {
        check_iteration_composition(true);
    }
}
