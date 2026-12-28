//! Shared publication setup: real manager, physical worker endpoints,
//! and sequence capabilities issued by the same exact flow owner.
use super::WorkerSendPublicationCoordinatorV1;
use super::client_flow::{
    ClientFlowTransitionControlV1, execute_client_flow_transition_control_plane,
};
use super::handshake::HandshakeTransitionControlV1;
use crate::cli::{IcmpReplyIdRequest, RuntimeConfig, SupportedProtocol};
use crate::control_plane::execution::handshake_fixture::committing_request;
use crate::control_plane::publication::PendingWorkerPublicationV1;
use crate::control_plane::transitions::owned_handshake_transition_v1;
use crate::control_plane::transitions::{
    ControlClientFlowTransitionsV1, WorkerClientFlowTransitionBeginV1,
    WorkerClientFlowTransitionPendingV1, WorkerClientFlowTransitionProgressV1,
    WorkerClientFlowTransitionReadyV1,
};
use crate::control_plane::{
    IcmpSequenceControlOwnersV1, ManagerControlOwnerV1, PendingControlWakeConsumerV1,
    PendingControlWakeProducerV1,
};
use crate::flow_state::{DEFAULT_FLOW_READER_LANES, FlowRuntimeStateV1};
use crate::flow_state::{ReplyIdHandshakeAck, TxHandshakeAckExecutionV1};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, IcmpSequenceObservationV1, WorkerIcmpSequenceCapabilityV1,
};
use crate::net::packet_transaction::WorkerSendPublicationParticipantV1;
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::icmp_pipeline_fixture::publication_participant;
use crate::net::packet_transaction::socket_io_owner_lane_count;
use crate::net::packet_transaction::test_support::unused_manager_with_protocol;
use crate::net::packet_transaction::{ScriptedControlAttemptV1, ScriptedControlSendHarnessV1};
use crate::runtime_support::ShutdownControllerV1;
use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, IcmpSyncReserveRequestV1,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[must_use = "publication fixture owns live test authorities"]
pub(crate) struct PublicationFixtureV1 {
    pub(super) cfg: RuntimeConfig,
    pub(super) flow: Arc<FlowRuntimeStateV1>,
    pub(super) manager: ManagerControlOwnerV1,
    pub(super) coordinator: WorkerSendPublicationCoordinatorV1,
    pub(super) sequences: IcmpSequenceControlOwnersV1,
    pub(super) wake: PendingControlWakeProducerV1,
    wake_consumer: PendingControlWakeConsumerV1,
    workers: Vec<WorkerSendPublicationParticipantV1>,
    client_transitions: Option<ControlClientFlowTransitionsV1>,
    upstream_observation: IcmpSequenceObservationV1,
    active_session: Option<SessionId>,
}

impl PublicationFixtureV1 {
    pub(super) fn new() -> Self {
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.listen_proto = SupportedProtocol::UDP;
        cfg.upstream_proto = SupportedProtocol::UDP;
        Self::configured(cfg)
    }

    pub(crate) fn synchronized() -> Self {
        let mut cfg = test_config(IcmpReplyIdRequest::Default);
        cfg.listen_proto = SupportedProtocol::UDP;
        cfg.upstream_proto = SupportedProtocol::ICMP;
        cfg.options.icmp_sync_pps = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        cfg.options.icmp_handshake_timeout_secs = 1;
        let reserve = IcmpSyncReserveRequestV1::new(
            cfg.options.icmp_sync_pps,
            Duration::from_secs(cfg.options.icmp_handshake_timeout_secs),
        )
        .plan()
        .unwrap();
        cfg.options.icmp_ready_session_target = reserve.required_ready_sessions;
        cfg.options.icmp_ready_publication_gap_max_ms =
            u64::try_from(reserve.ready_publication_gap_max.as_millis()).unwrap();
        Self::configured(cfg)
    }

    fn configured(mut cfg: RuntimeConfig) -> Self {
        let flow = Arc::new(FlowRuntimeStateV1::with_runtime_policy(
            cfg.options.icmp_ready_session_target,
            DEFAULT_FLOW_READER_LANES,
            Duration::from_secs(cfg.options.icmp_handshake_timeout_secs),
        ));
        let mut manager = unused_manager_with_protocol(
            "127.0.0.1:43211".parse().unwrap(),
            socket_io_owner_lane_count(1).unwrap(),
            cfg.upstream_proto,
        );
        let handles = manager.capture_startup_handles().unwrap();
        cfg.listen = handles.route.listener.listen_local_filter;
        cfg.upstream = handles.route.upstream.upstream_remote_filter;
        cfg.listen_str = cfg.listen.to_string();
        cfg.upstream_str = cfg.upstream.to_string();
        handles.retire_control_plane();
        let (wake, wake_consumer) = crate::control_plane::pending_control_wake_v1();
        let arenas = vec![
            IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow),
            IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow),
        ];
        let upstream_observation = arenas[1].observation();
        let sequences = IcmpSequenceControlOwnersV1::new(arenas, vec![[0, 1]], 1).unwrap();
        let (first_control, first_worker) = publication_participant(
            &mut manager,
            true,
            wake.clone_for_transfer(),
            sequences.worker_capability_pair(0).unwrap(),
        );
        let (second_control, second_worker) = publication_participant(
            &mut manager,
            false,
            wake.clone_for_transfer(),
            sequences.worker_capability_pair(0).unwrap(),
        );
        Self {
            cfg,
            flow,
            manager: ManagerControlOwnerV1::for_test(vec![manager]),
            sequences,
            coordinator: WorkerSendPublicationCoordinatorV1::new(vec![
                Some(first_control),
                Some(second_control),
            ]),
            wake,
            wake_consumer,
            workers: vec![first_worker, second_worker],
            client_transitions: None,
            upstream_observation,
            active_session: None,
        }
    }

    pub(super) fn admitted_client_request(
        &mut self,
    ) -> crate::control_plane::ClientFlowTransitionRequestV1 {
        self.admitted_client_request_from("127.0.0.1:43210".parse().unwrap())
    }

    fn admitted_client_request_from(
        &mut self,
        source: SocketAddr,
    ) -> crate::control_plane::ClientFlowTransitionRequestV1 {
        let handles = self.manager.managers.get_mut()[0]
            .capture_startup_handles()
            .unwrap();
        let request =
            crate::net::packet_transaction::icmp_pipeline_fixture::admitted_client_request(
                &self.cfg,
                &handles,
                &self.flow,
                b"actual client publication",
                source,
            );
        handles.retire_control_plane();
        request
    }

    pub(super) fn begin_client_request(
        &mut self,
        request: crate::control_plane::ClientFlowTransitionRequestV1,
    ) -> (
        ControlClientFlowTransitionsV1,
        WorkerClientFlowTransitionPendingV1,
        PendingWorkerPublicationV1,
    ) {
        let mut lanes = crate::control_plane::client_flow_transition_lanes_v1(
            std::slice::from_ref(&self.flow),
            &self.wake,
        )
        .unwrap();
        let worker = lanes.take_worker(0).unwrap();
        let mut transitions = lanes.take_control_plane().unwrap();
        let WorkerClientFlowTransitionBeginV1::Published {
            pending: request, ..
        } = worker.begin(request)
        else {
            panic!("publish actual admitted client request");
        };
        let owned = transitions.try_take_one().unwrap().unwrap();
        let pending = execute_client_flow_transition_control_plane(
            ClientFlowTransitionControlV1 {
                cfg: &self.cfg,
                manager_owner: &mut self.manager,
                flows: std::slice::from_ref(&self.flow),
                sequences: &mut self.sequences,
                flow_claims: None,
                worker_send_publications: &mut self.coordinator,
                client_flow_transitions: &mut transitions,
            },
            owned,
        )
        .unwrap()
        .expect("actual client flow awaits both worker acknowledgements");
        (transitions, request, pending)
    }

    pub(crate) fn activate_client(
        &mut self,
        source: SocketAddr,
    ) -> WorkerClientFlowTransitionReadyV1 {
        assert!(self.client_transitions.is_none());
        let request = self.admitted_client_request_from(source);
        let (mut transitions, request, pending) = self.begin_client_request(request);
        self.acknowledge();
        assert!(
            self.coordinator
                .complete_pending_generation(pending, &mut transitions, None)
                .unwrap()
                .is_none()
        );
        let WorkerClientFlowTransitionProgressV1::Complete { ready, result } =
            request.try_complete().unwrap()
        else {
            panic!("exact client publication did not complete");
        };
        assert!(matches!(
            result,
            crate::control_plane::ClientFlowTransitionCompletionV1::Activated(_)
        ));
        self.client_transitions = Some(transitions);
        ready
    }

    pub(crate) fn configuration(&self) -> &RuntimeConfig {
        &self.cfg
    }
    pub(crate) fn flow(&self) -> &Arc<FlowRuntimeStateV1> {
        &self.flow
    }
    pub(crate) fn control_wake(&self) -> &PendingControlWakeProducerV1 {
        &self.wake
    }
    pub(crate) fn upstream_anchor(&self) -> WorkerIcmpSequenceCapabilityV1 {
        self.sequences.upstream_worker_capability(0).unwrap()
    }

    pub(crate) fn remaining_active_sequences(&self) -> u64 {
        let session = self
            .active_session
            .expect("actual session publication completed");
        self.upstream_observation
            .remaining_outbound_sequences([session])
            .unwrap()
    }
    pub(crate) fn listener_address(&mut self) -> SocketAddr {
        let handles = self.manager.managers.get_mut()[0]
            .capture_startup_handles()
            .unwrap();
        let address = handles.route.listener.listen_local_kernel_addr;
        handles.retire_control_plane();
        address
    }
    pub(crate) fn take_client_worker(&mut self) -> WorkerSendPublicationParticipantV1 {
        assert!(!self.coordinator.generation_pending());
        assert_eq!(
            self.workers.len(),
            2,
            "C2U participant transferred exactly once"
        );
        self.workers.remove(0)
    }

    pub(super) fn begin_upstream_handshake(&mut self, session: u64) -> PendingWorkerPublicationV1 {
        let owned = owned_handshake_transition_v1(0, committing_request(&self.flow, session));
        let mut pending_transition = None;
        let mut pending = None;
        assert!(
            HandshakeTransitionControlV1 {
                cfg: &self.cfg,
                manager_owner: &mut self.manager,
                flows: std::slice::from_ref(&self.flow),
                sequences: &mut self.sequences,
                worker_send_publications: &mut self.coordinator,
                pending_transition: &mut pending_transition,
                pending_publication: &mut pending,
            }
            .bind(owned)
            .execute()
            .unwrap()
        );
        assert!(pending_transition.is_none());
        pending.expect("actual handshake must await both worker publications")
    }

    pub(crate) fn prepare_synchronized_background(&mut self) {
        assert!(self.cfg.is_icmp_sync_enabled());
        let pending = self.begin_upstream_handshake(713);
        self.acknowledge();
        let transitions = self
            .client_transitions
            .as_mut()
            .expect("client publication completed");
        assert!(
            self.coordinator
                .complete_pending_generation(pending, transitions, None)
                .unwrap()
                .is_none()
        );
        for _ in 0..self.cfg.icmp_ready_session_target {
            let now = Instant::now();
            let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&self.flow, now, 0);
            self.flow
                .begin_tx_pool_maintenance_for_model(2002, now, now + Duration::from_secs(30))
                .execute(&mut transport)
                .unwrap();
            let ScriptedControlAttemptV1::Sent(exchange) =
                transport.execute_due(&self.flow).unwrap()
            else {
                panic!("actual reserve candidate was not sent");
            };
            let TxHandshakeAckExecutionV1::Observed(observation) =
                exchange.observe_peer_response().unwrap()
            else {
                panic!("actual reserve response was not observed");
            };
            assert!(matches!(
                observation.into_parts().0,
                ReplyIdHandshakeAck::ReserveReady { .. }
            ));
        }
        assert!(
            self.flow
                .admission_snapshot()
                .session_pool
                .pool
                .synchronized_transmit_runway_ready()
        );
        self.active_session = self.flow.admission_snapshot().upstream_transmit_session_id;
        assert!(self.active_session.is_some());
    }

    pub(super) fn acknowledge(&mut self) {
        assert!(self.flow.try_watchdog_topology_read().is_err());
        for (index, mut worker) in std::mem::take(&mut self.workers).into_iter().enumerate() {
            self.workers
                .push(worker.begin_serving_iteration().unwrap().finish());
            assert_eq!(self.coordinator.service().unwrap(), 1);
            assert_eq!(self.coordinator.generation_pending(), index == 0);
            assert!(self.flow.try_watchdog_topology_read().is_err());
        }
    }

    pub(crate) fn finish(mut self) {
        for worker in self.workers.drain(..) {
            worker.exit().unwrap();
        }
        self.coordinator.service().unwrap();
        self.coordinator.retire_collected_control_plane().unwrap();
        assert!(!self.coordinator.any_owned());
        if self.active_session.is_some() {
            // Synchronized setup retains a control proxy, never a fabricated
            // successful packet send. Retire that actual lifecycle only after
            // all physical workers return and shutdown is published. Other
            // fixtures may deliberately retain an unresolved handshake owner.
            let shutdown = ShutdownControllerV1::new(1).unwrap();
            shutdown.request_graceful();
            assert!(
                self.flow
                    .finish_packet_lifecycles_for_shutdown_control_plane(
                        shutdown
                            .process_shutdown_finality_permit()
                            .unwrap()
                            .authorize_flow(),
                    )
            );
        }
        if let Some(transitions) = self.client_transitions.take() {
            transitions.terminal_release().unwrap();
        }
        self.manager.retire_control_plane().unwrap();
        self.wake.terminal_release();
        drop(self.wake_consumer);
    }
}
