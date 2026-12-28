#![cfg(test)]

use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::authority::WorkerAuditIdentity;
#[cfg(not(miri))]
use crate::control_plane::{
    PendingControlWakeConsumerV1, RxControlBootstrapV1, WorkerDeferredUpstreamControlProducerV1,
    pending_control_wake_v1, rx_control_lanes_v1,
};
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::ReplyPayloadDisposition;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::flow_state::send_due_control_at;
use crate::net::packet_transaction::InitializedWorkerResourcesV1;
#[cfg(all(not(loom), not(miri)))]
use crate::net::packet_transaction::client_dispatch::BoundActivatedDispatchV1;
#[cfg(not(miri))]
use crate::net::packet_transaction::dispatch::{IdleSyncCustodyV1, SyncWorkerCustodyV1};
use crate::net::packet_transaction::handshake_payload::resolve_reply_payload_for_test as complete_reply_payload_for_test;
use crate::net::packet_transaction::readiness_resources::ReadinessResourceSealed;
#[cfg(not(miri))]
use crate::net::packet_transaction::worker_state_publication::WorkerSendPublicationExitV1;
#[cfg(not(miri))]
use crate::net::packet_transaction::{
    ClientLoopState, ClientWorkerContext, ClientWorkerResourcesV1, CompleteClientWorkerV1,
    ReceiveBufferLocalReturnsV1, WorkerPublishedSendStateV1, WorkerSendPublicationControlV1,
    WorkerSendPublicationParticipantV1, worker_send_publication_v1,
};
#[cfg(not(miri))]
use std::mem::ManuallyDrop;

#[cfg(not(miri))]
use crate::cli::RuntimeConfig;
#[cfg(not(miri))]
use crate::cli::{IcmpReplyIdRequest, SupportedProtocol, TimeoutAction};
#[cfg(not(miri))]
use crate::endpoint::LogicalEndpoint;
#[cfg(not(miri))]
use crate::flow_key::{ClientFlowKey, FlowTuple, SocketLegFlow};
use crate::flow_state::ReplyIdHandshakeAck::Matched;
use crate::flow_state::TxHandshakeAckExecutionV1::Observed;
#[cfg(not(miri))]
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::managed_socket::ManagedSocket;
use crate::net::packet_headers::select_packet_parser;
#[cfg(all(not(miri), not(loom)))]
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::net::sock_mgr::ResolvedUpstreamSocketPlanV1;
use crate::net::sock_mgr::SocketEvidenceKey;
#[cfg(not(miri))]
use crate::net::sock_mgr::{
    ListenerMetadata, SocketManager, SocketManagerInit, StateVersion, UpstreamMetadata,
    WorkerSocketBundleV1,
};
#[cfg(not(miri))]
use crate::runtime_support::RuntimeStopSourceV1;
use crate::runtime_support::{RuntimeFailure, WorkerBootstrapTokenV1};
#[cfg(not(miri))]
use crate::stats::StatsRecorder;
#[cfg(not(miri))]
use pkthere_socket_policy::v1::{
    ProtocolPolicyIntent, SocketRole, listener_worker_socket_policy,
    resolve_socket_policy_with_protocol_intent,
};
#[cfg(not(miri))]
use socket2::{Domain, Type};
#[cfg(not(miri))]
use std::net::SocketAddr;
#[cfg(not(miri))]
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
#[cfg(not(miri))]
use std::time::Instant;

#[cfg(not(miri))]
pub(crate) fn retained_test_execution_context<'a>(
    origin: Instant,
    cfg: &'a RuntimeConfig,
    flow: &'a FlowRuntimeStateV1,
    recorder: &'a mut StatsRecorder,
    anchor: &'a WorkerIcmpSequenceCapabilityV1,
    stop: &'a dyn RuntimeStopSourceV1,
) -> ClientWorkerContext<'a> {
    ClientWorkerContext {
        t_start: origin,
        cfg,
        worker_id: 0,
        flow_lane: crate::flow_state::FlowReaderLane::new(0),
        flow_state: flow,
        stats: recorder,
        sync_schedule: None,
        sync_custody_storage: None,
        sequence_anchor: anchor,
        worker_pair_id: 0,
        exit_code_set: stop,
        client_flow_transitions: None,
        stale_association_transitions: None,
        deferred_upstream_control: None,
        tx_pool_control: None,
        tx_rollover: None,
        sync_payload: None,
        recovery_payload: None,
        rx_control: None,
        reply_payload: None,
    }
}

/// Setup allocates the real publication and unused receive-control endpoints
/// before measuring the production iteration. No terminal/result is supplied:
/// the worker must execute its own retained custody and consume its own sink.
#[cfg(not(miri))]
#[must_use = "client iteration fixture must consume its worker and publication"]
pub(in crate::net::packet_transaction) struct CompleteClientIterationFixtureV1<'runtime> {
    owner: CompleteClientWorkerV1<'runtime>,
    publication: WorkerSendPublicationControlV1,
    rx: RxControlBootstrapV1,
    wake_consumer: PendingControlWakeConsumerV1,
}

#[cfg(all(loom, not(miri)))]
pub(in crate::net::packet_transaction) enum RetainedTerminalModelV1 {
    Exact,
    SkipSnapshotRevalidation,
    RequirePublicationEpoch,
}

#[cfg(not(miri))]
impl<'runtime> CompleteClientIterationFixtureV1<'runtime> {
    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn assert_deferred_wait_preserves_sampled_deadline(
        &mut self,
    ) {
        let state = &mut self.owner.resources.as_deref_mut().unwrap().state;
        let sampled = Instant::now();
        state.clock.advance_for_model(sampled);
        let wait =
            super::sync_slot::worker_ingress_wait(state).expect("select actual ingress wait");
        let selected = wait.absolute_for_test();
        let original_remaining = selected.duration_since(sampled);
        let resumed = selected
            .checked_add(std::time::Duration::from_secs(1))
            .unwrap();
        state.clock.advance_for_model(resumed);
        assert!(
            !wait.is_future(resumed),
            "expired target must remain immediate"
        );
        state.defer_readiness_wait(super::ClientWaitTargetV1::Receive, wait);
        let stored = state.pending_wait.take().expect("actual deferred wait");
        assert_eq!(
            stored.deadline, selected,
            "defer rebased an immutable target"
        );
        let weakened = resumed.checked_add(original_remaining).unwrap();
        assert_eq!(
            weakened.duration_since(selected),
            resumed.duration_since(sampled)
        );
        assert_ne!(
            stored.deadline, weakened,
            "old duration handoff regained its scheduling gap"
        );
    }

    #[cfg(not(loom))]
    pub(super) fn abandon_activated_dispatch(&mut self, packet: BufferedPayload) {
        let resources = self.owner.resources.as_deref_mut().unwrap();
        let mut permit = resources.state.send.begin_serving_iteration().unwrap();
        let send = permit.installed();
        let dispatch: BoundActivatedDispatchV1<'_, '_, '_> = BoundActivatedDispatchV1::bind(
            &mut resources.context,
            &mut resources.state,
            send,
            packet,
        );
        let ((), allocations) =
            crate::allocation_test_support::count_allocations(|| drop(dispatch));
        assert_eq!(allocations, 0);
        send.receiver.assert_one_buffer_retained_for_test();
        resources.state.send = permit.finish();
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn retain_activated_for_shutdown(
        &mut self,
        payload: BufferedPayload,
    ) {
        let state = &mut self.owner.resources.as_deref_mut().unwrap().state;
        super::transitions::restore_activated_payload_after_publication_race(
            &mut state.activated_client_packet,
            payload,
        )
        .expect("retain actual admitted activation packet");
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn retain_transition_for_shutdown(
        &mut self,
        transition: super::ClientFlowWorkerTransitionV1,
    ) {
        let state = &mut self.owner.resources.as_deref_mut().unwrap().state;
        assert!(state.client_flow_transitions.replace(transition).is_none());
    }

    pub(in crate::net::packet_transaction) fn new(
        context: ClientWorkerContext<'runtime>,
        published: WorkerPublishedSendStateV1,
        custody: SyncWorkerCustodyV1<'runtime>,
        deferred: WorkerDeferredUpstreamControlProducerV1,
    ) -> Self {
        let (publication, send, rx, wake_consumer) = Self::initialized_publication(published);
        Self::new_inner(
            context,
            custody,
            deferred,
            publication,
            send,
            rx,
            wake_consumer,
        )
    }

    pub(in crate::net::packet_transaction) fn with_shutdown_publication_fault(
        context: ClientWorkerContext<'runtime>,
        published: WorkerPublishedSendStateV1,
        custody: SyncWorkerCustodyV1<'runtime>,
        deferred: WorkerDeferredUpstreamControlProducerV1,
    ) -> Self {
        let (publication, send, rx, wake_consumer) = Self::initialized_publication(published);
        let send = send.with_closed_publication_for_fault_test();
        Self::new_inner(
            context,
            custody,
            deferred,
            publication,
            send,
            rx,
            wake_consumer,
        )
    }

    fn initialized_publication(
        published: WorkerPublishedSendStateV1,
    ) -> (
        WorkerSendPublicationControlV1,
        WorkerSendPublicationParticipantV1,
        RxControlBootstrapV1,
        PendingControlWakeConsumerV1,
    ) {
        let (wake, wake_consumer) = pending_control_wake_v1();
        let rx = rx_control_lanes_v1(1, &wake).expect("real receive-control lane");
        let (publication, mut send) = worker_send_publication_v1(published, wake);
        send.service_initial_publication()
            .expect("initial publication");
        (publication, send, rx, wake_consumer)
    }

    fn new_inner(
        context: ClientWorkerContext<'runtime>,
        custody: SyncWorkerCustodyV1<'runtime>,
        deferred: WorkerDeferredUpstreamControlProducerV1,
        publication: WorkerSendPublicationControlV1,
        send: WorkerSendPublicationParticipantV1,
        mut rx: RxControlBootstrapV1,
        wake_consumer: PendingControlWakeConsumerV1,
    ) -> Self {
        let state = ClientLoopState {
            clock: Default::default(),
            exclude_prepared_background_for_test: false,
            forced_packet_stage_failure: None,
            force_sync_topology_read_failure: false,
            pending_iteration_failure: None,
            identity: WorkerAuditIdentity {
                worker: context.worker_pair_id,
                direction: crate::authority::AuditDirection::ClientToUpstream,
            },
            send,
            active_serving: None,
            pending_wait: None,
            receive_readiness_observed: false,
            was_locked: true,
            worker_command_wake: context
                .flow_state
                .register_worker_command_wake(context.flow_lane)
                .expect("worker wake registration"),
            client_flow_transitions: None,
            activated_client_packet: None,
            stale_association_transitions: None,
            deferred_upstream_control: deferred,
            tx_rollover: None,
            sync_startup: None,
            sync_payload: Some(custody),
            sync_terminal: None,
            rx_control: rx.take_worker(0).expect("receive-control worker"),
            receive_returns: ReceiveBufferLocalReturnsV1::new(0).expect("empty return storage"),
        };
        let owner = CompleteClientWorkerV1 {
            resources: Some(ManuallyDrop::new(ClientWorkerResourcesV1 {
                context,
                state,
            })),
        };
        Self {
            owner,
            publication,
            rx,
            wake_consumer,
        }
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn execute(&mut self) {
        let owner: &mut CompleteClientWorkerV1<'_> = &mut self.owner;
        let (action, allocations) =
            crate::allocation_test_support::count_allocations(|| owner.run_iteration());
        assert!(matches!(action, Ok(super::LoopAction::Continue)));
        assert_eq!(
            allocations, 0,
            "actual whole-worker retained iteration allocated"
        );
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn execute_after_actual_readiness_wait(&mut self) {
        let now = Instant::now();
        let deadline = now
            .checked_add(std::time::Duration::from_millis(10))
            .expect("bounded test readiness deadline");
        self.owner
            .resources
            .as_deref_mut()
            .expect("complete client resources")
            .state
            .defer_readiness_wait(
                super::ClientWaitTargetV1::Receive,
                super::ClientReadinessDeadlineV1::after_sample(
                    now,
                    deadline.saturating_duration_since(now),
                ),
            );
        self.owner
            .wait_without_serving_authority()
            .expect("bounded readiness wait must remain nonfatal");
        assert_eq!(
            self.owner
                .resources
                .as_deref_mut()
                .expect("complete client resources")
                .state
                .sync_payload
                .as_mut()
                .and_then(super::SyncWorkerCustodyV1::timing_wait)
                .map(|capture| capture.post_wait_state_for_test()),
            Some((true, 0)),
            "actual readiness wait must retain its resumption in the prepared slot"
        );
        self.execute();
        // The prepared slot has terminalized. Its wait and dispatch stages
        // now belong to the emitted slot record, not the next idle capture.
        assert!(matches!(
            self.owner
                .resources
                .as_deref()
                .unwrap()
                .state
                .sync_payload
                .as_ref(),
            Some(super::SyncWorkerCustodyV1::Idle(_))
        ));
    }

    #[cfg(loom)]
    pub(in crate::net::packet_transaction) fn execute_retained_model(
        &mut self,
        mode: RetainedTerminalModelV1,
    ) {
        self.owner.execute_retained_model(mode);
    }

    pub(in crate::net::packet_transaction) fn cancel(&mut self) {
        let resources = self
            .owner
            .resources
            .as_deref_mut()
            .expect("complete worker resources");
        #[cfg(not(loom))]
        {
            let (result, allocations) = crate::allocation_test_support::count_allocations(|| {
                super::sync_slot::cancel_retained_for_transition(&mut resources.state)
            });
            result.expect("actual worker cancellation");
            assert_eq!(allocations, 0);
        }
        #[cfg(loom)]
        super::sync_slot::cancel_retained_for_transition(&mut resources.state)
            .expect("actual worker cancellation");
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn abandon_complete_worker(self) {
        let Self {
            owner,
            publication,
            rx,
            wake_consumer,
        } = self;
        let owner: CompleteClientWorkerV1<'_> = owner;
        let (((), allocations), frees) =
            crate::allocation_test_support::count_deallocations(|| {
                crate::allocation_test_support::count_allocations(|| drop(owner))
            });
        assert_eq!(
            allocations, 0,
            "armed complete worker abandonment allocated"
        );
        assert_eq!(frees, 0, "armed complete worker abandonment deallocated");
        std::mem::forget((publication, rx, wake_consumer));
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn shutdown(self, abandon: bool) {
        let Self {
            owner,
            mut publication,
            mut rx,
            wake_consumer,
        } = self;
        let (shutdown, allocations): (
            super::packet_finality::ShutdownPacketFinalityOwnersV1<'_>,
            usize,
        ) = crate::allocation_test_support::count_allocations(|| owner.into_shutdown());
        assert_eq!(
            allocations, 0,
            "whole-worker shutdown preparation allocated"
        );
        if abandon {
            let (((), allocations), frees) =
                crate::allocation_test_support::count_deallocations(|| {
                    crate::allocation_test_support::count_allocations(|| drop(shutdown))
                });
            assert_eq!(
                (allocations, frees),
                (0, 0),
                "abandoned shutdown ran rich cleanup"
            );
            std::mem::forget((publication, rx, wake_consumer));
        } else {
            let (result, allocations) =
                crate::allocation_test_support::count_allocations(|| shutdown.terminalize());
            result.expect("whole-worker shutdown terminal");
            assert_eq!(allocations, 0, "whole-worker shutdown terminal allocated");
            rx.take_control_plane().unwrap().terminal_release().unwrap();
            publication
                .try_collect_terminal()
                .unwrap()
                .unwrap()
                .retire_control_plane()
                .unwrap();
            drop(wake_consumer);
        }
    }

    #[cfg(not(loom))]
    pub(in crate::net::packet_transaction) fn shutdown_with_publication_fault(
        self,
    ) -> RuntimeFailure {
        let Self {
            owner,
            publication,
            rx,
            wake_consumer,
        } = self;
        let (result, allocations) = crate::allocation_test_support::count_allocations(|| {
            owner.into_shutdown().terminalize()
        });
        let failure = result.expect_err("closed publication must reject shutdown serving");
        assert_eq!(allocations, 0, "rejected shutdown finality allocated");
        // The corrupted publication participant cannot complete its physical
        // resource-return protocol. Preserve those exact owners for the fixed
        // process-fatal path; packet and stats owners were already consumed by
        // the shutdown transaction above.
        std::mem::forget((publication, rx, wake_consumer));
        failure
    }

    pub(in crate::net::packet_transaction) fn finish(
        mut self,
    ) -> (
        IdleSyncCustodyV1,
        WorkerSendPublicationExitV1,
        WorkerDeferredUpstreamControlProducerV1,
    ) {
        let ClientWorkerResourcesV1 {
            context: _,
            mut state,
        } = self.owner.into_finality_resources();
        assert!(state.sync_terminal.is_none());
        assert!(
            state.active_serving.is_none(),
            "serving authority escaped the iteration"
        );
        let Some(SyncWorkerCustodyV1::Idle(idle)) = state.sync_payload.take() else {
            panic!("actual iteration failed to finish retained custody");
        };
        assert!(state.rx_control.terminal_release().is_none());
        self.rx
            .take_control_plane()
            .expect("receive-control consumer")
            .terminal_release()
            .expect("receive-control finality");
        state.send.exit().expect("return exact worker publication");
        let published = self
            .publication
            .try_collect_terminal()
            .expect("publication response")
            .expect("one exact publication owner");
        drop(self.wake_consumer);
        (idle, published, state.deferred_upstream_control)
    }
}

pub(crate) fn resolve_reply_payload_for_test(
    task: ReplyPayloadSendTaskV1,
    sent: bool,
) -> ReplyPayloadDisposition {
    complete_reply_payload_for_test(task, sent)
        .expect("test reply-payload completion must retain its unique owner")
}

#[cfg(not(miri))]
pub(crate) fn udp_socket() -> ManagedSocket {
    let socket = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .expect("bind UDP test socket");
    let local_bind = socket.local_addr().expect("UDP test socket address");
    ManagedSocket::from_unconnected(
        socket2::Socket::from(socket),
        pkthere_socket_policy::v1::PeerVerification::RequirePeerAddr,
        local_bind,
    )
    .expect("wrap unconnected UDP test socket")
}

#[cfg(not(miri))]
pub(crate) fn bind_test_socket_authority(
    socket: &ManagedSocket,
    role: SocketRole,
    socket_slot: u32,
) {
    socket
        .bind_authority_identity(role, socket_slot, 1, false)
        .expect("bind production socket authority identity for test");
}

#[cfg(all(not(miri), not(loom)))]
pub(crate) fn activate_upstream_session_for_forwarding(
    flow_state: &FlowRuntimeStateV1,
    session_id: u64,
) {
    let initial = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"initial");
    flow_state
        .begin_upstream_reply_id_handshake(
            2002,
            session_id,
            1,
            BufferedPayload::from_event(&initial, None),
        )
        .assert_started_for_test();
    let exchange = send_due_control_at(flow_state, Instant::now());
    let Observed(observation) = exchange
        .observe_peer_response()
        .expect("scripted active-session response retains receive evidence")
    else {
        panic!("active-session response was not an ACK");
    };
    let Matched { token, .. } = observation.into_parts().0 else {
        panic!("active-session negotiation ACK did not match");
    };
    let initial_payload = flow_state
        .commit_upstream_reply_id_handshake(token)
        .expect("commit active transmit session");
    assert_eq!(
        resolve_reply_payload_for_test(initial_payload, true),
        crate::flow_state::ReplyPayloadDisposition::Sent
    );
}

#[cfg(not(miri))]
fn udp_policy(role: SocketRole) -> pkthere_socket_policy::v1::ResolvedSocketPolicy {
    resolve_socket_policy_with_protocol_intent(
        role,
        ProtocolPolicyIntent::Udp,
        Type::DGRAM,
        TimeoutAction::Drop,
        false,
        Domain::IPV4,
    )
}

#[cfg(not(miri))]
pub(crate) fn forwarding_handles(
    protocol: SupportedProtocol,
    client: SocketAddr,
    upstream_peer: SocketAddr,
) -> WorkerSocketBundleV1 {
    let client_sock = udp_socket();
    client_sock
        .configure_worker_io_lanes(2)
        .expect("configure listener send lanes");
    bind_test_socket_authority(&client_sock, SocketRole::Listener, 0);
    let listener_address = client_sock
        .local_addr()
        .expect("listener socket address")
        .as_socket()
        .expect("listener socket has IP address");
    let upstream_sock = udp_socket();
    upstream_sock
        .configure_worker_io_lanes(2)
        .expect("configure upstream send lanes");
    bind_test_socket_authority(&upstream_sock, SocketRole::Upstream, 0);
    let upstream_local_address = upstream_sock
        .local_addr()
        .expect("upstream socket address")
        .as_socket()
        .expect("upstream socket has IP address");
    let client_endpoint = LogicalEndpoint::from_socket_addr(client);
    let listener_endpoint = LogicalEndpoint::from_socket_addr(listener_address);
    let upstream_endpoint = LogicalEndpoint::from_socket_addr(upstream_peer);
    let upstream_local_endpoint = LogicalEndpoint::from_socket_addr(upstream_local_address);
    let listener_flow = SocketLegFlow::new(
        Some(FlowTuple::new(client_endpoint, listener_endpoint)),
        Some(FlowTuple::new(listener_endpoint, client_endpoint)),
    );
    let upstream_flow = SocketLegFlow::new(
        Some(FlowTuple::new(upstream_endpoint, upstream_local_endpoint)),
        Some(FlowTuple::new(upstream_local_endpoint, upstream_endpoint)),
    );
    let intent = match protocol {
        SupportedProtocol::UDP => ProtocolPolicyIntent::Udp,
        SupportedProtocol::ICMP => {
            ProtocolPolicyIntent::Icmp(pkthere_socket_policy::v1::IcmpPolicyIntent::default())
        }
    };
    let listener_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Listener,
        intent,
        Type::DGRAM,
        TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    let upstream_policy = resolve_socket_policy_with_protocol_intent(
        SocketRole::Upstream,
        intent,
        Type::DGRAM,
        TimeoutAction::Drop,
        false,
        Domain::IPV4,
    );
    let flow = match protocol {
        SupportedProtocol::UDP => ClientFlowKey::Udp(client_endpoint),
        SupportedProtocol::ICMP => ClientFlowKey::Icmp(client_endpoint),
    };
    WorkerSocketBundleV1::new(
        ListenerMetadata {
            flow: Some(flow),
            listener_flow,
            listen_local_filter: listener_endpoint,
            listen_local_kernel_addr: listener_address,
            evidence_key: SocketEvidenceKey::initial(SocketRole::Listener, 0, listener_address),
            sock_type: Type::DGRAM,
            policy: listener_policy,
            parser: select_packet_parser(protocol, Domain::IPV4, listener_policy)
                .expect("listener parser"),
        },
        client_sock,
        UpstreamMetadata {
            upstream_remote_filter: upstream_endpoint,
            upstream_local_filter: upstream_local_endpoint,
            upstream_local_kernel_addr: upstream_local_address,
            evidence_key: SocketEvidenceKey::initial(
                SocketRole::Upstream,
                0,
                upstream_local_address,
            ),
            upstream_flow,
            sock_type: Type::DGRAM,
            policy: upstream_policy,
            parser: select_packet_parser(protocol, Domain::IPV4, upstream_policy)
                .expect("upstream parser"),
        },
        upstream_sock,
        StateVersion::INITIAL,
    )
}

#[cfg(not(miri))]
pub(crate) fn unused_manager(upstream_peer: SocketAddr) -> SocketManager {
    unused_manager_with_worker_io_lanes(upstream_peer, 1)
}

#[cfg(not(miri))]
pub(crate) fn unused_manager_with_worker_io_lanes(
    upstream_peer: SocketAddr,
    worker_io_lanes: usize,
) -> SocketManager {
    unused_manager_with_protocol(upstream_peer, worker_io_lanes, SupportedProtocol::UDP)
}

#[cfg(not(miri))]
pub(crate) fn unused_manager_with_protocol(
    upstream_peer: SocketAddr,
    worker_io_lanes: usize,
    upstream_protocol: SupportedProtocol,
) -> SocketManager {
    let client_sock = udp_socket();
    let listener_address = client_sock
        .local_addr()
        .expect("manager listener address")
        .as_socket()
        .expect("manager listener has IP address");
    SocketManager::new(SocketManagerInit {
        socket_slot: 0,
        manager_capacity: RuntimeWorkspaceCapacityV1::for_test(1),
        worker_io_lanes: RuntimeWorkspaceCapacityV1::for_test(worker_io_lanes),
        client_sock,
        listen_local_filter: LogicalEndpoint::from_socket_addr(listener_address),
        listen_local_kernel_addr: listener_address,
        listen_sock_type: Type::DGRAM,
        listen_target: listener_address.to_string(),
        listen_proto: SupportedProtocol::UDP,
        listen_policy: udp_policy(SocketRole::Listener),
        listen_worker_socket_policy: listener_worker_socket_policy(1, false),
        listen_debug_unconnected: false,
        upstream_target: upstream_peer.to_string(),
        upstream_plan: ResolvedUpstreamSocketPlanV1::resolve(
            LogicalEndpoint::from_socket_addr(upstream_peer),
            IcmpReplyIdRequest::Default,
            IcmpReplyIdRequest::Default,
            upstream_protocol,
            false,
            1,
            false,
        )
        .expect("resolve worker-test upstream plan"),
        upstream_debug_unconnected: false,
        upstream_icmp_kernel_echo_self_handshake: false,
        shared_upstream_identity: None,
        timeout_act: TimeoutAction::Drop,
        debug_sockets: false,
    })
    .expect("create context socket manager")
}
#[must_use]
pub(crate) struct TestInitializedWorkerResources {
    identity: WorkerAuditIdentity,
    drop_counter: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    panic_during_readiness_identity: bool,
}

impl TestInitializedWorkerResources {
    pub(crate) const fn new(identity: WorkerAuditIdentity) -> Self {
        Self {
            identity,
            drop_counter: None,
            panic_during_readiness_identity: false,
        }
    }

    pub(crate) fn with_drop_counter(
        identity: WorkerAuditIdentity,
        drop_counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            identity,
            drop_counter: Some(drop_counter),
            panic_during_readiness_identity: false,
        }
    }

    pub(crate) fn panicking_readiness_identity(
        identity: WorkerAuditIdentity,
        drop_counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            identity,
            drop_counter: Some(drop_counter),
            panic_during_readiness_identity: true,
        }
    }
}

impl Drop for TestInitializedWorkerResources {
    fn drop(&mut self) {
        if let Some(counter) = self.drop_counter.as_ref() {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl ReadinessResourceSealed for TestInitializedWorkerResources {}

impl InitializedWorkerResourcesV1 for TestInitializedWorkerResources {
    type Rejection = (RuntimeFailure, Self);

    fn reject_initialization(
        self,
        cause: RuntimeFailure,
        readiness: WorkerBootstrapTokenV1,
    ) -> Self::Rejection {
        readiness.cancel_before_start();
        (cause, self)
    }

    fn readiness_identity(&self) -> WorkerAuditIdentity {
        assert!(
            !self.panic_during_readiness_identity,
            "modeled readiness identity panic"
        );
        self.identity
    }
}
