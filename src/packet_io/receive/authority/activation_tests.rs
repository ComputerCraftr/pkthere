//! Post-classification custody composition. The frame is parsed by production
//! admission and the receive-observation core is driven by its existing scripted
//! receive fixture. These tests make no kernel ICMP/socket-reality claim.
use super::UpstreamAuthorityTransformV1;
use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::app_runtime::SequenceArenaDimensionV1;
use crate::cli::{IcmpReplyIdRequest, SupportedProtocol};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{ClientFlowKey, FlowTuple};
use crate::flow_state::send_transaction_core::sync_payload::sync_payload_lanes_from_workspace_v1;
use crate::flow_state::{
    FlowReaderLane, FlowRuntimeStateV1, SessionActivationSequenceEvidenceV1,
    receive_control_observation_fixture_v1,
};
use crate::net::framing_shim::{
    ICMP_TUNNEL_SHIM_MAX_LEN, IcmpTunnelControl, SessionActivated, SessionKey,
    encode_icmp_control_prefix_with_source,
};
use crate::net::icmp_sequence::{
    AppliedSessionActivationV1, BoundSessionActivationV1, FlowSequenceBootstrapV1,
    IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1, IcmpSequenceArenaOwnerV1,
    IcmpSequenceTxLifecycleV1, ReceivedSessionActivationOutcomeV1, claim_prepared_outbound_session,
    install_outbound_request_session,
};
use crate::net::packet_transaction::SocketLeg::UpstreamFacing;
use crate::net::packet_transaction::StableProtocolReservationV1;
use crate::net::packet_transaction::admission_test_support::{
    icmp_raw_shim_packet, icmp_wire_spec, test_config,
};
use crate::net::packet_transaction::admit_wire_packet;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::receive::lease::ReceiveBufferLeaseV1;
use crate::net::packet_transaction::receive::{
    ReceiveAuthority, ReceiveBufferOwnerV1, ReceiveStatsFinalityV1, ReceivedWirePacket,
};
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
use crate::net::packet_transaction::test_support::{
    activate_upstream_session_for_forwarding, unused_manager,
};
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ShutdownControllerV1;
use crate::stats::{ProducerSealResult, Stats, StatsRecorder};
use crate::test_timing::RUNTIME_READINESS_WAIT;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn admitted_activation<'state, 'pool>(
    flow: &'state FlowRuntimeStateV1,
    handles: &WorkerSocketBundleV1,
    pool: &'pool mut ReceiveBufferPoolV1,
    recorder: &mut StatsRecorder,
    key: SessionKey,
) -> super::UpstreamAuthorizedPacketV1<'state, 'pool> {
    let read = flow.try_topology_read(FlowReaderLane::new(0)).unwrap();
    let view = flow.admission_snapshot_with_read(&read).unwrap();
    let remote = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 2002);
    let local = LogicalEndpoint::from_v4(Ipv4Addr::LOCALHOST, 1001);
    let mut spec = icmp_wire_spec(Some(FlowTuple::new(remote, local)), view.client_flow);
    spec.socket.role = UpstreamFacing;
    spec.admission.expected_session_id = Some(key.session_id());
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    let mut scratch = [0; ICMP_TUNNEL_SHIM_MAX_LEN];
    let prefix = encode_icmp_control_prefix_with_source(
        IcmpTunnelControl::SessionActivated(SessionActivated::new(key, 0)),
        1001,
        2002,
        &mut scratch,
    )
    .unwrap();
    let bytes = icmp_raw_shim_packet(1001, false, prefix);
    let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into();
    let admitted = admit_wire_packet(false, &cfg, spec, &bytes, Some(&source)).unwrap();
    assert!(matches!(
        admitted.event,
        PayloadEvent::SessionControl { bytes: [], .. }
    ));
    let received_at = Instant::now();
    let observation = receive_control_observation_fixture_v1(flow, 0, false, received_at)
        .unwrap()
        .classify_admitted(&admitted, &view)
        .unwrap();
    assert!(observation.is_some());
    let snapshot = view.for_packet(Some(key.session_id()));
    let authority =
        ReceiveAuthority::capture_observed(handles, UpstreamFacing, read.transaction_epoch(), 1, 0);
    let identity =
        AdmittedPacketIdentityV1::from_admission(false, &authority, &snapshot, &admitted);
    let admitted = admitted.into_owned(&bytes).unwrap();
    let storage = ReceiveBufferLeaseV1::new(ReceiveBufferOwnerV1::create(), pool).unwrap();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, received_at)
        .unwrap();
    // The parsed control has no retained body bytes. Its owned metadata, exact
    // receive lane, storage finality and flow read are the production owners.
    let packet = ReceivedWirePacket {
        length: 0,
        received_at,
        admitted,
        admitted_identity: identity,
        receive: ReceiveStatsFinalityV1::new_received_for_test(storage, received),
        authority,
        flow_snapshot: snapshot,
        flow_read: Some(read),
        control_observation: observation,
    };
    match packet.into_upstream_authorized(flow, handles, flow.flow_epoch()) {
        UpstreamAuthorityTransformV1::Authorized(packet) => packet,
        UpstreamAuthorityTransformV1::Rejected(_) => panic!("exact packet authority rejected"),
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    CapturedReset,
    QueuedReset,
    QueuedResetWeak,
    QueuedCurrent,
    DeferredCurrent,
    DeferredReset,
    DeferredResetWeak,
    RecreatedArena,
    RecreatedArenaWeak,
    WrongFullKey,
    ForeignArena,
    WrongResetTarget,
    WrongPoolSequence,
    AbandonBound,
    AbandonApplied,
    PoolResetInterval,
    PoolResetIntervalWeak,
}

trait ActivationMeasurementV1 {
    fn run<T>(operation: impl FnOnce() -> T) -> T;
}

struct MeasureActivationV1;
struct ObserveActivationV1;

impl ActivationMeasurementV1 for MeasureActivationV1 {
    fn run<T>(operation: impl FnOnce() -> T) -> T {
        let (result, allocations) = count_allocations(operation);
        assert_eq!(allocations, 0);
        result
    }
}

impl ActivationMeasurementV1 for ObserveActivationV1 {
    fn run<T>(operation: impl FnOnce() -> T) -> T {
        operation()
    }
}

fn received_activation_composition<M: ActivationMeasurementV1>(scenario: Scenario) {
    let (flow, client_bootstrap, upstream_bootstrap) =
        FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new()).into_parts();
    let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).unwrap();
    let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(2, replay).unwrap();
    let arena = IcmpSequenceArenaOwnerV1::new_client_from_bootstrap(
        client_bootstrap,
        SequenceArenaDimensionV1::for_test(3, completion, replay),
    );
    let _upstream = IcmpSequenceArenaOwnerV1::new_upstream_from_bootstrap(
        upstream_bootstrap,
        SequenceArenaDimensionV1::for_test(3, completion, replay),
    );
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let manager = unused_manager(peer.local_addr().unwrap());
    let handles = manager.capture_startup_handles().unwrap();
    let client = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(
        peer.local_addr().unwrap(),
    ));
    flow.reserve_client_flow().publish_locked(client).unwrap();
    let key = SessionKey::fresh_initial().unwrap();
    activate_upstream_session_for_forwarding(&flow, key.session_id().get());
    let actual_key = flow
        .admission_snapshot()
        .upstream_active_session_key
        .unwrap();
    let (tx, _) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    lifecycle
        .prepare_control_send_session(&tx, actual_key.session_id())
        .unwrap();
    let worker = arena.worker_capability();
    let reset_flow = if matches!(scenario, Scenario::WrongResetTarget) {
        Arc::new(FlowRuntimeStateV1::new())
    } else {
        Arc::clone(&flow)
    };
    let mut sync_bootstrap = sync_payload_lanes_from_workspace_v1(
        RuntimeWorkspaceCapacityV1::for_test(1),
        Duration::from_secs(1),
        std::slice::from_ref(&reset_flow),
    )
    .unwrap();
    let mut sync_worker = sync_bootstrap.take_worker(0).unwrap();
    let mut sync_control = sync_bootstrap.take_control_plane().unwrap();
    let foreign = if matches!(
        scenario,
        Scenario::RecreatedArena | Scenario::RecreatedArenaWeak
    ) {
        IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow)
    } else {
        IcmpSequenceArenaOwnerV1::new()
    };
    install_outbound_request_session(&foreign, actual_key.session_id()).unwrap();
    let foreign_worker = foreign.worker_capability();
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let mut pool = ReceiveBufferPoolV1::new(1).unwrap();
    let outcome = std::thread::scope(|scope| {
        let deferred_send = matches!(
            scenario,
            Scenario::DeferredCurrent | Scenario::DeferredReset | Scenario::DeferredResetWeak
        );
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (complete_tx, complete_rx) = std::sync::mpsc::channel();
        let sender = if deferred_send {
            let send_worker = &worker;
            let sender = scope.spawn(move || {
                let armed = claim_prepared_outbound_session(send_worker, actual_key.session_id())
                    .unwrap()
                    .acquire_protocol()
                    .unwrap()
                    .arm_data_evidence()
                    .unwrap();
                ready_tx.send(()).unwrap();
                complete_rx.recv_timeout(RUNTIME_READINESS_WAIT).unwrap();
                M::run(|| {
                    armed
                        .complete_success_with_control_for_test()
                        .unwrap()
                        .unwrap()
                })
            });
            ready_rx.recv_timeout(RUNTIME_READINESS_WAIT).unwrap();
            Some(sender)
        } else {
            let armed = claim_prepared_outbound_session(&worker, actual_key.session_id())
                .unwrap()
                .acquire_protocol()
                .unwrap()
                .arm_data_evidence()
                .unwrap();
            assert!(armed.complete_success_for_test().unwrap().is_none());
            None
        };
        let packet_key = match scenario {
            Scenario::WrongFullKey => SessionKey::new(
                actual_key.pool_generation() + 1,
                actual_key.ordinal(),
                actual_key.session_id(),
            )
            .unwrap(),
            _ => actual_key,
        };
        let mut packet = admitted_activation(&flow, &handles, &mut pool, &mut recorder, packet_key);
        let capability = if matches!(scenario, Scenario::ForeignArena) {
            &foreign_worker
        } else {
            &worker
        };
        let bound = M::run(|| packet.bind_session_activation(capability).unwrap().unwrap());
        let (packet, read) = packet.into_parts();
        read.release();
        packet.bind_no_send(&mut recorder).terminalize();
        assert_eq!(flow.control_observation_count_for_tests(), 0);
        if let Some(sender) = sender {
            assert!(matches!(
                bound.execute().unwrap(),
                ReceivedSessionActivationOutcomeV1::Deferred
            ));
            complete_tx.send(()).unwrap();
            let completed = sender.join().unwrap();
            let completed = completed.into_activation().unwrap();
            assert!(completed.was_sent());
            if matches!(
                scenario,
                Scenario::DeferredReset | Scenario::DeferredResetWeak
            ) {
                lifecycle.retire_control_send_session(&tx, actual_key.session_id());
                lifecycle
                    .prepare_control_send_session(&tx, actual_key.session_id())
                    .unwrap();
                let successor = claim_prepared_outbound_session(&worker, actual_key.session_id())
                    .unwrap()
                    .acquire_protocol()
                    .unwrap();
                assert_eq!(successor.sequence(), 0);
                assert!(
                    successor
                        .arm_data_evidence()
                        .unwrap()
                        .complete_success_with_control_for_test()
                        .unwrap()
                        .is_none()
                );
            }
            ReceivedSessionActivationOutcomeV1::Completed(completed)
        } else if matches!(scenario, Scenario::QueuedReset | Scenario::QueuedResetWeak) {
            let outcome = M::run(|| bound.execute().unwrap());
            lifecycle.retire_control_send_session(&tx, actual_key.session_id());
            lifecycle
                .prepare_control_send_session(&tx, actual_key.session_id())
                .unwrap();
            let successor = claim_prepared_outbound_session(&worker, actual_key.session_id())
                .unwrap()
                .acquire_protocol()
                .unwrap();
            assert_eq!(successor.sequence(), 0);
            assert!(
                successor
                    .arm_data_evidence()
                    .unwrap()
                    .complete_success_for_test()
                    .unwrap()
                    .is_none()
            );
            outcome
        } else {
            let replacement = if matches!(scenario, Scenario::CapturedReset) {
                lifecycle.retire_control_send_session(&tx, actual_key.session_id());
                // The arena may install the same numeric ID into a different vacant
                // window while the exact retired window remains bound. Exercise that
                // permitted production path, not an assumed arena-wide exclusion.
                lifecycle
                    .prepare_control_send_session(&tx, actual_key.session_id())
                    .unwrap();
                let replacement = claim_prepared_outbound_session(&worker, actual_key.session_id())
                    .unwrap()
                    .acquire_protocol()
                    .unwrap();
                assert_eq!(replacement.sequence(), 0);
                Some(replacement.arm_data_evidence().unwrap())
            } else {
                None
            };
            let outcome = bound.execute().unwrap();
            if let Some(replacement) = replacement {
                assert!(
                    replacement.complete_success_for_test().unwrap().is_none(),
                    "captured old packet contaminated successor completion"
                );
            }
            outcome
        }
    });
    let mut crossed_incarnation = false;
    let mut successor_reset = false;
    match (scenario, outcome) {
        (
            Scenario::PoolResetInterval | Scenario::PoolResetIntervalWeak,
            ReceivedSessionActivationOutcomeV1::Completed(completed),
        ) => {
            let applied = sync_control
                .bind_session_activation(
                    SessionActivationSequenceEvidenceV1::from_received_completion(completed),
                    &flow,
                    &worker,
                    0,
                )
                .unwrap()
                .pause_after_pool_for_test();
            // Directed interleaving at the real production phase boundary:
            // mutate the pool, attempt the real exact-window rebind, then
            // publish to the actual reset lane. No synthetic identity/gate.
            let rebound = if matches!(scenario, Scenario::PoolResetIntervalWeak) {
                let weakened = applied.release_reset_interval_for_negative_control();
                let rebound = M::run(|| {
                    worker.try_rebind_exact_activation_window_for_test(actual_key.session_id())
                });
                M::run(|| weakened.finish().expect("publish weakened reset"));
                rebound
            } else {
                let rebound = M::run(|| {
                    worker.try_rebind_exact_activation_window_for_test(actual_key.session_id())
                });
                M::run(|| applied.finish_for_test().expect("publish retained reset"));
                rebound
            };
            let reset = sync_worker.consume_actual_activation_reset_for_test();
            assert!(
                reset,
                "current activation must reach its actual reset queue"
            );
            successor_reset = rebound && reset;
            // Explicit normal terminal released the binding; the exact window
            // can now rebind even when the mid-operation attempt was excluded.
            assert!(worker.try_rebind_exact_activation_window_for_test(actual_key.session_id()));
        }
        (Scenario::CapturedReset, ReceivedSessionActivationOutcomeV1::Completed(completed)) => {
            assert_eq!(completed.activated().session_key(), actual_key);
            assert!(
                !completed.was_sent(),
                "retirement must not retain a live sent claim"
            );
            sync_control
                .bind_session_activation(
                    SessionActivationSequenceEvidenceV1::from_received_completion(completed),
                    &flow,
                    &worker,
                    0,
                )
                .unwrap()
                .execute()
                .unwrap();
            assert!(!sync_worker.consume_actual_activation_reset_for_test());
        }
        (
            Scenario::QueuedReset
            | Scenario::QueuedResetWeak
            | Scenario::DeferredReset
            | Scenario::DeferredResetWeak,
            ReceivedSessionActivationOutcomeV1::Completed(completed),
        ) => {
            assert!(completed.was_sent());
            let evidence = SessionActivationSequenceEvidenceV1::from_received_completion(completed);
            let evidence = if matches!(
                scenario,
                Scenario::QueuedResetWeak | Scenario::DeferredResetWeak
            ) {
                evidence.without_received_incarnation_for_test()
            } else {
                evidence
            };
            M::run(|| {
                sync_control
                    .bind_session_activation(evidence, &flow, &worker, 0)
                    .unwrap()
                    .execute()
                    .unwrap()
            });
            crossed_incarnation = sync_worker.consume_actual_activation_reset_for_test();
        }
        (
            Scenario::QueuedCurrent | Scenario::DeferredCurrent,
            ReceivedSessionActivationOutcomeV1::Completed(completed),
        ) => {
            let evidence = SessionActivationSequenceEvidenceV1::from_received_completion(completed);
            M::run(|| {
                sync_control
                    .bind_session_activation(evidence, &flow, &worker, 0)
                    .unwrap()
                    .execute()
                    .unwrap()
            });
            assert!(sync_worker.consume_actual_activation_reset_for_test());
        }
        (Scenario::WrongResetTarget, ReceivedSessionActivationOutcomeV1::Completed(completed)) => {
            flow.assert_activation_unconfirmed_for_test();
            let result = M::run(|| {
                sync_control.bind_session_activation(
                    SessionActivationSequenceEvidenceV1::from_received_completion(completed),
                    &flow,
                    &worker,
                    0,
                )
            });
            assert!(result.is_err());
            flow.assert_activation_unconfirmed_for_test();
            reset_flow.assert_activation_unconfirmed_for_test();
            assert!(!sync_worker.consume_actual_activation_reset_for_test());
        }
        (Scenario::WrongPoolSequence, ReceivedSessionActivationOutcomeV1::Completed(completed)) => {
            flow.assert_activation_unconfirmed_for_test();
            M::run(|| {
                sync_control
                    .bind_session_activation(
                        SessionActivationSequenceEvidenceV1::from_received_completion(completed),
                        &flow,
                        &foreign_worker,
                        0,
                    )
                    .unwrap()
                    .execute()
                    .unwrap()
            });
            flow.assert_activation_unconfirmed_for_test();
            assert!(!sync_worker.consume_actual_activation_reset_for_test());
        }
        (
            Scenario::AbandonBound | Scenario::AbandonApplied,
            ReceivedSessionActivationOutcomeV1::Completed(completed),
        ) => {
            let flow_refs = Arc::strong_count(&flow);
            let arena_refs = arena.strong_owner_count_for_test();
            let bound: BoundSessionActivationV1<'_, '_> = sync_control
                .bind_session_activation(
                    SessionActivationSequenceEvidenceV1::from_received_completion(completed),
                    &flow,
                    &worker,
                    0,
                )
                .unwrap();
            let (((), allocations), deallocations) = if matches!(scenario, Scenario::AbandonApplied)
            {
                let applied: AppliedSessionActivationV1<'_, '_> = bound.pause_after_pool_for_test();
                count_deallocations(|| count_allocations(|| drop(applied)))
            } else {
                count_deallocations(|| count_allocations(|| drop(bound)))
            };
            assert_eq!(allocations, 0);
            assert_eq!(deallocations, 0);
            assert_eq!(Arc::strong_count(&flow), flow_refs);
            assert_eq!(arena.strong_owner_count_for_test(), arena_refs);
            worker.assert_activation_binding_retained_for_test(actual_key.session_id());
            if matches!(scenario, Scenario::AbandonBound) {
                flow.assert_activation_unconfirmed_for_test();
            }
            assert!(!sync_worker.consume_actual_activation_reset_for_test());
        }
        (
            Scenario::WrongFullKey | Scenario::ForeignArena,
            ReceivedSessionActivationOutcomeV1::Rejected,
        ) => {}
        (
            Scenario::RecreatedArena | Scenario::RecreatedArenaWeak,
            ReceivedSessionActivationOutcomeV1::Completed(completed),
        ) => {
            let evidence = SessionActivationSequenceEvidenceV1::from_received_completion(completed);
            let evidence = if matches!(scenario, Scenario::RecreatedArenaWeak) {
                evidence.without_physical_arena_check_for_test(&foreign_worker)
            } else {
                evidence
            };
            assert!(
                !evidence
                    .apply_to_flow_for_test(&flow, &foreign_worker)
                    .unwrap(),
                "captured activation crossed a physical arena replacement"
            );
        }
        _ => panic!("packet incarnation composition returned the wrong outcome"),
    }
    assert_eq!(
        arena.retire_outbound_sessions(&[actual_key.session_id()]),
        if matches!(scenario, Scenario::CapturedReset) {
            2
        } else {
            1
        }
    );
    worker.retire_control_plane();
    assert_eq!(
        foreign.retire_outbound_sessions(&[actual_key.session_id()]),
        1
    );
    foreign_worker.retire_control_plane();
    while let Some(buffer) = pool.pop() {
        buffer.retire_terminal();
    }
    assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
    stats.terminal_release();
    let shutdown = ShutdownControllerV1::new(1).unwrap();
    shutdown.request_graceful();
    for payload in sync_worker
        .finish_for_worker_shutdown()
        .unwrap()
        .into_payloads()
    {
        assert!(payload.is_none());
    }
    sync_control.finish_for_shutdown();
    if matches!(scenario, Scenario::WrongResetTarget) {
        assert!(
            reset_flow.finish_packet_lifecycles_for_shutdown_control_plane(
                shutdown
                    .process_shutdown_finality_permit()
                    .unwrap()
                    .authorize_flow()
            )
        );
    }
    assert!(
        flow.finish_packet_lifecycles_for_shutdown_control_plane(
            shutdown
                .process_shutdown_finality_permit()
                .unwrap()
                .authorize_flow()
        )
    );
    assert!(
        !successor_reset,
        "activation reset publication reached a successor incarnation"
    );
    assert!(
        !crossed_incarnation,
        "queued activation confirmed a successor incarnation"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|activation-positive-composition-v1"]
fn activation_positive_compositions_preserve_zero_allocation_checks() {
    for scenario in [
        Scenario::PoolResetInterval,
        Scenario::CapturedReset,
        Scenario::ForeignArena,
        Scenario::QueuedReset,
        Scenario::QueuedCurrent,
        Scenario::RecreatedArena,
        Scenario::DeferredCurrent,
        Scenario::DeferredReset,
        Scenario::WrongResetTarget,
        Scenario::WrongPoolSequence,
    ] {
        received_activation_composition::<MeasureActivationV1>(scenario);
    }
}

#[test]
fn activation_retains_exact_binding_through_actual_reset_publication() {
    received_activation_composition::<ObserveActivationV1>(Scenario::PoolResetInterval);
}

#[test]
#[should_panic(expected = "activation reset publication reached a successor incarnation")]
#[doc = "pkthere-evidence|activation-reset-interval-early-release|SESSION-ACTIVATION-SEQUENCE-001|negative-control|native"]
fn weakened_pool_to_reset_retention_publishes_reset_after_exact_window_rebind() {
    received_activation_composition::<ObserveActivationV1>(Scenario::PoolResetIntervalWeak);
}

#[test]
fn captured_activation_preserves_old_completion_across_same_id_successor_installation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::CapturedReset);
}
#[test]
#[doc = "pkthere-allocation-supplement|activation-rejected-foreign-key-v1"]
fn same_session_id_with_wrong_full_key_is_rejected_before_binding() {
    received_activation_composition::<MeasureActivationV1>(Scenario::WrongFullKey);
}
#[test]
fn exact_packet_cannot_bind_a_foreign_completion_arena() {
    received_activation_composition::<ObserveActivationV1>(Scenario::ForeignArena);
}

#[test]
fn queued_activation_rejects_same_key_successor() {
    received_activation_composition::<ObserveActivationV1>(Scenario::QueuedReset);
}

#[test]
#[should_panic(expected = "queued activation confirmed a successor incarnation")]
fn weakened_key_only_activation_evidence_accepts_same_key_successor() {
    received_activation_composition::<ObserveActivationV1>(Scenario::QueuedResetWeak);
}

#[test]
fn queued_activation_confirms_its_current_incarnation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::QueuedCurrent);
}

#[test]
fn recreated_same_flow_arena_rejects_captured_activation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::RecreatedArena);
}

#[test]
#[should_panic(expected = "captured activation crossed a physical arena replacement")]
fn weakened_physical_arena_check_accepts_recreated_arena() {
    received_activation_composition::<ObserveActivationV1>(Scenario::RecreatedArenaWeak);
}

#[test]
fn deferred_send_terminal_confirms_only_its_current_incarnation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::DeferredCurrent);
}

#[test]
fn deferred_send_terminal_rejects_queued_same_key_successor() {
    received_activation_composition::<ObserveActivationV1>(Scenario::DeferredReset);
}

#[test]
fn activation_binding_rejects_another_flows_reset_target_before_mutation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::WrongResetTarget);
}

#[test]
fn activation_binding_rejects_another_sequence_owner_before_mutation() {
    received_activation_composition::<ObserveActivationV1>(Scenario::WrongPoolSequence);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-bound-session-activation|drop"]
fn abandoned_bound_activation_retains_owners_without_allocation_or_finalization() {
    received_activation_composition::<ObserveActivationV1>(Scenario::AbandonBound);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-applied-session-activation|drop"]
fn abandoned_applied_activation_retains_binding_and_reset_owner_without_finalization() {
    received_activation_composition::<ObserveActivationV1>(Scenario::AbandonApplied);
}

#[test]
#[should_panic(expected = "queued activation confirmed a successor incarnation")]
fn weakened_deferred_send_ticket_confirms_same_key_successor() {
    received_activation_composition::<ObserveActivationV1>(Scenario::DeferredResetWeak);
}
