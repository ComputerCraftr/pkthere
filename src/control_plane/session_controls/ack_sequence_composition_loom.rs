#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::authority::clone_shared_owner;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::TxPoolMaintenanceInstallationOutcomeV1;
use crate::control_plane::pending_control_wake_v1;
use crate::control_plane::session_controls::ack_publication::BoundHandshakeAckIngressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxHandshakeAckPublicationProgressV1;
use crate::control_plane::session_controls::ack_publication::BoundTxPoolHandshakeDispatchV1;
use crate::control_plane::session_controls::ack_publication::weakened_bound_ready_ack_without_sequence_retirement_for_loom;
use crate::control_plane::{BoundTxPoolMaintenanceInstallationV1, IcmpSequenceControlOwnersV1};
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::activate_upstream_session;
use crate::net::icmp_sequence::reserve_control_sequence_control_plane;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use crate::worker_support::admission_test_support::test_config;
use crate::worker_support::test_support::unused_manager;
use loom::sync::mpsc;
use loom::thread;
use std::sync::Arc;
use std::time::Instant;

const COMPOSED_RESERVE_STACK_BYTES: usize = 7 * 1024 * 1024;

fn one_window_sequence_owners(flow: &FlowRuntimeStateV1) -> IcmpSequenceControlOwnersV1 {
    IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_client_prepared_for_flow(
                1,
                1,
                flow.ownership_id(),
            ),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_client_prepared_for_flow(
                1,
                1,
                flow.ownership_id(),
            ),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("one-window sequence owners")
}

fn execute_bound_maintenance<'owners, 'state>(
    owners: &'owners mut IcmpSequenceControlOwnersV1,
    state: &'state FlowRuntimeStateV1,
    manager: &crate::net::sock_mgr::SocketManager,
    config: &crate::cli::RuntimeConfig,
) -> BoundTxPoolMaintenanceInstallationV1<'owners, 'state> {
    let crate::flow_state::TxPoolMaintenanceAttemptV1::Completed(installation) = owners
        .reserve_tx_maintenance(0, state, manager, config)
        .expect("bind exact sequence owner")
        .execute()
        .expect("execute bound maintenance")
    else {
        panic!("bound maintenance unexpectedly contended");
    };
    installation
}

#[test]
#[doc = "pkthere-evidence|reserve-ready-composed-ack-window-rebind-loom|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|control_plane::session_controls::ack_sequence_composition_loom::production_reserve_ready_ack_returns_owner_after_retirement_and_reuses_exact_window"]
fn production_reserve_ready_ack_returns_owner_after_retirement_and_reuses_exact_window() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(COMPOSED_RESERVE_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
                activate_upstream_session(&state, 17);
                let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("bind composed reserve peer")
                    .local_addr()
                    .expect("composed reserve peer address");
                let manager = unused_manager(peer);
                let config = test_config(Default);
                let mut owners = one_window_sequence_owners(&state);
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                    .expect("build exact reserve-ACK lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("take exact reserve-ACK worker lane")
                    .bind_flow_owner(clone_shared_owner(&state));
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("take exact reserve-ACK control lane");

                assert!(matches!(
                    execute_bound_maintenance(&mut owners, &state, &manager, &config)
                        .install()
                        .expect("install first reserve window"),
                    super::super::TxPoolMaintenanceInstallationOutcomeV1::Installed {
                        candidate_added: 1,
                        packet_retired: false,
                    }
                ));

                let now = Instant::now();
                let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, now, 0);
                let Sent(exchange) = transport
                    .execute_due(&state)
                    .expect("send first reserve handshake")
                else {
                    panic!("installed reserve handshake was not due");
                };
                let first_reserve = exchange.session_id();
                let capability = owners
                    .upstream_worker_capability(0)
                    .expect("clone exact upstream capability");
                let (held_tx, held_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let holder = thread::Builder::new()
                    .stack_size(COMPOSED_RESERVE_STACK_BYTES)
                    .spawn(move || {
                        let held =
                            reserve_control_sequence_control_plane(&capability, first_reserve)
                                .expect("hold first reserve completion and binding lease");
                        held_tx
                            .send(held.sequence())
                            .expect("publish held completion identity");
                        release_rx.recv().expect("receive exact release order");
                        held.cancel();
                    })
                    .expect("spawn exact completion holder");
                let first_owner_sequence = held_rx
                    .recv()
                    .expect("observe held physical completion identity");

                let observation = exchange
                    .into_owned_peer_response()
                    .expect("seal first reserve acknowledgement");
                let request = match worker
                    .bind_handshake_ack_publication(observation)
                    .expect("bind ACK to the worker's exact flow owner")
                {
                    BoundHandshakeAckIngressV1::Publish(request) => request,
                    BoundHandshakeAckIngressV1::BusyDuplicate(_) => {
                        panic!("first composed ACK was classified busy")
                    }
                };
                worker
                    .publish_bound_tx_pool_request(request)
                    .expect("publish ACK through the real worker SPSC");
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                {
                    let owned = control
                        .bind_next()
                        .execute()
                        .expect("take exact ACK control lane")
                        .expect("real ACK control lane contains the publication");
                    assert_eq!(owned.worker_index(), 0);
                    let BoundTxPoolHandshakeDispatchV1::Handshake(
                        BoundTxHandshakeAckPublicationProgressV1::Ready(ready),
                    ) = owned
                        .bind_execution(
                            std::slice::from_ref(&state),
                            &mut owners,
                            &mut identity,
                            &config,
                        )
                        .dispatch_handshake()
                    else {
                        panic!("exact reserve ACK was not ready for finality")
                    };
                    assert_eq!(
                        state.session_pool_snapshot().metrics.ready_publications,
                        0,
                        "insertion before visibility must not count as ready publication"
                    );
                    assert_eq!(
                        state.session_pool_snapshot().pool.ready,
                        0,
                        "observed ACK must not expose a usable reserve before sequence retirement"
                    );
                    let flow_return = ready.terminalize().expect_reserve_for_test();
                    assert_eq!(
                        state.session_pool_snapshot().metrics.ready_publications,
                        1,
                        "ready publication counts only after exact transaction finality"
                    );
                    let manager = unused_manager("127.0.0.1:9".parse().unwrap());
                    let observation = manager.try_snapshot_state().unwrap();
                    let diagnostics =
                        crate::stats::diagnostic_sessions_for_test(&observation, &state).expect(
                            "sealed ACK terminal is visible through production diagnostic capture",
                        );
                    assert_eq!(diagnostics.metrics.ready_publications, 1);
                    assert_eq!(diagnostics.pool.transmit_ready, 1);
                    flow_return
                        .publish()
                        .expect("publish exact flow owner after sequence retirement");
                }
                worker
                    .reclaim_flow_owner()
                    .expect("worker reclaims exact flow owner");

                let pending = execute_bound_maintenance(&mut owners, &state, &manager, &config);
                assert!(matches!(
                    pending
                        .install()
                        .expect("classify occupied physical window"),
                    super::super::TxPoolMaintenanceInstallationOutcomeV1::CompletionWindowPending
                ));
                assert!(
                    !crate::flow_state::reserve_control_is_due_for_test(&state, Instant::now(),)
                        .expect("inspect completion-window-pending candidate"),
                    "a candidate cannot send before exact physical-window evidence is installed",
                );

                release_tx
                    .send(())
                    .expect("release old physical completion");
                holder.join().expect("old completion holder");

                let successor_installation =
                    execute_bound_maintenance(&mut owners, &state, &manager, &config);
                let successor_reserve = successor_installation
                    .outcome
                    .candidate_sessions
                    .iter()
                    .flatten()
                    .copied()
                    .next()
                    .expect("retained successor candidate keeps its exact session identity");
                match successor_installation
                    .install()
                    .expect("retry exact reserve-window installation")
                {
                    TxPoolMaintenanceInstallationOutcomeV1::Installed {
                        candidate_added, ..
                    } => assert_eq!(
                        candidate_added, 0,
                        "retry must install the retained candidate, not admit a successor",
                    ),
                    TxPoolMaintenanceInstallationOutcomeV1::CompletionWindowPending => {
                        panic!("released physical completion remained pending")
                    }
                }
                assert!(
                    crate::flow_state::reserve_control_is_due_for_test(&state, Instant::now())
                        .expect("lease rebound candidate"),
                    "the exact sealed installation evidence must admit the candidate after rebind",
                );
                let successor_capability = owners
                    .upstream_worker_capability(0)
                    .expect("clone rebound upstream capability");
                let successor = reserve_control_sequence_control_plane(
                    &successor_capability,
                    successor_reserve,
                )
                .expect("reserve same physical completion window for successor");
                assert_eq!(
                    successor.sequence(),
                    first_owner_sequence,
                    "one-slot owner must safely reuse the same numeric sequence after retirement",
                );
                successor.cancel();
                worker.terminal_release().expect("release worker ACK lane");
                control
                    .terminal_release()
                    .expect("release control ACK lane");
            })
            .expect("spawn composed reserve transaction owner")
            .join()
            .expect("composed reserve transaction owner");
    });
}

#[test]
#[should_panic(
    expected = "weakened ACK returned the flow owner before retiring its completion window"
)]
#[doc = "pkthere-evidence|reserve-ready-owner-return-before-retirement-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|control_plane::session_controls::ack_sequence_composition_loom::weakened_early_owner_return_without_retirement_blocks_exact_window_reuse"]
fn weakened_early_owner_return_without_retirement_blocks_exact_window_reuse() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(COMPOSED_RESERVE_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(2, 1));
                activate_upstream_session(&state, 17);
                let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("bind weakened reserve peer")
                    .local_addr()
                    .expect("weakened reserve peer address");
                let manager = unused_manager(peer);
                let config = test_config(Default);
                let mut owners = one_window_sequence_owners(&state);
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let mut bootstrap = super::tx_pool_control_lanes_v1(1, &wake)
                    .expect("build weakened reserve-ACK lanes");
                let mut worker = bootstrap
                    .take_worker(0)
                    .expect("take weakened reserve-ACK worker lane")
                    .bind_flow_owner(clone_shared_owner(&state));
                let mut control = bootstrap
                    .take_control_plane()
                    .expect("take weakened reserve-ACK control lane");
                assert!(matches!(
                    execute_bound_maintenance(&mut owners, &state, &manager, &config)
                        .install()
                        .expect("install weakened first reserve window"),
                    super::super::TxPoolMaintenanceInstallationOutcomeV1::Installed { .. }
                ));
                let now = Instant::now();
                let mut transport = ScriptedControlSendHarnessV1::at_for_flow(&state, now, 0);
                let Sent(exchange) = transport
                    .execute_due(&state)
                    .expect("send weakened first reserve handshake")
                else {
                    panic!("weakened first reserve handshake was not due");
                };
                let observation = exchange
                    .into_owned_peer_response()
                    .expect("seal weakened reserve ACK observation");
                let request = match worker
                    .bind_handshake_ack_publication(observation)
                    .expect("bind weakened ACK to exact flow owner")
                {
                    BoundHandshakeAckIngressV1::Publish(request) => request,
                    BoundHandshakeAckIngressV1::BusyDuplicate(_) => {
                        panic!("first weakened ACK was classified busy")
                    }
                };
                worker
                    .publish_bound_tx_pool_request(request)
                    .expect("publish weakened ACK through real worker SPSC");
                let owned = control
                    .bind_next()
                    .execute()
                    .expect("take weakened ACK lane")
                    .expect("weakened ACK lane contains request");
                let mut identity = ControlPlaneTxIdentityAuthorityV1::for_test();
                let bound = match owned
                    .bind_execution(
                        std::slice::from_ref(&state),
                        &mut owners,
                        &mut identity,
                        &config,
                    )
                    .dispatch_handshake()
                {
                    BoundTxPoolHandshakeDispatchV1::Handshake(
                        BoundTxHandshakeAckPublicationProgressV1::Ready(bound),
                    ) => bound,
                    _ => panic!("uncontended weakened ACK did not become ready"),
                };
                let flow_return =
                    weakened_bound_ready_ack_without_sequence_retirement_for_loom(bound);
                flow_return
                    .publish()
                    .expect("weakened ACK publishes real flow return early");
                worker
                    .reclaim_flow_owner()
                    .expect("weakened worker reclaims real flow owner early");

                // Exact weakening: real SPSC/lane ownership, ACK classification,
                // topology publication, and flow return all run, but the sole
                // sequence-retirement edge is omitted. The same physical window
                // must therefore remain unavailable to the successor.
                let outcome = execute_bound_maintenance(&mut owners, &state, &manager, &config)
                    .install()
                    .expect("classify weakened successor installation");
                assert!(
                    matches!(
                        outcome,
                        super::super::TxPoolMaintenanceInstallationOutcomeV1::Installed { .. }
                    ),
                    "weakened ACK returned the flow owner before retiring its completion window",
                );
            })
            .expect("spawn weakened reserve transaction owner")
            .join()
            .expect("weakened reserve transaction unexpectedly preserved retirement ordering");
    });
}
