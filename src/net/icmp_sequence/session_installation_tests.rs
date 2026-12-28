//! Actual observed ACK requests enter the production preparation operation.
//! Fault injection below changes only the proposed owner/key, not its core.
use super::{
    BoundReadyAckPublicationV1, InstalledMatchedTxActivationV1, PendingReadySessionAckV1,
    SequenceControlCoreV1, StagedMatchedTxPublicationV1, TxHandshakeAckPublicationV1,
    UpstreamHandshakeCommitRequestV1, WorkerSequenceCapabilitySetV1,
};
use crate::allocation_test_support::{count_allocations, count_deallocations};
use crate::app_runtime::SequenceControlWorkspaceDimensionV1;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol::UDP;
use crate::flow_state::{
    ClientFlowTransactionV1, FlowReaderLane, FlowRuntimeStateV1, FlowTopologyError,
    TxHandshakeAckExecutionV1, send_due_control_at,
};
use crate::flow_state::{PreparedBufferedTxRolloverRequestV1, PreparedTxSessionIdentityV1};
use crate::flow_state::{TxPoolMaintenanceAttemptV1, activate_upstream_session};
use crate::net::framing_shim::{SessionId, SessionKey};
use crate::net::icmp_sequence::PendingMatchedTxPublicationV1;
use crate::net::icmp_sequence::send_completion::TransmitSessionStatus::Active;
use crate::net::icmp_sequence::{
    BoundReadyTxSequenceInstallationV1, allocator_exhaustion_in_for_loom,
};
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1, IcmpSequenceTxLifecycleV1,
    SequenceResetDirectionV1, WorkerIcmpSequenceCapabilityV1, execute_sequence_pair_reset_v1,
    replay_owner_pair_for_test,
};
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::test_support::unused_manager;
use crate::net::packet_transaction::{ScriptedControlAttemptV1, ScriptedControlSendHarnessV1};
use crate::net::payload::ControlPacketProxyV1;
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::runtime_support::{ShutdownControllerV1, register_shutdown_controller};
use crate::stats::diagnostic_sessions_for_test;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

fn observed_request(flow: &FlowRuntimeStateV1) -> UpstreamHandshakeCommitRequestV1 {
    flow.begin_upstream_reply_id_handshake(
        2_002,
        79,
        1,
        BufferedPayload::from_event(&PayloadEvent::user_payload_plain(UDP, b"install"), None),
    )
    .assert_started_for_test();
    let TxHandshakeAckExecutionV1::Observed(observation) =
        send_due_control_at(flow, Instant::now())
            .observe_peer_response()
            .unwrap()
    else {
        panic!("actual peer ACK was not observed");
    };
    let TxHandshakeAckPublicationV1::Matched(request) = observation.into_publication() else {
        panic!("actual ACK did not retain its matched request");
    };
    request
}

fn assert_unprepared(arena: &IcmpSequenceArenaOwnerV1) {
    assert!(
        arena
            .tx
            .transmit_windows
            .iter()
            .all(|window| window.session_id().is_none())
    );
    assert!(
        arena
            .rx
            .receive_windows
            .iter()
            .all(|window| window.session_id().is_none())
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|matched-request-foreign-owner-rejection-v1"]
fn actual_matched_request_rejects_foreign_directional_owners_before_preparation() {
    for foreign_tx in [false, true] {
        let (flow, arena) = replay_owner_pair_for_test();
        let (_, foreign) = replay_owner_pair_for_test();
        let request = observed_request(&flow);
        let (tx, rx) = arena.directional_owners_for_test();
        let (other_tx, other_rx) = foreign.directional_owners_for_test();
        let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
        let ((result, allocations), frees) = count_deallocations(|| {
            count_allocations(|| {
                request.prepare_sequence(
                    &flow,
                    None,
                    &mut lifecycle,
                    if foreign_tx { &other_tx } else { &tx },
                    if foreign_tx { &rx } else { &other_rx },
                )
            })
        });
        assert!(result.is_err());
        assert_eq!((allocations, frees), (0, 0));
        assert_unprepared(&arena);
        assert_unprepared(&foreign);
    }
}

#[test]
fn actual_matched_request_checks_full_key_not_only_numerical_session() {
    let (flow, arena) = replay_owner_pair_for_test();
    let mut request = observed_request(&flow);
    let key = request.session_key;
    // Private-domain fault injection: a caller cannot construct this request.
    request.session_key =
        SessionKey::new(key.pool_generation(), key.ordinal() + 1, key.session_id()).unwrap();
    let (tx, rx) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    assert!(
        request
            .prepare_sequence(&flow, None, &mut lifecycle, &tx, &rx)
            .is_err()
    );
    assert_unprepared(&arena);
}

#[test]
fn actual_reset_rejects_stale_lifecycle_before_new_matched_preparation() {
    let (flow, arena) = replay_owner_pair_for_test();
    let other = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let (tx, rx) = arena.directional_owners_for_test();
    let (other_tx, other_rx) = other.directional_owners_for_test();
    let mut current = IcmpSequenceTxLifecycleV1::new();
    let mut current_rx = IcmpSequenceRxLifecycleV1::new();
    let mut other_lifecycle = IcmpSequenceTxLifecycleV1::new();
    let mut other_receive = IcmpSequenceRxLifecycleV1::new();
    let transition = flow.reserve_client_flow();
    execute_sequence_pair_reset_v1(
        &transition,
        SequenceResetDirectionV1::new(&tx, &rx, &mut current, &mut current_rx),
        None,
        SequenceResetDirectionV1::new(
            &other_tx,
            &other_rx,
            &mut other_lifecycle,
            &mut other_receive,
        ),
    )
    .unwrap();
    transition.cancel_unpublished().unwrap();
    assert_eq!(tx.tx.generation.load(Ordering::Acquire), 2);
    let request = observed_request(&flow);
    let mut stale = IcmpSequenceTxLifecycleV1::new();
    assert!(
        request
            .prepare_sequence(&flow, None, &mut stale, &tx, &rx)
            .is_err()
    );
    assert_unprepared(&arena);
}

#[test]
fn prepared_matched_request_retry_preserves_its_original_authority() {
    let (flow, arena) = replay_owner_pair_for_test();
    let request = observed_request(&flow);
    let key = request.session_key;
    let (tx, rx) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    let request = request
        .prepare_sequence(&flow, None, &mut lifecycle, &tx, &rx)
        .unwrap()
        .cancel_for_retry();
    assert_eq!(request.session_key, key);
    let request = request
        .prepare_sequence(&flow, None, &mut lifecycle, &tx, &rx)
        .unwrap()
        .cancel_for_retry();
    request.rollback(&flow).unwrap();
}

#[test]
#[doc = "pkthere-allocation-supplement|prepared-matched-request-test-drop-v1"]
fn abandoned_prepared_matched_request_retains_unpublished_window() {
    let (flow, arena) = replay_owner_pair_for_test();
    let request = observed_request(&flow);
    let key = request.session_key;
    let (tx, rx) = arena.directional_owners_for_test();
    let mut lifecycle = IcmpSequenceTxLifecycleV1::new();
    let prepared = request
        .prepare_sequence(&flow, None, &mut lifecycle, &tx, &rx)
        .unwrap();
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(prepared)));
    assert_eq!((allocations, frees), (0, 0));
    let retained = tx
        .tx
        .transmit_windows
        .iter()
        .find(|window| window.session_id() == Some(key.session_id()))
        .unwrap();
    assert!(!retained.is_published());
    // This test observes retention; cfg(test) does not execute the production
    // emergency latch and therefore gives no notification/deadline credit.
}

impl WorkerIcmpSequenceCapabilityV1 {
    pub(crate) fn assert_installed_pair_for_test(&self, transmit: SessionId, receive: SessionId) {
        assert!(
            self.tx
                .transmit_windows
                .iter()
                .any(|window| { window.session_id() == Some(transmit) && window.is_published() })
        );
        assert_eq!(
            self.rx.active_session.load(Ordering::Acquire),
            receive.get()
        );
    }
}

fn ready_core(flow: &FlowRuntimeStateV1) -> SequenceControlCoreV1 {
    SequenceControlCoreV1::from_workspace(
        SequenceControlWorkspaceDimensionV1::for_test(2, 1),
        vec![
            IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow),
            IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow),
        ],
        vec![[0, 1]],
    )
    .unwrap()
}

fn actual_pending_ready(
    flow: &FlowRuntimeStateV1,
    core: &mut SequenceControlCoreV1,
) -> PendingReadySessionAckV1 {
    activate_upstream_session(flow, 17);
    let manager = unused_manager("127.0.0.1:43212".parse().unwrap());
    let cfg = test_config(Default);
    let TxPoolMaintenanceAttemptV1::Completed(installation) = core
        .reserve_tx_maintenance(0, flow, &manager, &cfg)
        .unwrap()
        .execute()
        .unwrap()
    else {
        panic!("actual ready preparation was not completed");
    };
    assert!(matches!(
        installation.install().unwrap(),
        super::TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: 1,
            ..
        }
    ));
    // This transaction sampled the production clock during preparation. Do
    // not execute its control with a scripted clock captured before setup:
    // preemption during setup can exceed an entire retry interval.
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(flow, Instant::now(), 0);
    transport
        .advance(pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::retry_backoff())
        .unwrap();
    let ScriptedControlAttemptV1::Sent(exchange) = transport.execute_due(flow).unwrap() else {
        panic!("actual ready control was not sent");
    };
    let TxHandshakeAckExecutionV1::Observed(observed) = exchange
        .into_owned_peer_response()
        .unwrap()
        .execute_handshake_ack(flow)
    else {
        panic!("actual ready ACK was not observed");
    };
    let TxHandshakeAckPublicationV1::ReserveReady(receipt) = observed.into_publication() else {
        panic!("actual ready ACK did not retain its pending cause");
    };
    receipt
}

fn ready_count(flow: &FlowRuntimeStateV1) -> usize {
    let pool = crate::runtime_support::lock_authority_or_shutdown(
        &flow.session_pool_tx,
        "ready receipt test",
    );
    let count = pool.pool.upstream_ready_sessions.len();
    pool.terminal_release();
    count
}

fn active_control_count(core: &SequenceControlCoreV1) -> usize {
    core.tx_arenas[1]
        .tx
        .transmit_windows
        .iter()
        .filter(|window| window.status() == Active && window.session_id().is_some())
        .count()
}

#[test]
#[doc = "pkthere-allocation-supplement|pending-ready-receipt-publication-finality-v1"]
fn actual_pending_ready_receipt_retires_before_usable_publication_without_allocation() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let mut core = ready_core(&flow);
    let receipt = actual_pending_ready(&flow, &mut core);
    assert_eq!((ready_count(&flow), active_control_count(&core)), (0, 1));
    let bound = core.bind_pending_ready_ack(0, receipt, flow.reserve_client_flow());
    let (result, allocations) = count_allocations(|| bound.execute());
    result.unwrap();
    assert_eq!(allocations, 0);
    assert_eq!((ready_count(&flow), active_control_count(&core)), (1, 0));
    flow.try_reserve_client_flow()
        .unwrap()
        .cancel_unpublished()
        .unwrap();
}

fn stale_pending_key<const WEAK: bool>() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let mut core = ready_core(&flow);
    let mut receipt = actual_pending_ready(&flow, &mut core);
    let key = receipt.session_key;
    // Private-domain fault injection preserves numerical identity and the
    // actual pending pool/window. Only the receipt's full ordinal is stale.
    receipt.session_key =
        SessionKey::new(key.pool_generation(), key.ordinal() + 1, key.session_id()).unwrap();
    let bound = core.bind_pending_ready_ack(0, receipt, flow.reserve_client_flow());
    let (result, allocations) = count_allocations(|| {
        if WEAK {
            bound.execute_without_full_key_for_test()
        } else {
            bound.execute()
        }
    });
    assert_eq!(allocations, 0);
    assert_eq!(result.is_ok(), WEAK);
    flow.try_reserve_client_flow()
        .expect("rejected receipt released actual flow writer")
        .cancel_unpublished()
        .unwrap();
    assert_eq!(active_control_count(&core), usize::from(!WEAK));
    assert_eq!(
        ready_count(&flow),
        0,
        "stale ready ACK published another pending full key"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|stale-ready-receipt-cancellation-v1"]
fn stale_pending_ready_receipt_cancels_without_retiring_or_publishing() {
    stale_pending_key::<false>();
}

#[test]
#[should_panic(expected = "stale ready ACK published another pending full key")]
#[doc = "pkthere-allocation-supplement|weakened-ready-receipt-full-key-control-v1"]
fn weakened_ready_receipt_without_full_key_check_publishes_other_pending_key() {
    stale_pending_key::<true>();
}

#[test]
fn foreign_ready_core_rejection_releases_original_flow_writer() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let other = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let mut core = ready_core(&flow);
    let mut foreign = ready_core(&other);
    let receipt = actual_pending_ready(&flow, &mut core);
    assert!(
        foreign
            .bind_pending_ready_ack(0, receipt, flow.reserve_client_flow())
            .execute()
            .is_err()
    );
    flow.try_reserve_client_flow()
        .unwrap()
        .cancel_unpublished()
        .unwrap();
    assert_eq!(
        (
            ready_count(&flow),
            active_control_count(&core),
            active_control_count(&foreign)
        ),
        (0, 1, 0)
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-ready-ack-publication|drop"]
fn abandoned_ready_publication_retains_writer_and_pending_candidate() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let mut core = ready_core(&flow);
    let receipt = actual_pending_ready(&flow, &mut core);
    let bound: BoundReadyAckPublicationV1<'_, '_> =
        core.bind_pending_ready_ack(0, receipt, flow.reserve_client_flow());
    let (((), frees), allocations) = count_allocations(|| count_deallocations(|| drop(bound)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert!(flow.try_reserve_client_flow().is_err());
    assert_eq!((ready_count(&flow), active_control_count(&core)), (0, 1));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-staged-worker-sequence-set|drop"]
fn abandoned_worker_sequence_set_retains_both_directional_capabilities() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let core = ready_core(&flow);
    let [client, upstream] = core.worker_capability_pair(0).unwrap();
    let incoming = WorkerSequenceCapabilitySetV1::new(core.worker_capabilities().unwrap());
    let client_refs = client.physical_owner_strong_count_for_test();
    let upstream_refs = upstream.physical_owner_strong_count_for_test();
    let ((), allocations) = count_allocations(|| drop(incoming));
    assert_eq!(allocations, 0);
    assert_eq!(client.physical_owner_strong_count_for_test(), client_refs);
    assert_eq!(
        upstream.physical_owner_strong_count_for_test(),
        upstream_refs
    );
    client.retire_control_plane();
    upstream.retire_control_plane();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-client-flow-transaction|drop"]
fn abandoned_client_flow_reservation_excludes_a_successor_without_allocating() {
    let flow = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1);
    let writer: ClientFlowTransactionV1<'_> = flow.reserve_client_flow();
    let ((), allocations) = count_allocations(|| drop(writer));
    assert_eq!(allocations, 0);
    assert!(flow.try_reserve_client_flow().is_err());
}

#[test]
#[doc = "pkthere-allocation-supplement|shutdown-owned-diagnostic-snapshot-v1"]
fn graceful_shutdown_preserves_ready_diagnostics_but_denies_forwarding() {
    // Registering the real process controller is irreversible. Isolate this
    // test from parallel libtest workers, and require the child assertion.
    const CHILD: &str = "PKTHERE_TERMINAL_RESERVE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let thread = std::thread::current();
        let selector = thread.name().unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", selector, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .lines()
                .any(|line| line == CHILD),
            "{result:?}"
        );
        return;
    }
    let shutdown = ShutdownControllerV1::new(1).unwrap();
    register_shutdown_controller(&shutdown).unwrap();
    let flow = FlowRuntimeStateV1::with_ready_session_target(4);
    let mut core = ready_core(&flow);
    let receipt = actual_pending_ready(&flow, &mut core);
    core.bind_pending_ready_ack(0, receipt, flow.reserve_client_flow())
        .execute()
        .unwrap();
    let manager = unused_manager("127.0.0.1:43212".parse().unwrap());
    let observation = manager.try_snapshot_state().unwrap();
    shutdown.request_graceful();
    assert!(matches!(
        flow.try_topology_read(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Shutdown)
    ));
    assert!(matches!(
        flow.try_watchdog_topology_read(),
        Err(FlowTopologyError::Shutdown)
    ));
    let (owned_snapshot, allocations) =
        crate::allocation_test_support::count_allocations(|| flow.capture_diagnostic_snapshot());
    assert_eq!(allocations, 0);
    let (_, owned_sessions) = owned_snapshot.expect("capture owned shutdown diagnostics");
    assert_eq!(owned_sessions.pool.transmit_ready, 1);
    let snapshot = diagnostic_sessions_for_test(&observation, &flow).unwrap();
    assert_eq!(snapshot.pool.transmit_ready, 1);
    assert_eq!(snapshot.metrics.ready_publications, 1);
    assert!(flow.reserve_accounting_snapshot_is_current(
        snapshot.pool.pool_epoch,
        &snapshot.pool.ready_session_ids
    ));
    eprintln!("{CHILD}");
}

fn install_observed_match(
    flow: &Arc<FlowRuntimeStateV1>,
) -> InstalledMatchedTxActivationV1<'_, 'static> {
    let mut core = ready_core(flow);
    let request = observed_request(flow);
    let prepared = core
        .prepare_matched(flow, Arc::clone(flow), 0, request)
        .unwrap();
    let transition = flow.try_reserve_client_flow_owned().unwrap();
    let installed = prepared
        .bind_manager(transition, &test_config(Default))
        .execute()
        .unwrap();
    core.retire_control_plane();
    installed
}

#[test]
#[doc = "pkthere-allocation-evidence|matched-installed-abandonment-v1|drop"]
fn abandoned_installed_match_retains_unpublished_flow() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    let owner: InstalledMatchedTxActivationV1<'_, 'static> = install_observed_match(&flow);
    let refs = Arc::strong_count(&flow);
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(Arc::strong_count(&flow), refs);
    assert!(flow.try_watchdog_topology_read().is_err());
}

#[test]
#[doc = "pkthere-allocation-evidence|matched-staged-abandonment-v1|drop"]
fn abandoned_staged_match_retains_unpublished_flow() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    let owner: StagedMatchedTxPublicationV1<'static> = install_observed_match(&flow)
        .into_staged_publication()
        .unwrap();
    let refs = Arc::strong_count(&flow);
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(Arc::strong_count(&flow), refs);
    assert!(flow.try_watchdog_topology_read().is_err());
}

#[test]
#[doc = "pkthere-allocation-evidence|matched-pending-abandonment-v1|drop"]
fn abandoned_pending_match_retains_unpublished_flow() {
    let flow = Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(4, 1));
    let owner: PendingMatchedTxPublicationV1<'static> = install_observed_match(&flow)
        .into_staged_publication()
        .unwrap()
        .complete_worker_enqueue();
    let refs = Arc::strong_count(&flow);
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert_eq!(Arc::strong_count(&flow), refs);
    assert!(flow.try_watchdog_topology_read().is_err());
}

#[test]
#[doc = "pkthere-allocation-evidence|bound-ready-installation-abandonment-v1|drop"]
fn abandoned_bound_ready_installation_keeps_writer_and_exhaustion_claim() {
    let flow = FlowRuntimeStateV1::for_single_owner_test();
    let active = SessionId::new(17).unwrap();
    activate_upstream_session(&flow, active.get());
    let arena = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let mut capability = arena.worker_capability();
    let required = allocator_exhaustion_in_for_loom(&arena, &mut capability, active);
    let exhaustion = capability.own_tx_exhaustion_for_control(required).unwrap();
    let mut core = SequenceControlCoreV1::from_workspace(
        SequenceControlWorkspaceDimensionV1::for_test(2, 1),
        vec![
            IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow),
            arena,
        ],
        vec![[0, 1]],
    )
    .unwrap();
    let identity = PreparedTxSessionIdentityV1::prepared_for_test(
        active,
        SessionKey::for_tests_with(SessionId::new(41).unwrap(), 0),
    );
    let request = PreparedBufferedTxRolloverRequestV1::new(
        exhaustion,
        identity,
        ExpectedUpstreamAckDestinationV1::for_test(2002),
        ControlPacketProxyV1::from_received_packet(None, Instant::now()),
    )
    .unwrap();
    let cfg = test_config(Default);
    let bound: BoundReadyTxSequenceInstallationV1<'_, '_, '_> = core
        .bind_ready_sequence_installation(0, request, &flow, flow.reserve_client_flow(), &cfg)
        .unwrap();
    let (((), allocations), frees) = count_deallocations(|| count_allocations(|| drop(bound)));
    assert_eq!(allocations, 0);
    assert_eq!(frees, 0);
    assert!(flow.try_reserve_client_flow().is_err());
    capability.retire_control_plane();
    core.retire_control_plane();
}
