use super::{SessionKey, TxPoolMaintenanceAttemptV1, stage_reserve_candidate_for_test};
use crate::cli::IcmpReplyIdRequest::Default;
use crate::control_plane::IcmpSequenceControlOwnersV1;
use crate::control_plane::TxPoolMaintenanceInstallationOutcomeV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::handshake::BoundHandshakeControlSendCoreV1;
use crate::flow_state::handshake::BoundReplyIdControlSequenceRecordV1;
use crate::flow_state::handshake::HandshakeControlSequenceAttemptV1;
use crate::flow_state::handshake::lease_due_handshake_control;
use crate::flow_state::handshake::record_handshake_control_sequence;
use crate::flow_state::runtime::handshake_control_send::ModeledControlSocketBackendV1;
use crate::flow_state::session_authority::SessionPoolTxLifecycleV1;
use crate::flow_state::test_support::activate_upstream_session;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::ReserveControlSendPreparationV1::Installed;
use crate::net::sock_mgr::SocketManager;
use crate::worker_support::admission_test_support::test_config;
use crate::worker_support::test_support::unused_manager;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

fn manager() -> SocketManager {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind Tx-maintenance peer")
        .local_addr()
        .expect("Tx-maintenance peer address");
    unused_manager(peer)
}

fn sequence_owners() -> IcmpSequenceControlOwnersV1 {
    IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new(),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("Tx-maintenance sequence owners")
}

fn install_staged_reserve_window_for_test(
    state: &FlowRuntimeStateV1,
    session: SessionKey,
    lifecycle: &mut IcmpSequenceTxLifecycleV1,
    arena: &IcmpSequenceTxArenaOwnerV1,
) {
    let Installed(evidence) = lifecycle
        .bind_reserve_control_send_preparation(arena, session.session_id())
        .prepare()
    else {
        panic!("test reserve physical sequence window was unavailable");
    };
    state
        .install_reserve_sequence_window(evidence)
        .expect("production sequence evidence matches the staged reserve candidate");
}

#[test]
#[doc = "pkthere-evidence|reserve-expiry-physical-window-finality|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::session_authority::tx_maintenance_tests::expired_send_poll_preserves_candidate_until_bound_arena_retirement"]
fn expired_send_poll_preserves_candidate_until_bound_arena_retirement() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    activate_upstream_session(&state, 17);
    let manager = manager();
    let cfg = test_config(Default);
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![
            IcmpSequenceArenaOwnerV1::new_prepared(1, 1),
            IcmpSequenceArenaOwnerV1::new_prepared(1, 1),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("single physical reserve window");
    for _ in 0..8 {
        let TxPoolMaintenanceAttemptV1::Completed(installation) = sequences
            .reserve_tx_maintenance(0, &state, &manager, &cfg)
            .expect("bind exact reserve arena")
            .execute()
            .expect("execute reserve maintenance")
        else {
            panic!("uncontended reserve maintenance cannot defer");
        };
        assert!(matches!(
            installation.install().expect("install successor window"),
            TxPoolMaintenanceInstallationOutcomeV1::Installed {
                candidate_added: 1,
                ..
            }
        ));
        let mut owner = state
            .session_pool_tx
            .try_lock()
            .expect("expire exact candidate");
        let candidate = owner
            .pool
            .upstream_reserve_handshake
            .as_mut()
            .expect("live candidate");
        candidate.publication_deadline = Instant::now() - Duration::from_millis(1);
        let expired = candidate.candidate.session_key;
        owner.terminal_release();
        assert!(
            lease_due_handshake_control(&state.session_pool_tx, Instant::now())
                .expect("expired control send is unavailable")
                .is_none()
        );
        let owner = state
            .session_pool_tx
            .try_lock()
            .expect("inspect retained expiry");
        assert_eq!(
            owner
                .pool
                .upstream_reserve_handshake
                .as_ref()
                .expect("send polling cannot detach physical retirement")
                .candidate
                .session_key,
            expired
        );
        owner.terminal_release();
    }
}

#[test]
#[doc = "pkthere-evidence|tx-maintenance-prebound-sequence-owner-native|LIFECYCLE-API-SURFACE-001|production-core|native|net::flow_state::session_authority::tx_maintenance_tests::tx_maintenance_retains_due_work_during_real_owner_contention"]
fn tx_maintenance_retains_due_work_during_real_owner_contention() {
    let state = std::sync::Arc::new(FlowRuntimeStateV1::with_ready_session_target(2));
    activate_upstream_session(&state, 17);
    let cfg = test_config(Default);
    let manager = manager();
    let (claimed_tx, claimed_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let owner_state = std::sync::Arc::clone(&state);
    let owner = std::thread::spawn(move || {
        let owner = owner_state
            .session_pool_tx
            .try_lock()
            .expect("claim the real Tx lifecycle owner");
        claimed_tx.send(()).expect("publish owner claim");
        release_rx.recv().expect("receive owner release");
        owner.terminal_release();
    });
    claimed_rx.recv().expect("observe owner claim");

    let mut sequences = sequence_owners();

    assert!(matches!(
        sequences
            .reserve_tx_maintenance(0, &state, &manager, &cfg)
            .expect("bound maintenance execution")
            .execute()
            .expect("classify real owner contention"),
        TxPoolMaintenanceAttemptV1::Contended
    ));

    release_tx.send(()).expect("release real Tx owner");
    owner.join().expect("Tx owner thread");
    let TxPoolMaintenanceAttemptV1::Completed(installation) = sequences
        .reserve_tx_maintenance(0, &state, &manager, &cfg)
        .expect("bound maintenance execution")
        .execute()
        .expect("retry retained maintenance")
    else {
        panic!("released maintenance owner remained contended");
    };
    let _installed = installation
        .install()
        .expect("install exact sequence owners");
}

#[test]
fn tx_maintenance_defers_when_control_send_storage_is_temporarily_owned() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    activate_upstream_session(&state, 17);
    let cfg = test_config(Default);
    let manager = manager();
    let retained = {
        let mut owner = state
            .session_pool_tx
            .try_lock()
            .expect("claim the Tx lifecycle owner");
        let retained = std::mem::take(&mut owner.pool.control_send_pool);
        owner.terminal_release();
        retained
    };

    let mut sequences = sequence_owners();

    let TxPoolMaintenanceAttemptV1::Completed(installation) = sequences
        .reserve_tx_maintenance(0, &state, &manager, &cfg)
        .expect("bound maintenance execution")
        .execute()
        .expect("temporary storage ownership defers maintenance")
    else {
        panic!("storage-deferral maintenance unexpectedly contended");
    };
    let _installed = installation
        .install()
        .expect("install exact sequence owners");

    let mut owner = state
        .session_pool_tx
        .try_lock()
        .expect("reclaim the Tx lifecycle owner");
    owner.pool.control_send_pool.extend(retained);
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|reserve-sequence-window-gate-native|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|net::flow_state::session_authority::tx_maintenance_tests::reserve_candidate_cannot_lease_before_exact_sequence_window_installation"]
fn reserve_candidate_cannot_lease_before_exact_sequence_window_installation() {
    let state = FlowRuntimeStateV1::with_ready_session_target(2);
    activate_upstream_session(&state, 17);
    let cfg = test_config(Default);
    let manager = manager();
    let mut sequences = sequence_owners();
    let now = Instant::now();

    let TxPoolMaintenanceAttemptV1::Completed(installation) = sequences
        .reserve_tx_maintenance(0, &state, &manager, &cfg)
        .expect("bind reserve maintenance")
        .execute()
        .expect("stage reserve candidate")
    else {
        panic!("fresh reserve maintenance unexpectedly contended");
    };
    assert!(
        super::super::handshake::lease_due_handshake_control(&state.session_pool_tx, now)
            .expect("inspect pending candidate")
            .is_none(),
        "a logically staged candidate without sequence evidence must be unsendable"
    );
    assert!(matches!(
        installation.install().expect("install sequence window"),
        crate::control_plane::TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: 1,
            packet_retired: false,
        }
    ));
    assert!(
        super::super::handshake::lease_due_handshake_control(
            &state.session_pool_tx,
            Instant::now(),
        )
        .expect("lease installed candidate")
        .is_some(),
        "only exact installed-window evidence may make the candidate sendable"
    );
}

#[test]
#[doc = "pkthere-evidence|session-pool-unique-reserve-candidate-native|SESSION-POOL-TX-LIFECYCLE-001|production-core|native|net::flow_state::session_authority::tx_maintenance_tests::reserve_candidate_permit_excludes_a_second_live_candidate_until_terminal_return"]
fn reserve_candidate_permit_excludes_a_second_live_candidate_until_terminal_return() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let first_key = SessionKey::fresh_initial().expect("first candidate key");
    let second_key = SessionKey::fresh_initial().expect("second candidate key");
    let first_control = owner
        .pool
        .take_control_send(now, deadline)
        .expect("first control owner");
    let second_control = owner
        .pool
        .take_control_send(now, deadline)
        .expect("second control owner");

    assert!(
        stage_reserve_candidate_for_test(&mut owner.pool, 2002, first_key, now, first_control)
            .is_ok()
    );
    let second_control =
        stage_reserve_candidate_for_test(&mut owner.pool, 2002, second_key, now, second_control)
            .expect_err("a second live reserve candidate has no permit");
    assert!(owner.pool.upstream_reserve_handshake.is_some());
    let first_epoch = owner
        .pool
        .upstream_reserve_handshake
        .as_ref()
        .expect("first in-flight owner")
        .permit_epoch_for_test();

    owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("terminal path owns the first permit")
        .retire()
        .terminal_discard();
    assert!(
        stage_reserve_candidate_for_test(&mut owner.pool, 2002, second_key, now, second_control,)
            .is_ok(),
        "the returned permit admits exactly one successor"
    );
    assert!(owner.pool.upstream_reserve_handshake.is_some());
    let second_epoch = owner
        .pool
        .upstream_reserve_handshake
        .as_ref()
        .expect("successor in-flight owner")
        .permit_epoch_for_test();
    assert_eq!(second_epoch, first_epoch + 1);
}

#[test]
fn invalidated_in_flight_reserve_storage_is_rearmed_without_stale_completion_aba() {
    let state = FlowRuntimeStateV1::with_ready_session_target(1);
    let (sequence_arena, _sequence_rx_arena) = IcmpSequenceArenaOwnerV1::new().into_directional();
    let mut sequence_lifecycle = IcmpSequenceTxLifecycleV1::new();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(3);
    let candidate_key = SessionKey::fresh_initial().expect("candidate key");
    {
        let mut owner = state
            .session_pool_tx
            .try_lock()
            .expect("claim Tx owner for candidate staging");
        let control = owner
            .pool
            .take_control_send(now, deadline)
            .expect("claim control-send storage");
        assert!(
            stage_reserve_candidate_for_test(&mut owner.pool, 2002, candidate_key, now, control,)
                .is_ok(),
            "stage unique reserve candidate"
        );
        owner.terminal_release();
    }
    install_staged_reserve_window_for_test(
        &state,
        candidate_key,
        &mut sequence_lifecycle,
        &sequence_arena,
    );
    let lease = lease_due_handshake_control(&state.session_pool_tx, now)
        .expect("lease candidate control")
        .expect("candidate control is due");
    let lease = ReplyIdControlCompletionAuthorityV1::mint(&state).bind_unsequenced(lease);
    let sequenced =
        match record_handshake_control_sequence(lease, 17).expect("record candidate sequence") {
            HandshakeControlSequenceAttemptV1::Resolved(
                BoundReplyIdControlSequenceRecordV1::Recorded(sequenced),
            ) => sequenced,
            _ => panic!("candidate sequence did not acquire its physical control cell"),
        }
        .into_parts()
        .1;

    let successor_key = SessionKey::fresh_initial().expect("successor key");
    {
        let mut owner = state
            .session_pool_tx
            .try_lock()
            .expect("claim Tx owner for invalidation");
        let invalidated = owner.invalidate_control_leases();
        owner
            .pool
            .retire_controls_after_lease_invalidation(&invalidated);
        let control = owner
            .pool
            .take_control_send(now, deadline)
            .expect("invalidated physical storage is immediately reusable");
        assert!(
            stage_reserve_candidate_for_test(&mut owner.pool, 2002, successor_key, now, control,)
                .is_ok(),
            "stage unique successor candidate"
        );
        owner.terminal_release();
    }
    install_staged_reserve_window_for_test(
        &state,
        successor_key,
        &mut sequence_lifecycle,
        &sequence_arena,
    );

    let mut producer = ModeledControlSocketBackendV1::pass();
    let transaction = producer.execute_lease(sequenced, now);
    let mut owner = state
        .session_pool_tx
        .try_lock()
        .expect("bind stale completion to exact Tx owner");
    let terminalized = BoundHandshakeControlSendCoreV1::bind_for_model(&mut owner, transaction)
        .terminalize()
        .expect("stale completion is classified by lease epoch");
    owner.terminal_release();
    let (completion, _terminal) = terminalized.into_parts();
    assert_eq!(
        completion,
        super::super::ReplyIdControlSendCompletion::ResetWon
    );
    let owner = state
        .session_pool_tx
        .try_lock()
        .expect("inspect successor transaction");
    let successor_retained = owner
        .pool
        .upstream_reserve_handshake
        .as_ref()
        .map(|owner| &owner.candidate)
        .filter(|candidate| candidate.session_key == successor_key)
        .map(|candidate| !candidate.control.in_flight())
        .expect("successor retained exact storage ownership");
    owner.terminal_release();
    assert!(successor_retained);
}
