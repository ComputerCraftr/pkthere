#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::authority::AuthorityId::SessionPoolTxV1;
use crate::authority::acquisition_count_for_test;
use crate::diagnostics::PacketTraceId;
use crate::flow_state::tests::ControlTransactionKeyV1;
use crate::flow_state::tests::FlowRuntimeStateV1;
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::flow_state::tests::test_support::pending_client_lock;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::payload::IcmpPayloadMeta;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use crate::worker_support::ScriptedControlAttemptV1::Sent;
use crate::worker_support::ScriptedControlSendHarnessV1;
use loom::sync::Arc;
use loom::thread;
use std::time::{Duration, Instant};

const MODELED_DIRECTIONAL_OWNER_STACK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
enum DirectionalAttemptV1 {
    Applied,
    Stale,
}

#[test]
#[doc = "pkthere-evidence|session-pool-direction-independence|SESSION-POOL-DATA-INDEPENDENCE-001|production-core|loom|net::flow_state::tests::session_pool_direction_loom::production_tx_ack_and_rx_admission_use_independent_blocking_owners"]
fn production_tx_ack_and_rx_admission_use_independent_blocking_owners() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_DIRECTIONAL_OWNER_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 2));
                let observed_at = Instant::now();
                let candidate = pending_client_lock();
                activate_upstream_session(&state, 17);
                let rx_sequences =
                    Arc::new(IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state));
                let tx_state = Arc::clone(&state);
                let tx_thread = thread::Builder::new()
                    .stack_size(MODELED_DIRECTIONAL_OWNER_STACK_BYTES)
                    .spawn(move || run_tx_ack(tx_state, observed_at))
                    .expect("spawn Tx acknowledgement owner");
                let rx_state = Arc::clone(&state);
                let rx_thread = thread::Builder::new()
                    .stack_size(MODELED_DIRECTIONAL_OWNER_STACK_BYTES)
                    .spawn(move || {
                        run_rx_admission(&rx_state, &rx_sequences, candidate, observed_at)
                    })
                    .expect("spawn Rx admission owner");
                let tx = tx_thread.join().unwrap();
                let rx = rx_thread.join().unwrap();
                assert!(matches!(
                    tx,
                    DirectionalAttemptV1::Applied | DirectionalAttemptV1::Stale
                ));
                assert!(matches!(
                    rx,
                    DirectionalAttemptV1::Applied | DirectionalAttemptV1::Stale
                ));
                assert!(
                    matches!(tx, DirectionalAttemptV1::Applied)
                        || matches!(rx, DirectionalAttemptV1::Applied),
                    "at least one exact-epoch directional transaction must commit"
                );
            })
            .expect("spawn directional session-pool composition owner")
            .join()
            .expect("directional session-pool composition owner must complete");
    });
}

#[test]
#[should_panic(expected = "weakened Rx path acquired the Tx lifecycle owner")]
#[doc = "pkthere-evidence|session-pool-direction-shared-owner-weakened|SESSION-POOL-DATA-INDEPENDENCE-001|negative-control|loom|net::flow_state::tests::session_pool_direction_loom::weakened_rx_path_acquires_tx_lifecycle_owner"]
fn weakened_rx_path_acquires_tx_lifecycle_owner() {
    loom::model(|| {
        let acquired = thread::Builder::new()
            .stack_size(MODELED_DIRECTIONAL_OWNER_STACK_BYTES)
            .spawn(|| {
                let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 2);
                let observed_at = Instant::now();
                let candidate = pending_client_lock();
                activate_upstream_session(&state, 17);
                let sequences = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&state);
                let before = acquisition_count_for_test(SessionPoolTxV1);
                let owner = lock_authority_or_shutdown(
                    &state.session_pool_tx,
                    "weakened Rx-to-Tx owner coupling",
                );
                owner.terminal_release();
                let rx_attempt = run_rx_admission(&state, &sequences, candidate, observed_at);
                assert!(matches!(
                    rx_attempt,
                    DirectionalAttemptV1::Applied | DirectionalAttemptV1::Stale
                ));
                acquisition_count_for_test(SessionPoolTxV1) != before
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            !acquired,
            "weakened Rx path acquired the Tx lifecycle owner"
        );
    });
}

fn run_tx_ack(state: Arc<super::FlowRuntimeStateV1>, observed_at: Instant) -> DirectionalAttemptV1 {
    let mut transport = ScriptedControlSendHarnessV1::at(observed_at, 0);
    match state
        .begin_tx_pool_maintenance_for_model(
            2002,
            observed_at,
            observed_at + Duration::from_secs(1),
        )
        .execute(&mut transport)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            return DirectionalAttemptV1::Stale;
        }
        Err(error) => panic!("stage production Tx reserve negotiation: {error}"),
    }
    assert!(
        !state.session_pool_tx.is_claimed_for_test(),
        "Tx maintenance must release its physical lifecycle owner"
    );
    let Sent(exchange) = transport
        .execute_due(&state)
        .expect("complete production Tx control send")
    else {
        panic!("modeled Tx control send did not complete");
    };
    assert!(
        !state.session_pool_tx.is_claimed_for_test(),
        "Tx send completion must release its physical lifecycle owner"
    );
    if matches!(
        exchange
            .observe_peer_response()
            .expect("observe exact Tx response"),
        super::TxHandshakeAckExecutionV1::Observed(_)
    ) {
        DirectionalAttemptV1::Applied
    } else {
        DirectionalAttemptV1::Stale
    }
}

fn run_rx_admission(
    state: &super::FlowRuntimeStateV1,
    sequences: &IcmpSequenceArenaOwnerV1,
    candidate: super::PendingIcmpClientLock,
    observed_at: Instant,
) -> DirectionalAttemptV1 {
    let tx_acquisitions_before = acquisition_count_for_test(SessionPoolTxV1);
    let worker_sequences = sequences.worker_shared();
    let inbound = candidate
        .listener_flow
        .inbound
        .expect("modeled retry candidate inbound tuple");
    let control = candidate
        .full_observed_control()
        .expect("modeled retry candidate control");
    let icmp = IcmpPayloadMeta::new_control(inbound.src.id(), inbound.dst.id(), 8, control);
    let guard = super::publish_control_observation_fixture_v1(
        state,
        1,
        true,
        observed_at,
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            true,
            Some(candidate.flow_key),
            icmp,
        )),
    )
    .expect("publish retry Rx observation")
    .expect("retry Rx candidate requires an observation");
    assert_rx_has_not_acquired_tx(tx_acquisitions_before, "observation publication");
    let observation = guard
        .into_rx_candidate(candidate)
        .expect("bind exact retry Rx candidate");
    assert_rx_has_not_acquired_tx(tx_acquisitions_before, "observation binding");
    let owned = observation
        .into_owned(
            candidate,
            PacketTraceId {
                worker_id: 1,
                c2u: true,
                packet_id: 3,
            },
        )
        .expect("own exact retry Rx candidate");
    assert_rx_has_not_acquired_tx(tx_acquisitions_before, "observation ownership");
    let outcome = match owned
        .execute_control_plane(state, &worker_sequences)
        .map_err(|_| super::PendingIcmpClientLockMismatch)
    {
        Ok(outcome) => {
            assert_rx_has_not_acquired_tx(tx_acquisitions_before, "Rx admission");
            let completion = outcome
                .reply_owner
                .complete_control_plane(
                    state,
                    &worker_sequences,
                    ScriptedCandidateAckSendHarnessV1::drop_send().execute(),
                )
                .expect("complete modeled Rx ACK ownership");
            assert!(matches!(
                completion,
                super::RxCandidateCompletionV1::Complete
            ));
            assert_rx_has_not_acquired_tx(tx_acquisitions_before, "Rx ACK completion");
            DirectionalAttemptV1::Applied
        }
        Err(_) => DirectionalAttemptV1::Stale,
    };
    assert_rx_has_not_acquired_tx(tx_acquisitions_before, "Rx transaction terminal");
    outcome
}

fn assert_rx_has_not_acquired_tx(before: u64, stage: &str) {
    assert_eq!(
        crate::authority::acquisition_count_for_test(
            crate::authority::AuthorityId::SessionPoolTxV1,
        ),
        before,
        "Rx admission acquired the Tx lifecycle owner during {stage}"
    );
}
