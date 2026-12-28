#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{ControlTransactionKeyV1, FlowRuntimeStateV1, publish_control_observation_fixture_v1};
use crate::flow_state::tests::observations::TxControlObservationV1;
use crate::net::framing_shim::{IcmpTunnelControl, SessionActivated, SessionId, SessionKey};
use crate::net::payload::IcmpPayloadMeta;
use std::time::Instant;

// Loom's generator backend interprets this builder value in machine words.
// The complete flow owner is deeper than the default modeled stack, while
// remaining well below the generator's platform stack ceiling.
const MODELED_OBSERVATION_STACK_WORDS: usize = 512 * 1024;

fn modeled_observation_actor(action: impl FnOnce() + Send + 'static) {
    loom::thread::Builder::new()
        .stack_size(MODELED_OBSERVATION_STACK_WORDS)
        .spawn(action)
        .expect("spawn observation transaction actor")
        .join()
        .expect("observation transaction actor");
}

fn observed_control() -> (IcmpTunnelControl, IcmpPayloadMeta) {
    let session = SessionId::new(71).expect("modeled session");
    let key = SessionKey::with_fresh_generation(session).expect("modeled key");
    let control = IcmpTunnelControl::SessionActivated(SessionActivated::new(key, 9));
    (
        control,
        IcmpPayloadMeta::new_control(2002, 2002, 9, control),
    )
}

fn tx_observation<'a>(
    state: &'a FlowRuntimeStateV1,
    epoch: u64,
    icmp: IcmpPayloadMeta,
) -> TxControlObservationV1<'a> {
    publish_control_observation_fixture_v1(
        state,
        0,
        false,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(epoch, false, None, icmp)),
    )
    .unwrap()
    .unwrap()
    .into_tx_control()
    .unwrap()
}

#[test]
#[doc = "pkthere-evidence|session-pool-tx-observation-binding|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::control_observation_transaction_loom::production_tx_observation_binds_exact_identity_time_and_flow_epoch"]
fn production_tx_observation_binds_exact_identity_time_and_flow_epoch() {
    loom::model(|| {
        modeled_observation_actor(|| {
            let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
            let epoch = state.flow_epoch();
            let (_, icmp) = observed_control();
            let observed_at = Instant::now();
            let guard = publish_control_observation_fixture_v1(
                &state,
                0,
                false,
                observed_at,
                Some(ControlTransactionKeyV1::new(epoch, false, None, icmp)),
            )
            .unwrap()
            .expect("exact upstream observation");
            let observation = guard.into_tx_control().expect("Tx observation");
            let verified = state
                .validate_tx_control_observation(epoch, observation, icmp)
                .unwrap();
            assert_eq!(verified.observed_at(), observed_at);
            assert_eq!(verified.icmp(), icmp);
            verified
                .release_unhandled()
                .expect("release verified observation");
        });
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-tx-observation-stale|SESSION-POOL-TX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::control_observation_transaction_loom::production_tx_observation_rejects_stale_epoch_and_wrong_transaction"]
fn production_tx_observation_rejects_stale_epoch_and_wrong_transaction() {
    loom::model(|| {
        modeled_observation_actor(|| {
            let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
            let epoch = state.flow_epoch();
            let (control, icmp) = observed_control();
            assert!(
                state
                    .validate_tx_control_observation(
                        epoch + 1,
                        tx_observation(&state, epoch, icmp),
                        icmp,
                    )
                    .is_err()
            );
            assert_eq!(state.control_observation_count_for_tests(), 1);
            let wrong_state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
            let wrong_epoch = wrong_state.flow_epoch();
            let wrong = IcmpPayloadMeta::new_control(2002, 2002, 10, control);
            assert!(
                wrong_state
                    .validate_tx_control_observation(
                        wrong_epoch,
                        tx_observation(&wrong_state, wrong_epoch, icmp),
                        wrong,
                    )
                    .is_err()
            );
            assert_eq!(wrong_state.control_observation_count_for_tests(), 1);
        });
    });
}
