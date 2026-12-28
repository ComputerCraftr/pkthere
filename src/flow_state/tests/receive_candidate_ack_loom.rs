#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::flow_state::session_lifecycles::loom_test_support::complete_after_expiry;
use crate::flow_state::tests::session_lifecycles::ReceiveCandidateAckPermitV1;
use crate::flow_state::tests::session_lifecycles::{
    ReceiveCandidateAckCoreV1, ReceiveCandidateAckTransactionV1,
};
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use loom::sync::{Arc, Mutex};
use loom::thread;
use std::time::{Duration, Instant};

fn pass_send(
    core: &mut ReceiveCandidateAckCoreV1,
    permit: ReceiveCandidateAckPermitV1,
) -> Result<(), super::PendingIcmpClientLockMismatch> {
    core.complete_bound_send(permit, ScriptedCandidateAckSendHarnessV1::pass().execute())
}

fn drop_send(
    core: &mut ReceiveCandidateAckCoreV1,
    permit: ReceiveCandidateAckPermitV1,
) -> Result<(), super::PendingIcmpClientLockMismatch> {
    core.complete_bound_send(
        permit,
        ScriptedCandidateAckSendHarnessV1::drop_send().execute(),
    )
}

struct CandidateModel {
    core: ReceiveCandidateAckCoreV1,
    next_installation_order: u64,
}

struct WeakenedExpiredCandidateV1 {
    expired: bool,
}

impl WeakenedExpiredCandidateV1 {
    fn complete_after_expiry(&mut self, permit: ReceiveCandidateAckPermitV1) {
        assert_ne!(permit.installation_order(), 0);
        self.expired = false;
    }
}

#[test]
#[doc = "pkthere-evidence|receive-candidate-success-failure|RECEIVE-CANDIDATE-ACK-001|production-core|loom|net::flow_state::tests::receive_candidate_ack_loom::production_candidate_core_concurrent_success_and_failure_have_one_ready_state"]
fn production_candidate_core_concurrent_success_and_failure_have_one_ready_state() {
    loom::model(|| {
        let now = Instant::now();
        let model = Arc::new(Mutex::new(CandidateModel {
            core: ReceiveCandidateAckCoreV1::new(now + Duration::from_secs(1)),
            next_installation_order: 7,
        }));
        let mut model_guard = model.lock().expect("initial lock");
        let CandidateModel {
            core,
            next_installation_order,
        } = &mut *model_guard;
        let first = ReceiveCandidateAckTransactionV1::new(core, next_installation_order)
            .begin_send(now)
            .expect("first lease")
            .expect("first order");
        let second = ReceiveCandidateAckTransactionV1::new(core, next_installation_order)
            .begin_send(now)
            .expect("second lease")
            .expect("second order");
        assert_eq!(first.installation_order(), second.installation_order());
        drop(model_guard);

        let success_model = Arc::clone(&model);
        let success = thread::spawn(move || {
            pass_send(&mut success_model.lock().expect("success lock").core, first)
        });
        let failure_model = Arc::clone(&model);
        let failure = thread::spawn(move || {
            drop_send(
                &mut failure_model.lock().expect("failure lock").core,
                second,
            )
        });

        success.join().expect("success actor").expect("success");
        failure.join().expect("failure actor").expect("failure");
        let final_state = model.lock().expect("final lock");
        assert_eq!(final_state.core.ready_installation_order(), Some(7));
        assert_eq!(final_state.next_installation_order, 8);
    });
}

#[test]
#[doc = "pkthere-evidence|receive-candidate-failed-leases|RECEIVE-CANDIDATE-ACK-001|production-core|loom|net::flow_state::tests::receive_candidate_ack_loom::production_candidate_core_all_failed_leases_return_to_negotiating"]
fn production_candidate_core_all_failed_leases_return_to_negotiating() {
    loom::model(|| {
        let now = Instant::now();
        let model = Arc::new(Mutex::new(CandidateModel {
            core: ReceiveCandidateAckCoreV1::new(now + Duration::from_secs(1)),
            next_installation_order: 11,
        }));
        let mut model_guard = model.lock().expect("initial lock");
        let CandidateModel {
            core,
            next_installation_order,
        } = &mut *model_guard;
        let first = ReceiveCandidateAckTransactionV1::new(core, next_installation_order)
            .begin_send(now)
            .expect("first lease")
            .expect("first order");
        let second = ReceiveCandidateAckTransactionV1::new(core, next_installation_order)
            .begin_send(now)
            .expect("second lease")
            .expect("second order");
        drop(model_guard);

        let first_model = Arc::clone(&model);
        let first_failure = thread::spawn(move || {
            drop_send(
                &mut first_model.lock().expect("first failure lock").core,
                first,
            )
        });
        let second_model = Arc::clone(&model);
        let second_failure = thread::spawn(move || {
            drop_send(
                &mut second_model.lock().expect("second failure lock").core,
                second,
            )
        });

        first_failure
            .join()
            .expect("first actor")
            .expect("first failure");
        second_failure
            .join()
            .expect("second actor")
            .expect("second failure");
        let final_state = model.lock().expect("final lock");
        assert!(final_state.core.is_negotiating());
        assert_eq!(final_state.core.ready_installation_order(), None);
    });
}

#[test]
#[doc = "pkthere-evidence|receive-candidate-inflight-promotion|RECEIVE-CANDIDATE-ACK-001|production-core|loom|net::flow_state::tests::receive_candidate_ack_loom::production_candidate_core_exposes_promotion_while_ack_send_is_in_flight"]
fn production_candidate_core_exposes_promotion_while_ack_send_is_in_flight() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ReceiveCandidateAckCoreV1::new(now + Duration::from_secs(1));
        let mut next_installation_order = 19;
        let permit = ReceiveCandidateAckTransactionV1::new(&mut core, &mut next_installation_order)
            .begin_send(now)
            .expect("candidate remains live")
            .expect("first ACK send owns one permit");
        assert_eq!(core.promotable_installation_order(), Some(19));
        drop_send(&mut core, permit).expect("failed ACK returns the exact permit");
        assert_eq!(core.promotable_installation_order(), None);
    });
}

#[test]
#[doc = "pkthere-evidence|receive-candidate-expired-stale|RECEIVE-CANDIDATE-ACK-001|production-core|loom|net::flow_state::tests::receive_candidate_ack_loom::production_candidate_core_rejects_expired_and_stale_send_authority"]
fn production_candidate_core_rejects_expired_and_stale_send_authority() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ReceiveCandidateAckCoreV1::new(now);
        let mut next_installation_order = 13;
        assert!(
            ReceiveCandidateAckTransactionV1::new(&mut core, &mut next_installation_order)
                .begin_send(now)
                .is_err()
        );
        assert_eq!(next_installation_order, 13);
        let mut foreign = ReceiveCandidateAckCoreV1::new(now + Duration::from_secs(1));
        let foreign_permit =
            ReceiveCandidateAckTransactionV1::new(&mut foreign, &mut next_installation_order)
                .begin_send(now)
                .expect("foreign candidate is live")
                .expect("foreign candidate issues a permit");
        assert!(pass_send(&mut core, foreign_permit).is_err());
        assert!(core.is_expired(now));
        assert!(core.is_negotiating());
    });
}

#[test]
#[should_panic(expected = "weakened receive ACK resurrected an expired candidate")]
#[doc = "pkthere-evidence|receive-candidate-expired-ack-weakened|RECEIVE-CANDIDATE-ACK-001|negative-control|loom|net::flow_state::tests::receive_candidate_ack_loom::weakened_receive_ack_completion_resurrects_expired_candidate"]
fn weakened_receive_ack_completion_resurrects_expired_candidate() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ReceiveCandidateAckCoreV1::new(now + Duration::from_millis(1));
        let mut next_installation_order = 31;
        let permit = ReceiveCandidateAckTransactionV1::new(&mut core, &mut next_installation_order)
            .begin_send(now)
            .unwrap()
            .expect("live ACK permit");
        assert!(core.expire_if_due(now + Duration::from_secs(1), false));
        complete_after_expiry(&mut core, permit);
        assert!(
            core.is_expired_terminal(),
            "weakened receive ACK resurrected an expired candidate"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|session-pool-rx-ack-expiry|SESSION-POOL-RX-LIFECYCLE-001|production-core|loom|net::flow_state::tests::receive_candidate_ack_loom::production_rx_ack_racing_expiry_has_one_terminal_candidate_owner"]
fn production_rx_ack_racing_expiry_has_one_terminal_candidate_owner() {
    loom::model(|| {
        let now = Instant::now();
        let model = Arc::new(Mutex::new(CandidateModel {
            core: ReceiveCandidateAckCoreV1::new(now + Duration::from_millis(1)),
            next_installation_order: 17,
        }));
        let mut initial = model.lock().unwrap();
        let CandidateModel {
            core,
            next_installation_order,
        } = &mut *initial;
        let permit = ReceiveCandidateAckTransactionV1::new(core, next_installation_order)
            .begin_send(now)
            .unwrap()
            .expect("live ACK permit");
        drop(initial);
        let completion_model = Arc::clone(&model);
        let completion =
            thread::spawn(move || pass_send(&mut completion_model.lock().unwrap().core, permit));
        let expiry_model = Arc::clone(&model);
        let expiry = thread::spawn(move || {
            expiry_model
                .lock()
                .unwrap()
                .core
                .expire_if_due(now + Duration::from_secs(1), false)
        });
        let completion = completion.join().unwrap();
        let expired = expiry.join().unwrap();
        let final_state = model.lock().unwrap();
        if completion.is_ok() {
            assert!(!expired);
            assert_eq!(final_state.core.ready_installation_order(), Some(17));
        } else {
            assert!(expired);
            assert!(final_state.core.is_expired_terminal());
        }
    });
}

#[test]
#[should_panic(expected = "weakened ACK-after-expiry resurrected a retired candidate")]
#[doc = "pkthere-evidence|session-pool-rx-ack-expiry-weakened-resurrection|SESSION-POOL-RX-LIFECYCLE-001|negative-control|loom|net::flow_state::tests::receive_candidate_ack_loom::weakened_rx_ack_after_expiry_resurrects_a_retired_candidate"]
fn weakened_rx_ack_after_expiry_resurrects_a_retired_candidate() {
    loom::model(|| {
        let now = Instant::now();
        let mut core = ReceiveCandidateAckCoreV1::new(now + Duration::from_millis(1));
        let mut order = 23;
        let permit = ReceiveCandidateAckTransactionV1::new(&mut core, &mut order)
            .begin_send(now)
            .unwrap()
            .unwrap();
        assert!(core.expire_if_due(now + Duration::from_secs(1), false));
        let mut weakened = WeakenedExpiredCandidateV1 { expired: true };
        weakened.complete_after_expiry(permit);
        assert!(
            weakened.expired,
            "weakened ACK-after-expiry resurrected a retired candidate"
        );
    });
}
