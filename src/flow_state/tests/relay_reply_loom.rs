#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::flow_state::tests::FlowRuntimeStateV1;
use crate::flow_state::tests::relay_reply::{
    RelayReplyAtomicBoolV1, RelayReplyAtomicU64V1, RelayReplyCoreV1, RelayReplyRejectionV1,
    RelayTransportArmPublicationV1, RelayTransportObservationPublicationV1,
    relay_transport_test_publications_v1, replacement_relay_transport_test_publications_v1,
};
use crate::flow_state::tests::test_support::activate_upstream_session;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::AdmittedReplySequenceV1;
use crate::net::icmp_sequence::admitted_reply_sequence_for_relay_test;
use crate::net::icmp_sequence::relay_marker_for_test;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;

const MODELED_RELAY_ACTOR_STACK_BYTES: usize = 4 * 1024 * 1024;

impl RelayReplyAtomicU64V1 for AtomicU64 {
    fn new_v1(value: u64) -> Self {
        Self::new(value)
    }
    fn load_v1(&self, ordering: std::sync::atomic::Ordering) -> u64 {
        self.load(ordering)
    }
    fn store_v1(&self, value: u64, ordering: std::sync::atomic::Ordering) {
        self.store(value, ordering);
    }
    fn compare_exchange_v1(
        &self,
        current: u64,
        next: u64,
        success: std::sync::atomic::Ordering,
        failure: std::sync::atomic::Ordering,
    ) -> Result<u64, u64> {
        self.compare_exchange(current, next, success, failure)
    }
}
impl RelayReplyAtomicBoolV1 for AtomicBool {
    fn new_v1(value: bool) -> Self {
        Self::new(value)
    }
    fn load_v1(&self, ordering: std::sync::atomic::Ordering) -> bool {
        self.load(ordering)
    }
    fn store_v1(&self, value: bool, ordering: std::sync::atomic::Ordering) {
        self.store(value, ordering);
    }
}

type Core = RelayReplyCoreV1<AtomicU64, AtomicBool>;
fn session(value: u64) -> SessionId {
    SessionId::new(value).expect("loom session")
}
fn response_session(request: SessionId) -> SessionId {
    request.response_session_id().expect("response session")
}
fn origin(marker: u64) -> AdmittedReplySequenceV1 {
    admitted_reply_sequence_for_relay_test(marker)
}
fn marker(origin: AdmittedReplySequenceV1) -> u64 {
    relay_marker_for_test(origin)
}

fn arm_socket() -> RelayTransportArmPublicationV1 {
    relay_transport_test_publications_v1().0
}

fn observed_socket() -> RelayTransportObservationPublicationV1 {
    relay_transport_test_publications_v1().1
}

fn replacement_observed_socket() -> RelayTransportObservationPublicationV1 {
    replacement_relay_transport_test_publications_v1().1
}

#[test]
#[doc = "pkthere-evidence|relay-reply-immediate-response-versus-backend-success|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::immediate_response_and_backend_success_free_only_after_both_terminals"]
fn immediate_response_and_backend_success_free_only_after_both_terminals() {
    loom::model(|| {
        let core = Arc::new(Core::with_keyed_capacity(1));
        let request = session(7);
        let response = response_session(request);
        let started = Arc::new(AtomicBool::new(false));
        let sender_core = Arc::clone(&core);
        let sender_started = Arc::clone(&started);
        let sender = thread::spawn(move || {
            let send = sender_core
                .arm_keyed(origin(41), response, 5, 100, 0)
                .expect("arm before backend");
            sender_started.store(true, Ordering::Release);
            thread::yield_now();
            send.backend_sent_for_test().expect("backend success");
        });
        while !started.load(Ordering::Acquire) {
            thread::yield_now();
        }
        assert!(matches!(
            core.consume_keyed(request, 5, 50),
            Err(RelayReplyRejectionV1::WrongSession)
        ));
        let observed = core
            .consume_keyed(response, 5, 50)
            .expect("same-generation backend-success race must be retried in the core");
        sender.join().expect("sender");
        assert_eq!(marker(observed), 41);
        assert!(matches!(
            core.consume_keyed(response, 5, 50),
            Err(RelayReplyRejectionV1::VacantAfterResponse)
        ));
        core.arm_keyed(origin(42), response, 5, 100, 0)
            .expect("slot reusable")
            .backend_failed_for_test()
            .expect("cancel reuse");
    });
}

#[test]
#[should_panic(expected = "weakened one-shot response claim accepted a transient CAS loss")]
#[doc = "pkthere-evidence|relay-reply-backend-success-cas-retry-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_one_shot_response_claim_accepts_backend_success_cas_loss"]
fn weakened_one_shot_response_claim_accepts_backend_success_cas_loss() {
    loom::model(|| {
        const PREBACKEND: u64 = (1 << 3) | 2;
        const COMMITTED: u64 = (1 << 3) | 3;
        const RESPONDED_PREBACKEND: u64 = (1 << 3) | 5;
        let state = Arc::new(AtomicU64::new(PREBACKEND));
        let response_loaded = Arc::new(AtomicBool::new(false));
        let backend_committed = Arc::new(AtomicBool::new(false));

        let response_state = Arc::clone(&state);
        let response_loaded_signal = Arc::clone(&response_loaded);
        let backend_committed_signal = Arc::clone(&backend_committed);
        let response = thread::spawn(move || {
            let observed = response_state.load(Ordering::Acquire);
            response_loaded_signal.store(true, Ordering::Release);
            while !backend_committed_signal.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let claim = response_state.compare_exchange(
                observed,
                RESPONDED_PREBACKEND,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            assert!(
                claim.is_ok(),
                "weakened one-shot response claim accepted a transient CAS loss"
            );
        });

        let backend_state = Arc::clone(&state);
        let response_loaded_signal = Arc::clone(&response_loaded);
        let backend_committed_signal = Arc::clone(&backend_committed);
        let backend = thread::spawn(move || {
            while !response_loaded_signal.load(Ordering::Acquire) {
                thread::yield_now();
            }
            backend_state
                .compare_exchange(PREBACKEND, COMMITTED, Ordering::AcqRel, Ordering::Acquire)
                .expect("weakened backend success must win the arranged race");
            backend_committed_signal.store(true, Ordering::Release);
        });

        backend.join().expect("backend race actor");
        response
            .join()
            .expect("weakened response race actor must expose the lost CAS");
    });
}

#[test]
#[doc = "pkthere-evidence|relay-reply-response-versus-backend-failure|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::response_and_backend_failure_have_one_linearized_outcome"]
fn response_and_backend_failure_have_one_linearized_outcome() {
    loom::model(|| {
        let core = Arc::new(Core::with_keyed_capacity(1));
        let request = session(8);
        let response_session = response_session(request);
        let started = Arc::new(AtomicBool::new(false));
        let sender_core = Arc::clone(&core);
        let sender_started = Arc::clone(&started);
        let sender = thread::spawn(move || {
            let send = sender_core
                .arm_keyed(origin(51), response_session, 6, 100, 0)
                .expect("arm before backend");
            sender_started.store(true, Ordering::Release);
            thread::yield_now();
            send.backend_failed_for_test()
                .expect("failure terminal owns slot");
        });
        while !started.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let response = core.consume_keyed(response_session, 6, 50);
        sender.join().expect("sender");
        match response {
            Ok(origin) => {
                assert_eq!(marker(origin), 51);
                assert!(core.abandonment_latched());
            }
            Err(RelayReplyRejectionV1::VacantAfterBackendFailure)
            | Err(RelayReplyRejectionV1::Successor) => {
                assert!(!core.abandonment_latched())
            }
            Err(other) => panic!("unexpected response result: {other:?}"),
        }
        core.arm_keyed(origin(52), response_session, 6, 100, 0)
            .expect("slot freed")
            .backend_failed_for_test()
            .expect("cancel reuse");
    });
}

#[test]
#[doc = "pkthere-evidence|relay-keyed-reserve-publication-independent|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::keyed_response_and_backend_terminal_survive_reserve_only_publication"]
fn keyed_response_and_backend_terminal_survive_reserve_only_publication() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RELAY_ACTOR_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                activate_upstream_session(&state, 17);
                let request = session(17);
                let response_session = response_session(request);
                let armed_epoch = state.flow_epoch();
                let started = Arc::new(AtomicBool::new(false));
                let sender_state = Arc::clone(&state);
                let sender_started = Arc::clone(&started);
                let sender = thread::spawn(move || {
                    let send = sender_state
                        .relay_replies
                        .arm_keyed(origin(61), response_session, 5, 100, 0)
                        .expect("arm exact packet-bound keyed permit");
                    sender_started.store(true, Ordering::Release);
                    thread::yield_now();
                    send.backend_sent_for_test()
                        .expect("backend terminal completes keyed permit");
                });
                while !started.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                state
                    .reserve_client_flow()
                    .publish_admission_snapshot_and_cancel()
                    .expect("publish reserve-only topology generation");
                assert!(state.flow_epoch() > armed_epoch);
                assert!(matches!(
                    state
                        .relay_replies
                        .arm_keyed(origin(62), response_session, 5, 100, 0),
                    Err(RelayReplyRejectionV1::Occupied)
                ));
                assert!(matches!(
                    state.relay_replies.consume_keyed(request, 5, 50),
                    Err(RelayReplyRejectionV1::WrongSession)
                ));
                let observed = state
                    .relay_replies
                    .consume_keyed(response_session, 5, 50)
                    .expect("same-generation keyed response race must be retried in the core");
                sender.join().expect("keyed sender");
                assert_eq!(marker(observed), 61);
                assert!(matches!(
                    state.relay_replies.consume_keyed(response_session, 5, 50),
                    Err(RelayReplyRejectionV1::VacantAfterResponse)
                ));
                state
                    .relay_replies
                    .arm_keyed(origin(62), response_session, 5, 100, 0)
                    .expect("keyed slot reusable after both exact terminals")
                    .backend_failed_for_test()
                    .expect("terminalize keyed reuse");
            })
            .expect("spawn reserve-publication keyed actor")
            .join()
            .expect("reserve-publication keyed actor");
    });
}

#[test]
#[should_panic(
    expected = "weakened keyed correlation rejected its exact packet-bound reply after reserve publication"
)]
#[doc = "pkthere-evidence|relay-keyed-topology-generation-coupling-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_keyed_lookup_uses_current_topology_generation"]
fn weakened_keyed_lookup_uses_current_topology_generation() {
    loom::model(|| {
        let response = thread::Builder::new()
            .stack_size(MODELED_RELAY_ACTOR_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                activate_upstream_session(&state, 17);
                let armed_epoch = state.flow_epoch();
                let send = state
                    .relay_replies
                    .arm_keyed(origin(63), session(17), 6, 100, 0)
                    .expect("arm exact weakened keyed permit");
                state
                    .reserve_client_flow()
                    .publish_admission_snapshot_and_cancel()
                    .expect("publish weakened reserve-only topology generation");
                let current_epoch = state.flow_epoch();
                assert!(current_epoch > armed_epoch);

                // Exact weakening: reintroduce only the removed broad topology
                // generation gate before consulting the packet-bound keyed core.
                let response = if current_epoch == armed_epoch {
                    state
                        .relay_replies
                        .consume_keyed(session(17), 6, 50)
                        .map(marker)
                        .ok()
                } else {
                    None
                };
                send.backend_sent_for_test()
                    .expect("terminalize retained weakened keyed permit");
                response
            })
            .expect("spawn weakened keyed topology actor")
            .join()
            .expect("weakened keyed topology actor");
        assert_eq!(
            response,
            Some(63),
            "weakened keyed correlation rejected its exact packet-bound reply after reserve publication"
        );
    });
}

#[test]
#[should_panic(
    expected = "weakened keyed correlation used the transmit request session for a directional response"
)]
#[doc = "pkthere-evidence|relay-keyed-request-session-coupling-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_keyed_arm_uses_request_instead_of_response_session"]
fn weakened_keyed_arm_uses_request_instead_of_response_session() {
    loom::model(|| {
        let core = Core::with_keyed_capacity(1);
        let request = session(23);
        let response = response_session(request);

        // Exact weakening: retain the transmit/request session rather than
        // the allocator-derived directional response session in the keyed
        // correlation owner.
        core.arm_keyed(origin(64), request, 7, 100, 0)
            .expect("arm weakened request-session mapping")
            .backend_sent_for_test()
            .expect("commit weakened request-session mapping");
        let observed = core.consume_keyed(response, 7, 50).map(marker).ok();

        assert_eq!(
            observed,
            Some(64),
            "weakened keyed correlation used the transmit request session for a directional response"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|relay-reply-session-reuse-no-overwrite|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::old_session_response_cannot_consume_reused_modulo_slot"]
fn old_session_response_cannot_consume_reused_modulo_slot() {
    loom::model(|| {
        let core = Arc::new(Core::with_keyed_capacity(1));
        let old_request = session(9);
        let old_response = response_session(old_request);
        let new_request = session(11);
        let new_response = response_session(new_request);
        core.arm_keyed(origin(1), old_response, 1, 100, 0)
            .expect("old arm")
            .backend_sent_for_test()
            .expect("old commit");
        assert!(matches!(
            core.consume_keyed(old_request, 1, 50),
            Err(RelayReplyRejectionV1::WrongSession)
        ));
        let replace_core = Arc::clone(&core);
        let replace = thread::spawn(move || {
            if replace_core.reclaim_downstream_session(old_response) == 1 {
                replace_core
                    .arm_keyed(origin(2), new_response, 1, 200, 0)
                    .expect("replacement arm")
                    .backend_sent_for_test()
                    .expect("replacement commit");
                true
            } else {
                false
            }
        });
        let old = core.consume_keyed(old_response, 1, 50);
        let replaced = replace.join().expect("replace");
        if replaced {
            assert!(matches!(
                old,
                Err(RelayReplyRejectionV1::Vacant)
                    | Err(RelayReplyRejectionV1::Publishing)
                    | Err(RelayReplyRejectionV1::Successor)
                    | Err(RelayReplyRejectionV1::WrongSession)
            ));
            assert_eq!(
                marker(
                    core.consume_keyed(new_response, 1, 150)
                        .expect("new mapping retained")
                ),
                2
            );
        } else {
            assert_eq!(marker(old.expect("old response won")), 1);
        }
    });
}

#[test]
#[doc = "pkthere-evidence|relay-transport-single-flight|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::transport_rejects_second_send_until_exact_terminal"]
fn transport_rejects_second_send_until_exact_terminal() {
    loom::model(|| {
        let core = Core::with_keyed_capacity(1);
        let send = core
            .arm_transport(origin(77), arm_socket(), 100, 0)
            .expect("transport arm");
        assert!(matches!(
            core.arm_transport(origin(88), arm_socket(), 100, 0),
            Err(RelayReplyRejectionV1::Occupied)
        ));
        assert_eq!(
            marker(
                core.consume_transport(observed_socket(), 50)
                    .expect("immediate response")
            ),
            77
        );
        assert!(matches!(
            core.arm_transport(origin(88), arm_socket(), 100, 0),
            Err(RelayReplyRejectionV1::Occupied)
        ));
        send.backend_sent_for_test().expect("backend terminal");
        core.arm_transport(origin(88), arm_socket(), 100, 0)
            .expect("second send after terminal")
            .backend_failed_for_test()
            .expect("cancel second");
    });
}

#[test]
#[doc = "pkthere-evidence|relay-transport-topology-generation-independent|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::transport_response_and_backend_terminal_survive_topology_generation_change"]
fn transport_response_and_backend_terminal_survive_topology_generation_change() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_RELAY_ACTOR_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                activate_upstream_session(&state, 17);
                let initial_flow_generation = state.flow_epoch();
                let started = Arc::new(AtomicBool::new(false));
                let sender_state = Arc::clone(&state);
                let sender_started = Arc::clone(&started);
                let sender = thread::spawn(move || {
                    let send = sender_state
                        .relay_replies
                        .arm_transport(origin(81), arm_socket(), 100, 0)
                        .expect("arm exact transport permit");
                    sender_started.store(true, Ordering::Release);
                    thread::yield_now();
                    send.backend_sent_for_test()
                        .expect("backend terminal completes transport permit");
                });
                while !started.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                state
                    .reserve_client_flow()
                    .publish_admission_snapshot_and_cancel()
                    .expect("publish reserve-only topology generation");
                assert!(state.flow_epoch() > initial_flow_generation);
                assert!(matches!(
                    state
                        .relay_replies
                        .arm_transport(origin(82), arm_socket(), 100, 0),
                    Err(RelayReplyRejectionV1::Occupied)
                ));
                let observed = state
                    .relay_replies
                    .consume_transport(observed_socket(), 50)
                    .expect("same-generation transport response race must be retried in the core");
                sender.join().expect("sender");
                assert_eq!(marker(observed), 81);
            })
            .expect("spawn topology relay actor")
            .join()
            .expect("topology relay actor");
    });
}

#[test]
#[should_panic(
    expected = "weakened transport correlation rejected its exact permit after topology publication"
)]
#[doc = "pkthere-evidence|relay-transport-topology-generation-coupling-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_transport_lookup_uses_current_topology_generation"]
fn weakened_transport_lookup_uses_current_topology_generation() {
    loom::model(|| {
        let response = thread::Builder::new()
            .stack_size(MODELED_RELAY_ACTOR_STACK_BYTES)
            .spawn(|| {
                let state =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                activate_upstream_session(&state, 17);
                let armed_flow_generation = state.flow_epoch();
                let started = Arc::new(AtomicBool::new(false));
                let sender_state = Arc::clone(&state);
                let sender_started = Arc::clone(&started);
                let sender = thread::spawn(move || {
                    let send = sender_state
                        .relay_replies
                        .arm_transport(origin(82), arm_socket(), 100, 0)
                        .expect("arm exact transport permit");
                    sender_started.store(true, Ordering::Release);
                    thread::yield_now();
                    send.backend_sent_for_test()
                        .expect("terminalize retained weakened permit");
                });
                while !started.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                state
                    .reserve_client_flow()
                    .publish_admission_snapshot_and_cancel()
                    .expect("publish weakened reserve-only topology generation");
                let current_flow_generation = state.flow_epoch();
                assert!(current_flow_generation > armed_flow_generation);

                // This recreates the removed coupling: the response is rejected
                // before consulting the actual single-flight transport core solely
                // because an unrelated topology publication advanced the epoch.
                let response = if current_flow_generation == armed_flow_generation {
                    state
                        .relay_replies
                        .consume_transport(observed_socket(), 50)
                        .map(marker)
                        .ok()
                } else {
                    None
                };
                sender.join().expect("weakened sender");
                response
            })
            .expect("spawn weakened topology relay actor")
            .join()
            .expect("weakened topology relay actor");
        assert_eq!(
            response,
            Some(82),
            "weakened transport correlation rejected its exact permit after topology publication"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|relay-transport-socket-publication-binding|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::tests::relay_reply_loom::transport_response_rejects_replacement_socket_publication"]
fn transport_response_rejects_replacement_socket_publication() {
    loom::model(|| {
        let core = Arc::new(Core::with_keyed_capacity(1));
        let started = Arc::new(AtomicBool::new(false));
        let sender_core = Arc::clone(&core);
        let sender_started = Arc::clone(&started);
        let sender = thread::spawn(move || {
            let send = sender_core
                .arm_transport(origin(83), arm_socket(), 100, 0)
                .expect("arm original socket publication");
            sender_started.store(true, Ordering::Release);
            thread::yield_now();
            send.backend_sent_for_test()
                .expect("terminalize exact socket publication");
        });
        while !started.load(Ordering::Acquire) {
            thread::yield_now();
        }
        assert!(matches!(
            core.consume_transport(replacement_observed_socket(), 50),
            Err(RelayReplyRejectionV1::WrongSocketPublication)
        ));
        sender.join().expect("socket publication sender");
        assert_eq!(
            marker(
                core.consume_transport(observed_socket(), 50)
                    .expect("consume original socket publication")
            ),
            83
        );
    });
}

#[test]
#[should_panic(expected = "weakened relay transport admitted a replacement socket response")]
#[doc = "pkthere-evidence|relay-transport-socket-publication-omitted-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_transport_lookup_omits_socket_publication_identity"]
fn weakened_transport_lookup_omits_socket_publication_identity() {
    loom::model(|| {
        let core = Arc::new(Core::with_keyed_capacity(1));
        let started = Arc::new(AtomicBool::new(false));
        let sender_core = Arc::clone(&core);
        let sender_started = Arc::clone(&started);
        let sender = thread::spawn(move || {
            let send = sender_core
                .arm_transport(origin(84), arm_socket(), 100, 0)
                .expect("arm original socket publication");
            sender_started.store(true, Ordering::Release);
            thread::yield_now();
            send.backend_sent_for_test()
                .expect("terminalize weakened socket publication");
        });
        while !started.load(Ordering::Acquire) {
            thread::yield_now();
        }
        let replacement_observation = replacement_observed_socket();

        // Exact weakening: discard the admitted replacement publication and
        // consult the single-flight slot as though it came from the original
        // socket generation.
        drop(replacement_observation);
        let response = core.consume_transport(observed_socket(), 50);
        sender.join().expect("weakened socket sender");
        assert!(
            matches!(response, Err(RelayReplyRejectionV1::WrongSocketPublication)),
            "weakened relay transport admitted a replacement socket response"
        );
    });
}

#[test]
#[should_panic(expected = "weakened relay correlation overwrote an occupied modulo slot")]
#[doc = "pkthere-evidence|relay-reply-no-overwrite-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::tests::relay_reply_loom::weakened_forgetting_occupied_relay_slot_recreates_sequence_reuse_aba"]
fn weakened_forgetting_occupied_relay_slot_recreates_sequence_reuse_aba() {
    loom::model(|| {
        let core = Core::with_keyed_capacity(1);
        core.arm_keyed(origin(91), session(21), 1, 100, 0)
            .expect("arm retained old mapping")
            .backend_sent_for_test()
            .expect("commit retained old mapping");

        // This is the exact weakened fact: treating an occupied modulo slot
        // as free discards the generation-tagged owner before its response or
        // retirement terminal has consumed it.
        core.weaken_forget_occupied_keyed_slot_for_loom(1);
        core.arm_keyed(origin(92), session(22), 2, 100, 0)
            .expect("weakening permits modulo overwrite")
            .backend_sent_for_test()
            .expect("commit replacement mapping");

        let retained = core.consume_keyed(session(21), 1, 50).map(marker).ok();
        assert_eq!(
            retained,
            Some(91),
            "weakened relay correlation overwrote an occupied modulo slot"
        );
    });
}
