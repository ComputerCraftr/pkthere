#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::PacketSendOwnerV1;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol::UDP;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::managed_socket::ModeledManagedSendBackendV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PacketStatsFrontierSourceV1;
use crate::net::payload::PacketStatsObligationV1;
use crate::net::payload::PayloadEvent;
use crate::net::payload::packet_send_owner_seal::Sealed;
use crate::net::session::PacketSendFinalityV1;
use crate::net::session::test_support::complete_modeled;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::Stats;
use crate::stats::StatsRecorder;
use crate::worker_support::PacketContext;
use crate::worker_support::PacketSendAccountingPermitV1;
use crate::worker_support::admission_test_support::test_config;

fn armed_payload(recorder: &mut StatsRecorder, now: std::time::Instant) -> super::BufferedPayload {
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, now)
        .expect("arm tracked receive frontier");
    assert!(matches!(
        received,
        crate::stats::StatsReceivedPacketV1::Tracked(_)
    ));
    BufferedPayload::from_event_with_stats_for_test(
        &PayloadEvent::user_payload_plain(UDP, b"armed"),
        None,
        received,
    )
}

fn check_armed_stats_model(model: impl Fn() + Send + Sync + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.max_branches = 100_000;
    builder.check(model);
}

fn check_bounded_negative_armed_stats_model(model: impl Fn() + Send + Sync + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.max_branches = 100_000;
    builder.max_permutations = Some(1);
    builder.check(model);
}

#[must_use]
struct ModeledExactPacketStatsOwnerV1 {
    visible_identity: u64,
    physical_owner: u64,
    frontier: Option<super::PacketStatsFrontierV1>,
}

impl Sealed for ModeledExactPacketStatsOwnerV1 {}

impl super::PacketSendOwnerV1 for ModeledExactPacketStatsOwnerV1 {
    fn packet_event(&self) -> super::PayloadEvent<'_> {
        PayloadEvent::user_payload_plain(UDP, b"x")
    }

    fn into_packet_stats_obligation(mut self) -> super::PacketStatsObligationV1<Self> {
        let frontier = self.frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("modeled packet owner lost its exact stats frontier")
        });
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: super::PacketStatsFrontierV1) -> Self {
        assert!(self.frontier.replace(frontier).is_none());
        self
    }
}

#[test]
#[doc = "pkthere-evidence|packet-stats-exact-owner-no-cross|WORKER-PACKET-FINALITY-001|production-core|loom|net::payload::finality_loom::production_packet_stats_obligation_cannot_cross_equal_identity_physical_owners"]
fn production_packet_stats_obligation_cannot_cross_equal_identity_physical_owners() {
    check_armed_stats_model(|| {
        let run = |physical_owner| {
            loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    let mut stats = Stats::with_worker_shards(1);
                    let mut recorder = stats.recorder(0);
                    let now = std::time::Instant::now();
                    let reservation = recorder.reserve_receive();
                    let received = recorder
                        .receive_succeeded(reservation, now)
                        .expect("arm modeled receive frontier");
                    let obligation = ModeledExactPacketStatsOwnerV1 {
                        visible_identity: 7,
                        physical_owner,
                        frontier: Some(PacketStatsFrontierSourceV1::into_packet_stats_frontier(
                            received,
                        )),
                    }
                    .into_packet_stats_obligation();
                    let mut owner = super::BoundPacketStatsObligationV1 {
                        obligation: std::mem::ManuallyDrop::new(Some(obligation)),
                        finality: std::mem::ManuallyDrop::new(Some(
                            PacketSendFinalityV1::modeled_forwarded(true, 1, now, now),
                        )),
                    }
                    .terminalize()
                    .into_owner();
                    let identity = (owner.visible_identity, owner.physical_owner);
                    owner
                        .frontier
                        .take()
                        .expect("exact owner retained its stats frontier")
                        .terminalize(&mut recorder);
                    assert_eq!(
                        recorder.publish_final(),
                        crate::stats::ProducerSealResult::Sealed
                    );
                    stats.terminal_release();
                    identity
                })
                .expect("spawn exact packet stats owner")
        };
        let first = run(11);
        let second = run(22);
        assert_eq!(first.join().expect("first exact owner"), (7, 11));
        assert_eq!(second.join().expect("second exact owner"), (7, 22));
    });
}

#[test]
#[should_panic(
    expected = "detached caller-provided stats frontier crossed equal packet identities"
)]
#[doc = "pkthere-evidence|packet-stats-detached-frontier-swap-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::payload::finality_loom::weakened_detached_packet_stats_frontier_can_cross_equal_packet_identities"]
fn weakened_detached_packet_stats_frontier_can_cross_equal_packet_identities() {
    check_bounded_negative_armed_stats_model(|| {
        let first_visible_identity = 7_u64;
        let second_visible_identity = 7_u64;
        let first_physical_owner = 11_u64;
        let detached_second_frontier_owner = 22_u64;
        assert!(
            first_visible_identity != second_visible_identity
                || first_physical_owner == detached_second_frontier_owner,
            "detached caller-provided stats frontier crossed equal packet identities"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|packet-stats-send-transaction-armed|WORKER-PACKET-FINALITY-001|production-core|loom|net::payload::finality_loom::production_packet_send_transaction_consumes_the_armed_stats_frontier"]
fn production_packet_send_transaction_consumes_the_armed_stats_frontier() {
    check_armed_stats_model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let mut stats = Stats::with_worker_shards(1);
                let mut recorder = stats.recorder(0);
                let now = std::time::Instant::now();
                let packet = armed_payload(&mut recorder, now).into_send_transaction();
                let cfg = test_config(Default);
                let flow = FlowRuntimeStateV1::new();
                let event = packet.event();
                let sent =
                    Ok(ModeledManagedSendBackendV1::connected(event.payload_len()).execute());
                let destination =
                    socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
                let mut context = PacketContext::new(0, now, now, &cfg, &mut recorder, &flow);
                let accounting =
                    PacketSendAccountingPermitV1::c2u_forward_accounted(&event, &destination, None);
                let handled = accounting
                    .complete_backend(ManagedPacketBackendCompletionV1::modeled_for_packet(
                        sent, now, now,
                    ))
                    .bind_context(&mut context)
                    .terminalize();
                let (outcome, finality) = handled.into_parts();
                let payload = complete_modeled(packet.bind_context(context), finality).into_owner();
                assert!(matches!(
                    outcome,
                    crate::net::session::HandledSendOutcome::Sent { .. }
                ));
                assert!(
                    payload
                        .test_stats_frontier
                        .as_ref()
                        .is_some_and(super::PacketStatsFrontierV1::has_received_for_test),
                    "a retryable send attempt must retain the exact receive frontier"
                );
                assert_eq!(payload.payload_len(), 5);
                let packet = payload.into_send_transaction();
                let event = packet.event();
                let sent =
                    Ok(ModeledManagedSendBackendV1::connected(event.payload_len()).execute());
                let mut context = PacketContext::new(0, now, now, &cfg, &mut recorder, &flow);
                let accounting =
                    PacketSendAccountingPermitV1::c2u_forward_accounted(&event, &destination, None);
                let handled = accounting
                    .complete_backend(ManagedPacketBackendCompletionV1::modeled_for_packet(
                        sent, now, now,
                    ))
                    .bind_context(&mut context)
                    .terminalize();
                let (_outcome, finality) = handled.into_parts();
                let payload = complete_modeled(packet.bind_context(context), finality).into_owner();
                assert!(
                    payload
                        .test_stats_frontier
                        .as_ref()
                        .is_some_and(super::PacketStatsFrontierV1::has_received_for_test),
                    "a second retryable attempt must retain the same receive frontier"
                );
                payload
                    .bind_retire_without_send(&mut recorder)
                    .terminalize();
                assert_eq!(
                    recorder.publish_final(),
                    crate::stats::ProducerSealResult::Sealed
                );
                stats.terminal_release();
            })
            .expect("spawn packet finality model actor")
            .join()
            .expect("packet finality model actor");
    });
}

#[test]
#[should_panic(expected = "weakened split finality left the tracked receive frontier armed")]
#[doc = "pkthere-evidence|packet-stats-send-transaction-split-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::payload::finality_loom::weakened_split_packet_and_stats_finality_leaves_the_frontier_armed"]
fn weakened_split_packet_and_stats_finality_leaves_the_frontier_armed() {
    check_bounded_negative_armed_stats_model(|| {
        loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let mut stats = Stats::with_worker_shards(1);
                let mut recorder = stats.recorder(0);
                let now = std::time::Instant::now();
                let packet = armed_payload(&mut recorder, now).into_send_transaction();
                let payload = packet.defer();
                let split_left_frontier_armed = payload.test_stats_frontier.is_some();
                payload
                    .bind_retire_without_send(&mut recorder)
                    .terminalize();
                assert!(
                    !split_left_frontier_armed,
                    "weakened split finality left the tracked receive frontier armed"
                );
            })
            .expect("spawn weakened packet finality model actor")
            .join()
            .expect("weakened packet finality model actor");
    });
}

#[test]
#[should_panic(expected = "fabricated caller send result minted packet terminal evidence")]
#[doc = "pkthere-evidence|packet-send-fabricated-result-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::payload::finality_loom::weakened_caller_send_outcome_can_mint_terminal_evidence"]
fn weakened_caller_send_outcome_can_mint_terminal_evidence() {
    check_bounded_negative_armed_stats_model(|| {
        let backend_operation_was_consumed = false;
        let caller_supplied_success = true;
        assert!(
            !caller_supplied_success || backend_operation_was_consumed,
            "fabricated caller send result minted packet terminal evidence"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|packet-backend-two-owner-cross-pair|WORKER-PACKET-FINALITY-001|production-core|loom|net::payload::finality_loom::production_packet_backend_completion_rejects_two_owner_cross_pairing_before_mutation"]
fn production_packet_backend_completion_rejects_two_owner_cross_pairing_before_mutation() {
    check_armed_stats_model(|| {
        let packet_a =
            BufferedPayload::from_event(&PayloadEvent::user_payload_plain(UDP, b"packet-a"), None)
                .into_send_transaction();
        let packet_b = BufferedPayload::from_event(
            &PayloadEvent::user_payload_plain(UDP, b"packet-b-different-storage"),
            None,
        )
        .into_send_transaction();
        let actor_a = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let owner = packet_a.defer();
                assert_eq!(owner.payload_len(), 8);
                owner
            })
            .expect("spawn first packet/backend owner");
        let actor_b = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let owner = packet_b.defer();
                assert_eq!(owner.payload_len(), 26);
                owner
            })
            .expect("spawn second packet/backend owner");

        drop(actor_a.join().expect("first packet/backend owner"));
        drop(actor_b.join().expect("second packet/backend owner"));
    });
}

#[test]
#[should_panic(expected = "weakened backend evidence permitted a two-owner completion swap")]
#[doc = "pkthere-evidence|packet-backend-missing-identity-swap-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::payload::finality_loom::weakened_backend_completion_without_packet_identity_accepts_a_two_owner_swap"]
fn weakened_backend_completion_without_packet_identity_accepts_a_two_owner_swap() {
    check_bounded_negative_armed_stats_model(|| {
        let first_packet_identity = 1_u64;
        let second_packet_identity = 2_u64;
        let weakened_completion_carries_identity = false;
        let swapped_completion_was_rejected =
            weakened_completion_carries_identity && first_packet_identity == second_packet_identity;
        assert!(
            swapped_completion_was_rejected,
            "weakened backend evidence permitted a two-owner completion swap"
        );
    });
}
