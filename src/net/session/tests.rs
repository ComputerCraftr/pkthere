use crate::allocation_test_support::count_allocations;
use crate::cli::IcmpReplyIdRequest::Default;
use crate::cli::SupportedProtocol;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::managed_socket::ManagedSendFailureV1;
use crate::net::managed_socket::ManagedSendFailureV1::Io;
use crate::net::managed_socket::ManagedSendResult;
use crate::net::managed_socket::ModeledManagedSendBackendV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::PayloadEvent;
use crate::net::payload::RetainedPacketStatsOwnerV1;
use crate::net::payload::StatsCompletedPacketOwnerV1;
use crate::net::session::test_support::complete_modeled;
use crate::net::session::{HandledSendOutcome, PacketContext};
use crate::stats::Stats;
use crate::worker_support::PacketContext as WorkerPacketContext;
use crate::worker_support::PacketSendAccountingPermitV1;
use crate::worker_support::PacketTraceId;
use crate::worker_support::admission_test_support::test_config;
use socket2::SockAddr;
use std::io;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Instant;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-session-boundpacketsendtransaction-drop|drop"]
fn abandoned_bound_packet_send_allocates_nothing_and_retains_packet_and_context_authority() {
    let physical = std::sync::Arc::new(());
    let packet = PacketSendTransactionV1::from_owner(RetainedPacketStatsOwnerV1 {
        physical_owner: std::sync::Arc::clone(&physical),
    });
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let flow_state = FlowRuntimeStateV1::new();
    let now = std::time::Instant::now();
    let context = WorkerPacketContext::new(0, now, now, &cfg, &mut recorder, &flow_state);
    let bound: super::BoundPacketSendTransactionV1<'_, '_, RetainedPacketStatsOwnerV1> =
        packet.bind_context(context);

    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&physical),
        2,
        "armed bound-send Drop must retain the exact physical packet owner"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-session-completedpacketsend-drop|drop"]
fn abandoned_completed_packet_send_allocates_nothing_and_retains_its_exact_owner() {
    let physical = std::sync::Arc::new(());
    let completed: super::CompletedPacketSendV1<RetainedPacketStatsOwnerV1> =
        super::CompletedPacketSendV1 {
            owner: std::mem::ManuallyDrop::new(Some(
                StatsCompletedPacketOwnerV1::completed_initial_state_for_test(
                    RetainedPacketStatsOwnerV1 {
                        physical_owner: std::sync::Arc::clone(&physical),
                    },
                ),
            )),
        };

    let ((), allocations) = count_allocations(|| drop(completed));
    assert_eq!(allocations, 0);
    assert_eq!(
        std::sync::Arc::strong_count(&physical),
        2,
        "armed completed-send Drop must retain the exact physical packet owner"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|session-send-failure-accounting-v1"]
fn test_handle_send_result_failed() {
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let flow_state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, now)
        .expect("publish successful receive before failed send");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, &[]);
    let packet = BufferedPayload::from_event_with_stats_for_test(&event, None, received)
        .into_send_transaction();
    let mut context = PacketContext::new(1, now, now, &cfg, &mut recorder, &flow_state);
    let err_res: Result<ManagedSendResult, ManagedSendFailureV1> = Err(Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "test error",
    )));
    let destination = SockAddr::from(SocketAddr::from_str("127.0.0.1:0").unwrap());
    let packet_event = packet.event();
    let accounting = PacketSendAccountingPermitV1::c2u_forward_accounted(
        &packet_event,
        &destination,
        Some(PacketTraceId {
            worker_id: 1,
            c2u: true,
            packet_id: 100,
        }),
    );
    let backend = ManagedPacketBackendCompletionV1::modeled_for_packet(err_res, now, now);

    let ((payload, completed), allocations) = count_allocations(|| {
        let outcome = accounting.complete_backend(backend);
        let handled = outcome.bind_context(&mut context).terminalize();
        let (completed, finality) = handled.into_parts();
        assert_eq!(completed, HandledSendOutcome::Failed);
        let payload = complete_modeled(packet.bind_context(context), finality).into_owner();
        (payload, completed)
    });
    assert_eq!(allocations, 0);
    assert_eq!(completed, HandledSendOutcome::Failed);
    drop(payload);
    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "send failure must not leave final publication behind an armed receive"
    );
}

#[test]
fn successful_buffered_send_is_not_accounted_before_session_commit() {
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let flow_state = FlowRuntimeStateV1::new();
    let now = Instant::now();
    let context = &mut PacketContext::new(0, now, now, &cfg, &mut recorder, &flow_state);
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"pending");
    let sent = Ok(ModeledManagedSendBackendV1::connected(event.payload_len()).execute());
    let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 9)));

    let _handled =
        PacketSendAccountingPermitV1::c2u_forward_unaccounted(&event, &destination, None)
            .complete_backend(ManagedPacketBackendCompletionV1::modeled_for_packet(
                sent, now, now,
            ))
            .bind_context(context)
            .terminalize();

    assert_eq!(recorder.packet_count_for_test(true), 0);
}

#[test]
#[doc = "pkthere-evidence|packet-send-accounting-terminal-no-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::session::tests::backend_bound_packet_accounting_and_finality_allocate_nothing"]
#[doc = "pkthere-allocation-supplement|backend-bound-packet-finality-v1"]
fn backend_bound_packet_accounting_and_finality_allocate_nothing() {
    let cfg = test_config(Default);
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let flow_state = FlowRuntimeStateV1::new();
    let now = std::time::Instant::now();
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, now)
        .expect("publish tracked receive");
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"terminal");
    let packet = BufferedPayload::from_event_with_stats_for_test(&event, None, received)
        .into_send_transaction();
    let packet_event = packet.event();
    let destination = socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
    let accounting =
        PacketSendAccountingPermitV1::c2u_forward_accounted(&packet_event, &destination, None);
    let backend = Ok(ModeledManagedSendBackendV1::connected(packet_event.payload_len()).execute());
    let mut context = WorkerPacketContext::new(0, now, now, &cfg, &mut recorder, &flow_state);

    let ((completed, outcome), allocations) = count_allocations(|| {
        let handled = accounting
            .complete_backend(ManagedPacketBackendCompletionV1::modeled_for_packet(
                backend, now, now,
            ))
            .bind_context(&mut context)
            .terminalize();
        let (outcome, finality) = handled.into_parts();
        (
            complete_modeled(packet.bind_context(context), finality),
            outcome,
        )
    });

    assert_eq!(allocations, 0);
    let payload = completed.into_owner();
    assert!(matches!(
        outcome,
        crate::net::session::HandledSendOutcome::Sent { .. }
    ));
    assert_eq!(
        recorder.packet_count_for_test(true),
        0,
        "backend completion must remain packet-bound until physical-owner finality"
    );
    payload
        .bind_retire_without_send(&mut recorder)
        .terminalize();
    assert_eq!(recorder.packet_count_for_test(true), 1);
}

#[test]
#[doc = "pkthere-evidence|packet-send-accounting-permit-drop-no-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::session::tests::abandoned_packet_accounting_permit_has_no_rich_drop_cleanup"]
#[doc = "pkthere-allocation-supplement|packet-send-accounting-permit-abandonment-v1"]
fn abandoned_packet_accounting_permit_has_no_rich_drop_cleanup() {
    let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"abandon");
    let destination = socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
    let permit = PacketSendAccountingPermitV1::c2u_forward_accounted(&event, &destination, None);

    let ((), allocations) = count_allocations(|| drop(permit));

    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-evidence|weakened-unbound-packet-backend-swap|WORKER-PACKET-FINALITY-001|negative-control|native|net::session::tests::weakened_unbound_backend_result_can_be_applied_to_another_packet"]
#[doc = "pkthere-allocation-supplement|weakened-unbound-backend-swap-v1"]
fn weakened_unbound_backend_result_can_be_applied_to_another_packet() {
    let now = std::time::Instant::now();
    let first_event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"first");
    let second_event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"second");
    let first = BufferedPayload::from_event(&first_event, None).into_send_transaction();
    let second = BufferedPayload::from_event(&second_event, None).into_send_transaction();
    let destination = socket2::SockAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
    let accounting =
        PacketSendAccountingPermitV1::c2u_forward_accounted(&first.event(), &destination, None);
    let foreign_backend = ManagedPacketBackendCompletionV1::modeled_for_packet(
        Ok(ModeledManagedSendBackendV1::connected(6).execute()),
        now,
        now,
    );

    let (_outcome, allocations) =
        count_allocations(|| accounting.complete_backend(foreign_backend));
    assert_eq!(allocations, 0);

    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    first
        .defer()
        .bind_retire_without_send(&mut recorder)
        .terminalize();
    second
        .defer()
        .bind_retire_without_send(&mut recorder)
        .terminalize();
}
