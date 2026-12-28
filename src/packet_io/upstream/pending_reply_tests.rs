use super::{
    UpstreamForwardOutcome, UpstreamPacketStateV1, UpstreamPacketTransactionV1,
    UpstreamWorkerContext,
};
use crate::allocation_test_support::{count_allocations, count_payload_copies};
use crate::cli::{IcmpReplyIdRequest, SupportedProtocol};
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, activate_receive_session_for_test, publish_outbound_request_seq,
    reserve_outbound_request_seq,
};
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::packet_transaction::test_support::forwarding_handles;
use crate::net::packet_transaction::{PacketTraceId, SequenceContext, WorkerSendCapabilityV1};
use crate::net::payload::{BufferedPayload, PayloadEvent};
use crate::runtime_support::ShutdownControllerV1;
use crate::stats::{ProducerSealResult, Stats};
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-allocation-supplement|early-reply-owner-retention-v1"]
#[doc = "pkthere-evidence|early-reply-whole-owner-retention|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::upstream::pending_reply_tests::early_reply_retains_original_packet_storage_freshness_and_stats_without_allocation"]
fn early_reply_retains_original_packet_storage_freshness_and_stats_without_allocation() {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client sink");
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("upstream transport");
    let handles = forwarding_handles(
        SupportedProtocol::UDP,
        client.local_addr().expect("client address"),
        upstream.local_addr().expect("upstream address"),
    );
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.listen_proto = SupportedProtocol::UDP;
    cfg.upstream_proto = SupportedProtocol::ICMP;
    cfg.icmp_sync_pps = 0;
    let flow = FlowRuntimeStateV1::new();
    flow.reserve_client_flow()
        .publish_locked(ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(
            client.local_addr().expect("client identity"),
        )))
        .expect("active flow");
    let stats = Stats::new(1, false).expect("stats");
    let mut recorder = stats.try_recorder(0).expect("recorder");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let client_sequences = IcmpSequenceArenaOwnerV1::new();
    let upstream_sequences = IcmpSequenceArenaOwnerV1::new();
    activate_receive_session_for_test(&upstream_sequences, SessionId::for_tests());
    let mut receiver = upstream_sequences.worker_capability();
    let mut client_capability = client_sequences.worker_capability();
    let mut capability = WorkerSendCapabilityV1::new(false, 0, &handles).expect("send capability");
    thread::scope(|scope| {
        let (sequence_tx, sequence_rx) = mpsc::channel();
        let (complete_tx, complete_rx) = mpsc::channel();
        let arena = &upstream_sequences;
        let sender = scope.spawn(move || {
            let mut sender = arena.worker_capability();
            let reserved = reserve_outbound_request_seq(arena, &mut sender, SessionId::for_tests())
                .expect("request reservation");
            let sequence = reserved.sequence();
            publish_outbound_request_seq(&reserved);
            let armed = reserved.arm_data_evidence().expect("in-flight request");
            sequence_tx.send(sequence).expect("request exposed to peer");
            let _completed = complete_rx.recv();
            armed
                .complete_failure_for_test()
                .expect("failed request completion");
        });
        let sequence = sequence_rx.recv().expect("peer receives armed request");
        let event =
            PayloadEvent::user_payload(1, 1, sequence, SupportedProtocol::UDP, b"early response");
        let received_at = Instant::now() - Duration::from_millis(10);
        let trace = PacketTraceId {
            worker_id: 0,
            c2u: false,
            packet_id: 1,
        };
        let receive = recorder.reserve_receive();
        let received = recorder
            .receive_succeeded(receive, received_at)
            .expect("tracked receive obligation");
        let payload =
            BufferedPayload::from_event_with_stats_for_test(&event, Some(trace), received);
        let storage = payload.storage_identity();
        let read = flow
            .try_topology_read(FlowReaderLane::new(0))
            .expect("flow reader");
        let snapshot = flow
            .admission_snapshot_with_read(&read)
            .expect("flow snapshot")
            .for_packet(Some(SessionId::for_tests()));
        let mut context = UpstreamWorkerContext {
            t_start: received_at,
            cfg: &cfg,
            worker_id: 0,
            worker_pair_id: 0,
            flow_lane: FlowReaderLane::new(0),
            flow_state: &flow,
            stats: &mut recorder,
            exit_code_set: &shutdown,
        };
        let (((payload, outcome), copies), allocations) = count_allocations(|| {
            count_payload_copies(|| {
                UpstreamPacketTransactionV1 {
                    owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                        context: &mut context,
                        handles: &handles,
                        send_capability: &mut capability,
                        sequences: SequenceContext::new(&mut client_capability, &mut receiver),

                        flow_read: read,
                        flow_snapshot: snapshot,
                        packet: payload.into_send_transaction(),
                        trace,
                        received_at,
                    })),
                }
                .execute()
            })
        });
        assert!(matches!(outcome, UpstreamForwardOutcome::SubmissionPending));
        assert_eq!(allocations, 0);
        assert_eq!(copies, 0);
        assert_eq!(payload.storage_identity(), storage);
        assert_eq!(payload.received_at(), received_at);
        assert_eq!(payload.trace(), Some(trace));
        complete_tx.send(()).expect("release backend completion");
        sender.join().expect("request sender finality");
        payload
            .bind_retire_without_send(&mut recorder)
            .terminalize();
        capability.retire().expect("send capability retirement");
        assert_eq!(
            recorder.publish_final(),
            ProducerSealResult::Sealed,
            "pending reply retirement must complete the original tracked receive obligation"
        );
    });
}
