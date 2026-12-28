#![cfg(all(test, not(miri), not(loom)))]

use super::{
    UpstreamForwardOutcome, UpstreamPacketStateV1, UpstreamPacketTransactionV1,
    UpstreamWorkerContext,
};
use crate::cli::RuntimeConfig;
use crate::cli::SupportedProtocol;
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::validate_installed_outbound_session;
use crate::net::packet_transaction::PacketContext;
use crate::net::packet_transaction::SequenceContext;
use crate::net::packet_transaction::StableForwardPermitV1;
use crate::net::packet_transaction::dispatch::PacketBackendSendInputsV1;
use crate::net::packet_transaction::dispatch::PreparedPacketBackendSendV1;
use crate::net::packet_transaction::dispatch::StableSendPurposeV1::Forward;
use crate::net::packet_transaction::{PacketTraceId, WorkerSendCapabilityV1};
use crate::net::payload::BorrowedTestPacketOwnerV1;
use crate::net::payload::PayloadEvent;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ShutdownControllerV1;
use crate::stats::StatsRecorder;
use std::mem::ManuallyDrop;
use std::time::Instant;

pub(in crate::net::packet_transaction) struct OverlapContext<'a> {
    pub(in crate::net::packet_transaction) protocol: SupportedProtocol,
    pub(in crate::net::packet_transaction) session: Option<SessionId>,
    pub(in crate::net::packet_transaction) cfg: &'a RuntimeConfig,
    pub(in crate::net::packet_transaction) handles: &'a WorkerSocketBundleV1,
    pub(in crate::net::packet_transaction) flow_state: &'a FlowRuntimeStateV1,
    pub(in crate::net::packet_transaction) client_sequences: &'a IcmpSequenceArenaOwnerV1,
    pub(in crate::net::packet_transaction) upstream_sequences: &'a IcmpSequenceArenaOwnerV1,
    pub(in crate::net::packet_transaction) shutdown: &'a ShutdownControllerV1,
}

impl OverlapContext<'_> {
    pub(in crate::net::packet_transaction) fn run_c2u(&self, stats: &mut StatsRecorder) {
        let mut send_capability = WorkerSendCapabilityV1::new(true, 0, self.handles)
            .expect("initialize C2U overlap descriptor send_capability");
        let mut upstream_sequence_capability = self.upstream_sequences.worker_capability();
        if let Some(session) = self.session {
            validate_installed_outbound_session(&upstream_sequence_capability, session)
                .expect("refresh C2U overlap transmit send_capability before flow authority");
        }
        let flow_read = self
            .flow_state
            .try_topology_read(FlowReaderLane::new(0))
            .expect("C2U overlap flow lane");
        let permit = StableForwardPermitV1::for_upstream_state(
            flow_read,
            self.flow_state,
            self.handles,
            true,
        )
        .expect("C2U overlap snapshot");
        let event = PayloadEvent::user_payload_plain(self.protocol, b"c2u");
        let received_at = Instant::now();
        let decision = PreparedPacketBackendSendV1::bind(
            BorrowedTestPacketOwnerV1::new(&event, received_at).into_transaction(),
            PacketContext::new(
                0,
                Instant::now(),
                Instant::now(),
                self.cfg,
                stats,
                self.flow_state,
            ),
            PacketBackendSendInputsV1 {
                handles: self.handles,
                send_capability: &mut send_capability,
                upstream_sequence_capability: &mut upstream_sequence_capability,
                trace: Some(PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 0,
                }),
                purpose: Forward,
                stable_permit: permit,
            },
        )
        .execute_user_payload();
        decision.retain_recovery_and_terminalize_for_test(self.flow_state, received_at);
        send_capability
            .retire()
            .expect("retire C2U overlap descriptor send_capability");
    }

    pub(in crate::net::packet_transaction) fn run_u2c(
        &self,
        stats: &mut StatsRecorder,
        sequence: u16,
    ) {
        let mut context = UpstreamWorkerContext {
            t_start: Instant::now(),
            cfg: self.cfg,
            worker_id: 1,
            worker_pair_id: 0,
            flow_lane: FlowReaderLane::new(1),
            flow_state: self.flow_state,
            stats,
            exit_code_set: self.shutdown,
        };
        let mut send_capability = WorkerSendCapabilityV1::new(false, 1, self.handles)
            .expect("initialize U2C overlap descriptor send_capability");
        let mut client_sequence_capability = self.client_sequences.worker_capability();
        let mut upstream_sequence_capability = self.upstream_sequences.worker_capability();
        if let Some(session) = self.session {
            validate_installed_outbound_session(&client_sequence_capability, session)
                .expect("refresh U2C overlap transmit send_capability before flow authority");
            crate::net::packet_transaction::upstream_overlap_tests::arm_icmp_relay_reply_for_test(
                self.flow_state,
                self.client_sequences,
                session,
                sequence,
                session,
                sequence,
            );
        }
        let flow_read = self
            .flow_state
            .try_topology_read(FlowReaderLane::new(1))
            .expect("U2C overlap flow lane");
        let snapshot = self
            .flow_state
            .admission_snapshot_with_read(&flow_read)
            .expect("U2C overlap snapshot")
            .for_packet(self.session);
        let event = self.session.map_or_else(
            || PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"u2c"),
            |session| {
                PayloadEvent::icmp_user_payload(
                    self.handles.route.upstream.upstream_local_filter.id(),
                    self.handles.route.upstream.upstream_remote_filter.id(),
                    sequence,
                    session,
                    SupportedProtocol::ICMP,
                    b"u2c",
                )
            },
        );
        let outcome = UpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                context: &mut context,
                handles: self.handles,
                send_capability: &mut send_capability,
                sequences: SequenceContext::new(
                    &mut client_sequence_capability,
                    &mut upstream_sequence_capability,
                ),

                flow_read,
                flow_snapshot: snapshot,
                packet: BorrowedTestPacketOwnerV1::new(&event, Instant::now()).into_transaction(),
                trace: PacketTraceId {
                    worker_id: 1,
                    c2u: false,
                    packet_id: u64::from(sequence),
                },
                received_at: Instant::now(),
            })),
        }
        .execute();
        assert!(matches!(outcome.1, UpstreamForwardOutcome::Continue));
        send_capability
            .retire()
            .expect("retire U2C overlap descriptor send_capability");
    }
}
