use super::{
    DeferredReceiveDiagnostic, DeferredRejectionLog, PacketDumpAdmissionContext, PacketTraceId,
    PollReceiveOutcome, PollReceiveStatus, ReceiveAuthority, ReceiveOutcome, ReceivePacketContext,
    ReceiveSyscallOutcomeV1, ReceivedPacketAdmission, ReceivedWirePacket, RejectionLogContext,
    RejectionLogDecision, ServingReceiveErrorV1, SocketLeg, SupportedProtocol,
    WorkerSocketBundleV1, admit_received_packet_with_dump, client_receive_context,
    observed_authority_is_current, serving, upstream_receive_context, wait_for_receive_readiness,
};
use crate::atomic_core::MonotonicClockV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::ReceiveWait;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_packet_admission;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::flow_state::FlowTopologyReadPermitV1;
use crate::net::packet_transaction::PipelineStage::ReceiveCompleted;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::packet_admission::RejectedPacket;
use crate::net::packet_transaction::packet_admission::WirePacketRejection::Filtered;
use crate::net::packet_transaction::packet_admission::WirePacketRejection::ReceiveNoise;
use crate::net::packet_transaction::pipeline_audit::checkpoint;
use crate::net::packet_transaction::receive::finality::BoundClassifiedReceiveRejectionV1;
use crate::net::packet_transaction::receive::finality::ClassifiedReceivedBufferObservationV1;
use crate::net::packet_transaction::receive::finality::ReceivedBufferObservationV1;
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
use crate::net::sock_mgr::ActivatedReceiverClaimV1;
use crate::net::sock_mgr::PreparedReceiverClaimV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsRecorder;
use pkthere_socket_policy::v1::ServingReceiveErrorStageV1::PacketReceive;
use std::io;
use std::time::Instant;

type InitialReceiveOutcomeV1<'state, 'pool> = Result<
    (
        ReceivedBufferObservationV1<'pool>,
        FlowTopologyReadPermitV1<'state>,
    ),
    PollReceiveStatus,
>;

#[cfg(all(test, not(loom), not(miri)))]
mod admission_tests {
    use super::{ReceivePacketContext, begin_receive};
    use crate::allocation_test_support::count_allocations;
    use crate::cli::{IcmpReplyIdRequest, SupportedProtocol, TimeoutAction, WorkerFlowMode};
    use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
    use crate::net::managed_socket::ManagedSocket;
    use crate::net::packet_transaction::admission_test_support::test_config;
    use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use crate::net::packet_transaction::packet_admission::SocketLeg;
    use crate::net::packet_transaction::receive_return::{
        ReceiveBufferOwnerV1, ReceiveBufferPoolV1,
    };
    use crate::net::sock_mgr::ReceiverRegistryV1;
    use crate::stats::Stats;
    use crate::test_timing::SOCKET_IO_TEST_WAIT;
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_socket_policy::v1::{
        PeerVerification, ProtocolPolicyIntent, SocketRole,
        resolve_socket_policy_with_protocol_intent,
    };
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::mem::ManuallyDrop;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-evidence|receive-before-publication-admission|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::receive::poll::admission_tests::publication_contention_preserves_queued_datagram_and_receive_authority"]
    #[doc = "pkthere-allocation-supplement|receive-before-publication-admission"]
    fn publication_contention_preserves_queued_datagram_and_receive_authority() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket
            .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
            .unwrap();
        let address = socket.local_addr().unwrap().as_socket().unwrap();
        let managed =
            ManagedSocket::from_unconnected(socket, PeerVerification::RequirePeerAddr, address)
                .unwrap();
        managed.configure_worker_io_lanes(1).unwrap();
        managed
            .bind_authority_identity(SocketRole::Upstream, 0, 1, false)
            .unwrap();
        let mut registry = ReceiverRegistryV1::new(&managed);
        let mut receiver = ManuallyDrop::new(Some(registry.claim(0).unwrap().activate().unwrap()));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sender.send_to(b"retained-in-kernel", address).unwrap();
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let flow = FlowRuntimeStateV1::new();
        let cfg = test_config(IcmpReplyIdRequest::Default);
        let stats = Stats::new(usize::MAX, false).unwrap();
        let mut recorder = stats.try_recorder(usize::MAX).unwrap();
        let mut buffers = ManuallyDrop::new(ReceiveBufferPoolV1::new(1).unwrap());
        buffers
            .push_local(ReceiveBufferOwnerV1::create())
            .unwrap_or_else(|_| panic!("seed receive storage"));
        let mut context = ReceivePacketContext {
            cfg: &cfg,
            worker_id: 0,
            flow_lane: FlowReaderLane::for_worker(0, WorkerFlowMode::SharedFlow),
            c2u: false,
            socket_leg: SocketLeg::UpstreamFacing,
            proto: SupportedProtocol::UDP,
            receive_policy: resolve_socket_policy_with_protocol_intent(
                SocketRole::Upstream,
                ProtocolPolicyIntent::Udp,
                Type::DGRAM,
                TimeoutAction::Drop,
                false,
                Domain::IPV4,
            ),
            stats: &mut recorder,
            flow_state: &flow,
            wake: &wake,
            wait: SOCKET_IO_TEST_WAIT,
            timing_wait: None,
            receive_start_gate: None,
        };
        let prepared = receiver
            .as_mut()
            .unwrap()
            .prepare_for_flow_admission()
            .unwrap();
        std::thread::scope(|scope| {
            let (claimed_tx, claimed_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let writer_flow = &flow;
            scope.spawn(move || {
                let writer = writer_flow.try_reserve_client_flow().unwrap();
                claimed_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                writer.cancel_unpublished().unwrap();
            });
            claimed_rx.recv().unwrap();
            let (first, allocations) = count_allocations(|| {
                begin_receive(&mut receiver, &mut buffers, &mut context, prepared)
                    .unwrap_or_else(|_| panic!("receive admission failed"))
            });
            let idle = first.is_err();
            drop(first);
            release_tx.send(()).unwrap();
            assert!(
                idle,
                "a closed flow gate must not consume the queued datagram"
            );
            assert_eq!(allocations, 0);
        });
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let origin = Instant::now() - period * 2;
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, origin), origin)
                .unwrap();
        context.receive_start_gate =
            Some(schedule.packet_stage_budget().receive_start_gate().unwrap());
        let prepared = receiver
            .as_mut()
            .unwrap()
            .prepare_for_flow_admission()
            .unwrap();
        let (gated, allocations) = count_allocations(|| {
            begin_receive(&mut receiver, &mut buffers, &mut context, prepared)
                .unwrap_or_else(|_| panic!("post-wait gate failed"))
        });
        assert!(
            matches!(gated, Err(super::PollReceiveStatus::Timeout)),
            "late readiness must not consume the kernel datagram"
        );
        drop(gated);
        assert_eq!(allocations, 0);
        assert!(
            context.receive_start_gate.is_none(),
            "gate is consumed exactly once"
        );
        let prepared = receiver
            .as_mut()
            .unwrap()
            .prepare_for_flow_admission()
            .unwrap();
        let Ok((receive, permit)) =
            begin_receive(&mut receiver, &mut buffers, &mut context, prepared)
                .unwrap_or_else(|_| panic!("admitted receive failed"))
        else {
            panic!("contention consumed the datagram before admission");
        };
        let receive = receive.without_control();
        assert_eq!(receive.bytes(), b"retained-in-kernel");
        let writer_blocked = std::thread::scope(|scope| {
            scope
                .spawn(|| match flow.try_reserve_client_flow() {
                    Err(_) => true,
                    Ok(writer) => {
                        writer.cancel_unpublished().unwrap();
                        false
                    }
                })
                .join()
                .unwrap()
        });
        assert!(
            writer_blocked,
            "receive must retain its exact flow authority through classification"
        );
        receive
            .bind_reject_before_classification(context.stats)
            .terminalize()
            .unwrap();
        permit.release();
        flow.try_reserve_client_flow()
            .unwrap()
            .cancel_unpublished()
            .unwrap();
        sender.send_to(b"new-socket-epoch", address).unwrap();
        let receiver_owner = receiver.as_mut().unwrap();
        let prepared = receiver_owner.prepare_for_flow_admission().unwrap();
        let old_readiness = receiver_owner
            .wait_until_readable_or_wake(prepared, &wake, SOCKET_IO_TEST_WAIT)
            .unwrap();
        managed
            .connect_unconnected(sender.local_addr().unwrap())
            .unwrap();
        assert!(
            matches!(
                old_readiness.revalidate(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ),
            "a readiness hint cannot authorize a different socket epoch"
        );
        let prepared = receiver
            .as_mut()
            .unwrap()
            .prepare_for_flow_admission()
            .unwrap();
        let Ok((receive, permit)) =
            begin_receive(&mut receiver, &mut buffers, &mut context, prepared)
                .unwrap_or_else(|_| panic!("new epoch receive failed"))
        else {
            panic!("stale readiness consumed the queued datagram");
        };
        let receive = receive.without_control();
        assert_eq!(receive.bytes(), b"new-socket-epoch");
        receive
            .bind_reject_before_classification(context.stats)
            .terminalize()
            .unwrap();
        permit.release();
        buffers.pop().unwrap().retire_terminal();
        let (result, retired) = receiver.take().unwrap().retire().into_parts();
        result.unwrap();
        retired.unwrap().retire_control_plane().unwrap();
        registry.retire_control_plane().unwrap();
    }
}

fn begin_receive<'state, 'pool>(
    socket: &mut std::mem::ManuallyDrop<Option<ActivatedReceiverClaimV1>>,
    buffers: &'pool mut std::mem::ManuallyDrop<ReceiveBufferPoolV1>,
    context: &mut ReceivePacketContext<'state, '_, '_>,
    prepared_receiver: PreparedReceiverClaimV1,
) -> Result<InitialReceiveOutcomeV1<'state, 'pool>, ServingReceiveErrorV1> {
    record_receive_wait_phase();
    let readiness =
        match wait_for_receive_readiness(socket, prepared_receiver, context)?.into_readable() {
            Ok(readiness) => readiness,
            Err(status) => return Ok(Err(status)),
        };
    if let Some(gate) = context.receive_start_gate.take()
        && gate.clock.sample() >= gate.latest_start
    {
        // Readiness is not receipt. Bytes remain in the kernel and no userland
        // packet, buffer or stats obligation has been minted for them.
        readiness.release();
        return Ok(Err(PollReceiveStatus::Timeout));
    }
    // Readiness waits hold no topology authority. Once readable, acquire the
    // exact flow before consuming any kernel datagram, and retain that permit
    // through classification. A concurrent publisher can then either win
    // before the syscall (leaving the packet queued) or wait for this receive;
    // it cannot turn an already-consumed datagram into a synthetic timeout.
    let flow_read = match context.flow_state.try_topology_read(context.flow_lane) {
        Ok(flow_read) => flow_read,
        Err(error) if !error.class().is_fatal() => {
            readiness.release();
            return Ok(Err(PollReceiveStatus::Timeout));
        }
        Err(_) => {
            readiness.release();
            return Err(ServingReceiveErrorV1::internal(
                serving::ServingReceiveInternalFailureV1::TopologyAdmission,
                io::Error::from(io::ErrorKind::WouldBlock),
            ));
        }
    };
    let readiness = match readiness.revalidate() {
        Ok(readiness) => readiness,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            flow_read.release();
            return Ok(Err(PollReceiveStatus::Timeout));
        }
        Err(error) => {
            flow_read.release();
            return Err(ServingReceiveErrorV1::socket(
                context.receive_policy,
                false,
                PacketReceive,
                error,
            ));
        }
    };
    let connected = readiness.connected();
    let syscall = context.receive_policy.receive_syscall(connected);
    let buffer = match serving::claim_receive_buffer_v1(buffers) {
        Ok(serving::ReceiveBufferClaimV1::Claimed(buffer)) => buffer,
        Ok(serving::ReceiveBufferClaimV1::Unavailable) => {
            readiness.release();
            flow_read.release();
            return Ok(Err(PollReceiveStatus::Received));
        }
        Err(error) => {
            readiness.release();
            flow_read.release();
            return Err(error);
        }
    };
    match buffer
        .bind_syscall(
            readiness,
            context.stats,
            syscall,
            context.receive_policy.receive_oversize,
        )
        .execute()
    {
        ReceiveSyscallOutcomeV1::Received(receive) => Ok(Ok((receive, flow_read))),
        ReceiveSyscallOutcomeV1::Unavailable => {
            flow_read.release();
            Ok(Err(PollReceiveStatus::Received))
        }
        ReceiveSyscallOutcomeV1::SocketFailure(error) => {
            flow_read.release();
            Err(ServingReceiveErrorV1::socket(
                context.receive_policy,
                connected,
                PacketReceive,
                error,
            ))
        }
        ReceiveSyscallOutcomeV1::StatsFailure => {
            flow_read.release();
            Err(ServingReceiveErrorV1::internal(
                serving::ServingReceiveInternalFailureV1::StatsFrontierPublication,
                io::Error::from(io::ErrorKind::Other),
            ))
        }
    }
}

impl super::PacketReceiver {
    pub(crate) fn poll_receive<'state, 'stats, 'pool>(
        &'pool mut self,
        mut context: ReceivePacketContext<'state, 'stats, '_>,
        prepared_receiver: PreparedReceiverClaimV1,
        handles: &WorkerSocketBundleV1,
    ) -> Result<PollReceiveOutcome<'state, 'pool>, ServingReceiveErrorV1> {
        let (receive, flow_read) = match begin_receive(
            &mut self.socket,
            &mut self.buffers,
            &mut context,
            prepared_receiver,
        )? {
            Err(status) => {
                return Ok(PollReceiveOutcome::idle(status));
            }
            Ok(received) => received,
        };
        checkpoint(context.c2u, ReceiveCompleted);
        let receive = if context.proto == SupportedProtocol::ICMP {
            match context.flow_state.reserve_control_observation(
                context.flow_lane.index(),
                flow_read.transaction_epoch(),
                context.c2u,
            ) {
                // Bind the backend receive evidence immediately.  Every exit
                // below this point therefore owns a received observation and
                // must consume it through rejection or classification; it
                // cannot misreport an observed packet as receive-unavailable.
                Ok(reservation) => receive.bind_control(reservation),
                Err(error) => {
                    flow_read.release();
                    receive.bind_no_send(context.stats).terminalize();
                    return Err(ServingReceiveErrorV1::internal(
                        serving::ServingReceiveInternalFailureV1::ControlObservationReservation,
                        error,
                    ));
                }
            }
        } else {
            receive.without_control()
        };
        // Continue with the timestamp carried by the exact bound receive,
        // rather than a detached caller-owned copy.
        let received_at = receive.received_at();
        let topology_epoch = receive.topology_epoch();
        let receiver_generation = self
            .socket
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive socket owner was retired during polling",
                )
            })
            .generation();
        let flow_snapshot = match context.flow_state.admission_snapshot_with_read(&flow_read) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if error.class().is_fatal() {
                    publish_process_fatal_static("receive admission snapshot failed");
                }
                context.stats.stale_authority_drop(context.c2u);
                if let Err(rejection_error) = receive
                    .bind_reject_before_classification(context.stats)
                    .terminalize()
                {
                    flow_read.release();
                    return Err(ServingReceiveErrorV1::internal(
                        serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
                        rejection_error,
                    ));
                }
                flow_read.release();
                return Ok(ReceiveOutcome::empty().into_received_poll());
            }
        };
        let mut receive_context = match context.socket_leg {
            SocketLeg::ClientFacing => client_receive_context(context.cfg, handles, &flow_snapshot),
            SocketLeg::UpstreamFacing => upstream_receive_context(handles, &flow_snapshot),
        };
        let observed_authority = ReceiveAuthority::capture_observed(
            handles,
            context.socket_leg,
            flow_read.transaction_epoch(),
            receiver_generation,
            topology_epoch,
        );
        if !observed_authority_is_current(
            &self.socket,
            &context,
            handles,
            &observed_authority,
            topology_epoch,
        ) {
            context.stats.stale_authority_drop(context.c2u);
            if let Err(error) = receive
                .bind_reject_before_classification(context.stats)
                .terminalize()
            {
                flow_read.release();
                return Err(ServingReceiveErrorV1::internal(
                    serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
                    error,
                ));
            }
            flow_read.release();
            return Ok(ReceiveOutcome::empty().into_received_poll());
        }
        // Admission binds receive evidence to the exact transaction epoch.
        let length = receive.bytes().len();
        let trace = match serving::next_packet_trace(
            &mut self.next_packet_id,
            context.worker_id,
            context.c2u,
        ) {
            Ok(trace) => trace,
            Err(error) => {
                if let Err(rejection_error) = receive
                    .bind_reject_before_classification(context.stats)
                    .terminalize()
                {
                    flow_read.release();
                    return Err(ServingReceiveErrorV1::internal(
                        serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
                        rejection_error,
                    ));
                }
                flow_read.release();
                return Err(error);
            }
        };
        let bytes = receive.bytes();
        receive_context.socket.connected = receive.connected();
        let admission = admit_received_packet_with_dump(
            PacketDumpAdmissionContext {
                cfg: context.cfg,
                trace,
                spec: receive_context,
                received_at,
            },
            bytes,
            receive.source(),
            &mut self.authenticated_frame_budget,
            &mut self.packet_dump_detail_budget,
        );
        let ReceivedPacketAdmission {
            admission,
            authenticated_work_charged,
            deferred_dump,
        } = admission;
        if let Some(packet_dump) = deferred_dump {
            packet_dump.emit(context.cfg, bytes);
        }
        let admission = match admission {
            Some(Ok(admitted)) => match admitted.into_owned(bytes) {
                Ok(admitted) => Some(Ok(admitted)),
                Err(error) => {
                    if let Err(rejection_error) = receive
                        .bind_reject_before_classification(context.stats)
                        .terminalize()
                    {
                        flow_read.release();
                        return Err(ServingReceiveErrorV1::internal(
                            serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
                            rejection_error,
                        ));
                    }
                    flow_read.release();
                    return Err(ServingReceiveErrorV1::internal(
                        serving::ServingReceiveInternalFailureV1::PacketOwnership,
                        error,
                    ));
                }
            },
            Some(Err(rejected)) => Some(Err(rejected)),
            None => None,
        };
        let receive = match admission.as_ref() {
            Some(Ok(admitted)) => receive.classify_owned_admitted(admitted, &flow_snapshot),
            Some(Err(_)) | None => receive.classify_unadmitted(),
        };
        if receive.classification_failed() {
            return Err(BoundClassificationFailureFinalityV1::bind(
                receive,
                context.stats,
                flow_read,
            )
            .terminalize());
        }
        let admission = match admission {
            Some(admission) => admission,
            None => {
                context.stats.icmp_abuse_budget_drop(context.c2u);
                BoundReceiveRejectionFinalityV1::bind(receive, context.stats, flow_read)
                    .terminalize()?;
                return Ok(ReceiveOutcome::empty().into_received_poll());
            }
        };
        match admission {
            Ok(admitted) => {
                #[cfg(any(test, feature = "authority-audit"))]
                record_packet_admission(context.c2u);
                let admitted_view = admitted.borrow(receive.bytes());
                let packet_flow_snapshot = flow_snapshot.for_packet(
                    admitted_view
                        .event
                        .icmp_meta()
                        .map(|meta| meta.session_id()),
                );
                let admitted_identity = AdmittedPacketIdentityV1::from_admission(
                    context.c2u,
                    &observed_authority,
                    &packet_flow_snapshot,
                    &admitted_view,
                );
                let (receive, control_observation) =
                    receive.transfer_to_admitted_packet().into_exact_parts();
                Ok(ReceiveOutcome::packet(ReceivedWirePacket {
                    length,
                    received_at,
                    admitted,
                    admitted_identity,
                    receive,
                    authority: observed_authority,
                    flow_snapshot: packet_flow_snapshot,
                    flow_read: Some(flow_read),
                    control_observation,
                })
                .into_received_poll())
            }
            Err(ReceiveNoise(reason)) => {
                BoundReceiveRejectionFinalityV1::bind(receive, context.stats, flow_read)
                    .terminalize()?;
                Ok(
                    ReceiveOutcome::diagnostic(DeferredReceiveDiagnostic::ReceiveNoise {
                        trace,
                        reason,
                    })
                    .into_received_poll(),
                )
            }
            Err(Filtered(rejected)) => FilteredReceiveV1 {
                authenticated_frame_budget: &mut self.authenticated_frame_budget,
                rejection_log_limiter: &mut self.rejection_log_limiter,
                stats: context.stats,
                c2u: context.c2u,
                socket_leg: context.socket_leg,
                receive,
                rejection_context: RejectionLogContext::capture(receive_context),
                flow_read,
                rejected,
                authenticated_work_charged,
                received_at,
                trace,
            }
            .terminalize(),
        }
    }
}

#[inline]
fn record_receive_wait_phase() {
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(ReceiveWait);
}

#[must_use = "classification failure must terminalize its exact receive and flow owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundClassificationFailureFinalityV1<'pool, 'state, 'stats> {
    receive: BoundClassifiedReceiveRejectionV1<'pool, 'state, 'stats>,
    flow_read: FlowTopologyReadPermitV1<'state>,
}

impl<'pool, 'state, 'stats> BoundClassificationFailureFinalityV1<'pool, 'state, 'stats> {
    fn bind(
        receive: ClassifiedReceivedBufferObservationV1<'pool, 'state>,
        stats: &'stats mut StatsRecorder,
        flow_read: FlowTopologyReadPermitV1<'state>,
    ) -> Self {
        Self {
            receive: receive.bind_classification_failure(stats),
            flow_read,
        }
    }

    fn terminalize(self) -> ServingReceiveErrorV1 {
        let Self { receive, flow_read } = self;
        let error = match receive.terminalize() {
            Err(error) => error,
            Ok(()) => fatal_invariant_or_shutdown_static(
                "failed receive classification terminalized as success",
            ),
        };
        flow_read.release();
        ServingReceiveErrorV1::internal(
            serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
            error,
        )
    }
}

#[must_use = "receive rejection must terminalize its exact receive and flow owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundReceiveRejectionFinalityV1<'pool, 'state, 'stats> {
    receive: BoundClassifiedReceiveRejectionV1<'pool, 'state, 'stats>,
    flow_read: FlowTopologyReadPermitV1<'state>,
}

impl<'pool, 'state, 'stats> BoundReceiveRejectionFinalityV1<'pool, 'state, 'stats> {
    fn bind(
        receive: ClassifiedReceivedBufferObservationV1<'pool, 'state>,
        stats: &'stats mut StatsRecorder,
        flow_read: FlowTopologyReadPermitV1<'state>,
    ) -> Self {
        Self {
            receive: receive.bind_rejection(stats),
            flow_read,
        }
    }

    fn terminalize(self) -> Result<(), ServingReceiveErrorV1> {
        let Self { receive, flow_read } = self;
        let result = receive.terminalize();
        flow_read.release();
        result.map_err(|error| {
            ServingReceiveErrorV1::internal(
                serving::ServingReceiveInternalFailureV1::ControlObservationClassification,
                error,
            )
        })
    }
}

#[must_use = "filtered receive finality must consume its exact receive and flow owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct FilteredReceiveV1<'owner, 'state, 'pool> {
    authenticated_frame_budget: &'owner mut super::AuthenticatedFrameBudget,
    rejection_log_limiter: &'owner mut super::RejectionLogLimiter,
    stats: &'owner mut StatsRecorder,
    c2u: bool,
    socket_leg: SocketLeg,
    receive: ClassifiedReceivedBufferObservationV1<'pool, 'state>,
    flow_read: FlowTopologyReadPermitV1<'state>,
    rejected: RejectedPacket,
    authenticated_work_charged: bool,
    received_at: Instant,
    trace: PacketTraceId,
    rejection_context: RejectionLogContext,
}

impl<'state, 'pool> FilteredReceiveV1<'_, 'state, 'pool> {
    fn terminalize(self) -> Result<PollReceiveOutcome<'state, 'pool>, ServingReceiveErrorV1> {
        let Self {
            authenticated_frame_budget,
            rejection_log_limiter,
            stats,
            c2u,
            socket_leg,
            receive,
            flow_read,
            rejected,
            authenticated_work_charged,
            received_at,
            trace,
            rejection_context,
        } = self;
        if !authenticated_work_charged
            && rejected.reason.consumes_authenticated_work()
            && !authenticated_frame_budget.take(received_at)
        {
            stats.icmp_abuse_budget_drop(c2u);
            return match BoundReceiveRejectionFinalityV1::bind(receive, stats, flow_read)
                .terminalize()
            {
                Ok(()) => Ok(
                    ReceiveOutcome::diagnostic(DeferredReceiveDiagnostic::RateLimited { trace })
                        .into_received_poll(),
                ),
                Err(error) => Err(error),
            };
        }
        let log = match rejection_log_limiter.decide(rejected.reason, received_at) {
            RejectionLogDecision::Log => DeferredRejectionLog::Packet {
                context: rejection_context,
            },
            RejectionLogDecision::Suppress => DeferredRejectionLog::None,
            RejectionLogDecision::LogSuppressionSummary(suppressed) => {
                DeferredRejectionLog::SuppressionSummary { suppressed }
            }
        };
        match BoundReceiveRejectionFinalityV1::bind(receive, stats, flow_read).terminalize() {
            Ok(()) => Ok(
                ReceiveOutcome::diagnostic(DeferredReceiveDiagnostic::Rejected {
                    trace,
                    c2u,
                    role: socket_leg,
                    rejected,
                    log,
                })
                .into_received_poll(),
            ),
            Err(error) => Err(error),
        }
    }
}
