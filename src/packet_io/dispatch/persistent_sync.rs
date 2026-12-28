//! Retained worker-local send custody. No serving guard crosses an iteration.
use super::RetainedPreparedDataProtocolV1;
use super::send_outcome::PacketSendEventIdentityV1;
use super::sync_custody::{IdleSyncCustodyV1, PersistentSyncTerminalV1};
use super::{PersistentSyncBackendCompletionV1, RetainedDataPayloadSendOutputV1};
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::cli::RuntimeConfig;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::flow_state::PacketFlowSnapshot;
use crate::flow_state::WorkerFlowSharedV1;
#[cfg(test)]
use crate::net::icmp_sequence::OutboundDataSendIdentityV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::PipelineStage::{AfterSend, BeforeSend};
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::pacing::{
    IcmpPacketStageBudgetV1, IcmpPacketStageV1, IcmpRealtimeScheduleErrorV1, IcmpSlotPollV1,
    IcmpTimingCaptureV1,
};
use crate::net::packet_transaction::pipeline_checkpoint;
use crate::net::packet_transaction::send_capability::WorkerRouteIdentityV1;
use crate::net::packet_transaction::{
    IcmpRealtimeScheduleV1, PacketContext, StableForwardPermitV1, StableSendV1,
    WorkerSendCapabilityV1, WorkerSyncPayloadFinalityV1,
};
use crate::net::payload::{PayloadEvent, prepare_outbound_data_event};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use socket2::SockAddr;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[must_use = "persistent packet and slot must submit or cancel together"]
pub(in crate::net::packet_transaction) struct PersistentDataSendV1<'anchor> {
    idle: ManuallyDrop<Option<IdleSyncCustodyV1>>,
    protocol: ManuallyDrop<Option<RetainedPreparedDataProtocolV1<'anchor>>>,
    route: WorkerRouteIdentityV1,
    destination: SockAddr,
    event: PacketSendEventIdentityV1,
    received_at: Instant,
    expires_at: Option<Instant>,
    _worker_local: PhantomData<Rc<()>>,
}

#[must_use = "actual backend completion retains its exact common custody"]
pub(super) struct CompletedPersistentDataCustodyV1 {
    idle: ManuallyDrop<Option<IdleSyncCustodyV1>>,
}

impl CompletedPersistentDataCustodyV1 {
    pub(super) fn into_idle(mut self) -> IdleSyncCustodyV1 {
        self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("completed data lost exact common custody")
        })
    }
}

impl Drop for CompletedPersistentDataCustodyV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-completed-persistent-data|drop"]
    fn drop(&mut self) {
        if self.idle.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

pub(in crate::net::packet_transaction) struct PersistentPreparationResourcesV1<
    'anchor,
    'flow,
    'send,
> {
    pub(in crate::net::packet_transaction) anchor: &'anchor WorkerIcmpSequenceCapabilityV1,
    pub(in crate::net::packet_transaction) flow_state: &'anchor WorkerFlowSharedV1,
    pub(in crate::net::packet_transaction) client_sequence: &'send WorkerIcmpSequenceCapabilityV1,
    pub(in crate::net::packet_transaction) snapshot: PacketFlowSnapshot,
    pub(in crate::net::packet_transaction) permit: StableForwardPermitV1<'flow>,
    pub(in crate::net::packet_transaction) handles: &'send WorkerSocketBundleV1,
    pub(in crate::net::packet_transaction) send: &'send mut WorkerSendCapabilityV1,
    pub(in crate::net::packet_transaction) cfg: &'send RuntimeConfig,
    pub(in crate::net::packet_transaction) finality: WorkerSyncPayloadFinalityV1<'send>,
}

impl Drop for RetainedPreparedDataProtocolV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-retained-prepared-data-protocol|drop"]
    fn drop(&mut self) {
        if self.protocol.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

impl<'anchor> RetainedPreparedDataProtocolV1<'anchor> {
    pub(in crate::net::packet_transaction) fn cancel(mut self) {
        self.protocol
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained framing lost protocol"))
            .cancel();
    }
}

impl Drop for PersistentDataSendV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-persistent-sync-send|drop"]
    fn drop(&mut self) {
        if self.protocol.is_some() || self.idle.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

impl<'anchor> PersistentDataSendV1<'anchor> {
    #[cfg(test)]
    pub(super) fn send_identity_for_test(&self) -> OutboundDataSendIdentityV1 {
        self.protocol
            .as_ref()
            .expect("prepared framing")
            .protocol
            .as_ref()
            .expect("retained protocol")
            .send_identity_for_test()
            .expect("retained request identity")
    }

    pub(super) fn idle_resources(&mut self) -> &mut IdleSyncCustodyV1 {
        self.idle.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared custody lost resource owner")
        })
    }
    pub(in crate::net::packet_transaction) fn packet_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        Option<IcmpPacketStageBudgetV1<'_>>,
    ) {
        let idle = self.idle.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared custody lost pending queue")
        });
        let resources = &mut **idle;
        let schedule = resources
            .schedule
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("prepared custody lost slot"));
        (&mut resources.pending, Some(schedule.packet_stage_budget()))
    }
    pub(in crate::net::packet_transaction) fn pending(&self) -> &PendingIcmpDatagramV1 {
        &self
            .idle
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("prepared custody lost pending queue")
            })
            .pending
    }
    pub(in crate::net::packet_transaction) fn requires_immediate_service(
        &mut self,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule()
            .poll(now)
            .map(|poll| !matches!(poll, IcmpSlotPollV1::BeforeGuard { .. }))
    }
    pub(in crate::net::packet_transaction) fn prepare(
        mut idle: IdleSyncCustodyV1,
        resources: PersistentPreparationResourcesV1<'anchor, '_, '_>,
    ) -> Result<Self, PersistentSyncTerminalV1> {
        let PersistentPreparationResourcesV1 {
            anchor,
            flow_state,
            client_sequence,
            snapshot,
            permit,
            handles,
            send,
            cfg,
            finality,
        } = resources;
        idle.schedule
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("preparation lost timing owner"))
            .timing_capture()
            .preparation_started();
        let task = idle
            .pending
            .bind_due_attempt()
            .finalize_before_prepare(finality, cfg)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("persistent preparation lost exact pending task")
            });
        if idle.prepared_task.is_some() {
            fatal_invariant_or_shutdown_static("preparation overwrote exact packet task");
        }
        idle.prepared_task = Some(task);
        let freshness = Duration::from_millis(cfg.buffered_datagram_freshness_ms);
        let now = Instant::now();
        let Some(session) = snapshot.upstream_transmit_session_id else {
            permit.release();
            return Err(Self::cancel_unprepared(idle));
        };
        let Some(cadence_destination) = handles
            .route
            .listener
            .listener_flow
            .outbound_destination()
            .map(|endpoint| endpoint.id())
        else {
            permit.release();
            return Err(Self::cancel_unprepared(idle));
        };
        let task = idle.prepared_task.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("preparation lost stored packet task")
        });
        let event = task.payload().map_or_else(
            || PayloadEvent::cadence_packet(cadence_destination, 0, session),
            |packet| packet.as_event(),
        );
        let event_identity = PacketSendEventIdentityV1::from_event(&event);
        let received_at = task.payload().map_or(now, |packet| packet.received_at());
        let expires_at = if task.payload().is_some() {
            let Some(expires) = received_at.checked_add(freshness) else {
                permit.release();
                return Err(Self::cancel_unprepared(idle));
            };
            Some(expires)
        } else {
            None
        };
        let route = send.publication_identity();
        let prepared = match prepare_outbound_data_event(
            &event,
            send.route.icmp_header_id,
            true,
            send.route.icmp_source_id(),
            Some(session),
            None,
            anchor,
        ) {
            Ok(prepared) => prepared,
            Err(_) => {
                permit.release();
                return Err(Self::cancel_unprepared(idle));
            }
        };
        let lease = match send.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(_) => {
                permit.release();
                return Err(Self::cancel_unprepared(idle));
            }
        };
        let destination = lease.destination.clone();
        let source_ip = lease.source_ip;
        let transport_publication = lease.relay_transport_publication.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "persistent C2U send lost its acquired relay socket publication",
            )
        });
        let stable = match StableSendV1::new(permit)
            .acquire_socket(lease.socket)
            .reserve_protocol(prepared.bind_protocol(true, false))
        {
            Ok(stable) => stable,
            Err(_) => return Err(Self::cancel_unprepared(idle)),
        };
        let retained = stable
            .bind_packet_relay_reply(
                flow_state,
                client_sequence,
                transport_publication,
                received_at,
                freshness,
            )
            .and_then(|bound| {
                bound.retain_prepared(
                    &destination,
                    handles.route.upstream.policy.send_policy,
                    source_ip,
                )
            });
        let retained = match retained {
            Ok(retained) => retained,
            Err(_) => return Err(Self::cancel_unprepared(idle)),
        };
        idle.schedule
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("persistent preparation lost schedule")
            })
            .bind_retained_preparation();
        idle.prepared_snapshot = Some(snapshot);
        Ok(Self {
            idle: ManuallyDrop::new(Some(idle)),
            protocol: ManuallyDrop::new(Some(retained)),
            route,
            destination,
            event: event_identity,
            received_at,
            expires_at,
            _worker_local: PhantomData,
        })
    }

    fn cancel_unprepared(mut idle: IdleSyncCustodyV1) -> PersistentSyncTerminalV1 {
        let mut returned = None;
        let now = Instant::now();
        let mut schedule = idle.schedule.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("unprepared cancellation lost schedule")
        });
        if let Ok(IcmpSlotPollV1::Missed { slot }) = schedule.poll(now) {
            schedule
                .acknowledge_missed_slot(slot, now)
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static("unprepared slot finality failed")
                });
            idle.schedule = Some(schedule);
            return PersistentSyncTerminalV1::cancelled(idle);
        }
        let _terminal = schedule
            .claim_due_owned_or_restore(now, &mut returned)
            .unwrap_or_else(|_| fatal_invariant_or_shutdown_static("unprepared slot claim failed"))
            .complete_backend_preparation_rejected()
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("unprepared slot terminal failed")
            });
        idle.schedule = Some(returned.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("unprepared slot missing returned schedule")
        }));
        PersistentSyncTerminalV1::cancelled(idle)
    }

    pub(in crate::net::packet_transaction) fn permits_packet_stage(
        &mut self,
        stage: IcmpPacketStageV1,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule().permits_packet_stage(stage, now)
    }

    pub(in crate::net::packet_transaction) fn wait_before_guard(
        &mut self,
        now: Instant,
    ) -> Result<Duration, IcmpRealtimeScheduleErrorV1> {
        self.schedule().retained_wait_before_guard(now)
    }

    pub(in crate::net::packet_transaction) fn cancel(mut self) -> PersistentSyncTerminalV1 {
        self.protocol
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("persistent cancellation lost protocol")
            })
            .cancel();
        let mut idle = self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent cancellation lost pending queue")
        });
        let schedule = idle
            .schedule
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("persistent cancellation lost slot")
            })
            .cancel_retained_preparation();
        idle.schedule = Some(schedule);
        PersistentSyncTerminalV1::cancelled(idle)
    }

    pub(super) fn timing_capture(&mut self) -> &mut IcmpTimingCaptureV1 {
        self.schedule().timing_capture()
    }

    fn schedule(&mut self) -> &mut IcmpRealtimeScheduleV1 {
        self.idle_resources().schedule.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained data lost timing owner")
        })
    }

    pub(in crate::net::packet_transaction) fn execute(
        self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        self.execute_with_revalidation::<false, false>(context, handles, send)
    }

    #[cfg(all(test, loom))]
    pub(super) fn execute_without_snapshot_revalidation_for_model(
        self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        self.execute_with_revalidation::<true, false>(context, handles, send)
    }

    #[cfg(all(test, loom))]
    pub(super) fn execute_requiring_publication_epoch_for_model(
        self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        self.execute_with_revalidation::<false, true>(context, handles, send)
    }

    fn execute_with_revalidation<const WEAK: bool, const REQUIRE_PUBLICATION_EPOCH: bool>(
        mut self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        self.timing_capture().revalidation_started();
        if self
            .expires_at
            .is_some_and(|deadline| Instant::now() > deadline)
        {
            self.timing_capture().observed_expiry();
            return self.cancel();
        }
        let read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(_) => {
                self.timing_capture().observed_topology_unavailable();
                return self.cancel();
            }
        };
        let snapshot = context
            .flow_state
            .admission_snapshot_with_read(&read)
            .map(|snapshot| snapshot.for_packet(None));
        let route = send.publication_identity();
        let prepared_snapshot = self.idle_resources().prepared_snapshot.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent backend lost prepared flow snapshot")
        });
        if (!WEAK
            && snapshot.as_ref().map_or(true, |snapshot| {
                !snapshot.same_prepared_send_identity(&prepared_snapshot)
                    || (REQUIRE_PUBLICATION_EPOCH && *snapshot != prepared_snapshot)
            }))
            || route.evidence != self.route.evidence
            || route.destination != self.route.destination
        {
            self.timing_capture().observed_identity_invalidation();
            read.release();
            return self.cancel();
        }
        let permit = StableForwardPermitV1::for_upstream_packet(read, &prepared_snapshot, handles);
        if !WEAK && permit.validate(context.flow_state, handles).is_err() {
            self.timing_capture().observed_identity_invalidation();
            permit.release();
            return self.cancel();
        }
        self.timing_capture().revalidation_completed();
        let lease = match send.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(_) => {
                self.timing_capture().observed_descriptor_unavailable();
                permit.release();
                return self.cancel();
            }
        };
        let idle = self.idle.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent backend lost resource owner")
        });
        let resources = &mut **idle;
        let task = resources.prepared_task.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent backend lost packet")
        });
        let event = task.payload().map(|packet| packet.as_event());
        let payload = match &event {
            Some(PayloadEvent::UserPayload { bytes, .. }) => *bytes,
            _ => &[],
        };
        let mut protocol = self.protocol.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent backend lost protocol")
        });
        let slices = protocol.frame.slices(payload);
        let schedule = resources.schedule.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent backend lost schedule")
        });
        pipeline_checkpoint(true, BeforeSend);
        let (backend, deferred, submission) = protocol
            .protocol
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained backend lost protocol"))
            .resume()
            .bind_realtime_backend(
                lease.socket,
                schedule.socket_worker_lane(),
                schedule.transmit_direction(),
                slices.as_slice(),
                &self.destination,
                &mut resources.schedule,
            )
            .execute();
        pipeline_checkpoint(true, AfterSend);
        permit.release();
        let task = resources.prepared_task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent terminal lost packet")
        });
        let trace = task.payload().and_then(|payload| payload.trace());
        let attempt = PersistentSyncBackendCompletionV1 {
            task: ManuallyDrop::new(Some(task)),
            backend: ManuallyDrop::new(Some(RetainedDataPayloadSendOutputV1 {
                backend,
                deferred,
                submission: Some(submission),
            })),
            event: self.event,
            destination: self.destination.clone(),
            received_at: self.received_at,
            trace,
        }
        .finish(&mut PacketContext::new(
            context.worker_id,
            context.t_start,
            Instant::now(),
            context.cfg,
            context.stats,
            context.flow_state,
        ));
        let mut idle = self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("persistent completion lost pending queue")
        });
        idle.prepared_snapshot = None;
        if idle.terminal_attempt.is_some() {
            fatal_invariant_or_shutdown_static("persistent terminal overwrote unfinished backend");
        }
        idle.terminal_attempt = Some(attempt);
        PersistentSyncTerminalV1::submitted_retained(CompletedPersistentDataCustodyV1 {
            idle: ManuallyDrop::new(Some(idle)),
        })
    }
}

#[cfg(all(test, not(loom)))]
mod owner_miri_tests {
    use super::super::super::send_capability::WorkerRouteIdentityV1;
    use super::super::prepared_custody::PersistentSyncSendV1;
    use super::super::sync_custody::prepared_owner_test_support::MiriCustodyGraphV1;
    use super::{PersistentDataSendV1, RetainedPreparedDataProtocolV1};
    #[cfg(not(miri))]
    use crate::allocation_test_support::{count_allocations, count_deallocations};
    use crate::cli::IcmpReplyIdRequest;
    use crate::cli::SupportedProtocol::ICMP;
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::ClientFlowKey;
    use crate::flow_state::{FlowRuntimeStateV1, activate_upstream_session};
    use crate::net::framing_shim::SessionId;
    use crate::net::icmp_sequence::{IcmpSequenceArenaOwnerV1, install_outbound_request_session};
    use crate::net::packet_transaction::admission_test_support::test_config;
    use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use crate::net::packet_transaction::{
        AdmittedPacketIdentityV1, ReceiveBufferLocalReturnsV1, StableProtocolReservationV1,
        WorkerSyncPayloadFinalityV1,
    };
    #[cfg(not(miri))]
    use crate::net::payload::PayloadEvent;
    use crate::net::payload::{
        BufferedPayload, BufferedPayloadReceiveOwnerV1, ReceiveBackedPayloadV1,
        bind_receive_backed_frontier_for_test, prepare_outbound_data_event,
    };
    use crate::stats::{ProducerSealResult, Stats, StatsReceivedPacketV1};
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_socket_policy::v1::{
        IcmpChecksumMode, IpHeaderMode, SocketEvidenceKey, SocketRole, SocketSendPolicy,
    };
    use socket2::SockAddr;
    use std::mem::ManuallyDrop;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn physical_payload(
        flow: ClientFlowKey,
        recorder: &mut crate::stats::StatsRecorder,
    ) -> BufferedPayload {
        let owner = crate::net::packet_transaction::receive_return::prepared_owner_test_support::
            initialized_in_flight_owner(b"d");
        let received_at = Instant::now();
        let reservation = recorder.reserve_receive();
        let received = recorder
            .receive_succeeded(reservation, received_at)
            .expect("ordered receive frontier");
        assert!(
            matches!(&received, StatsReceivedPacketV1::Tracked(_)),
            "data-bearing ownership proof requires a live tracked stats frontier"
        );
        let storage = bind_receive_backed_frontier_for_test(
            ReceiveBackedPayloadV1::new(owner, 0..1).expect("receive-backed byte"),
            received,
        );
        BufferedPayload::from_receive_owner(BufferedPayloadReceiveOwnerV1::UserPayload {
            dst_proto: ICMP,
            bytes: ManuallyDrop::new(storage),
            icmp: None,
            trace: None,
            received_at,
            admitted_identity: AdmittedPacketIdentityV1::for_test(flow, None),
        })
    }

    #[cfg(not(miri))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-retained-prepared-data-protocol|drop"]
    fn retained_data_abandonment_never_recycles_its_sequence() {
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        let arena = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let session = SessionId::new(713).expect("session");
        install_outbound_request_session(&arena, session).expect("request namespace");
        let anchor = arena.worker_capability();
        let remaining = arena
            .observation()
            .remaining_outbound_sequences([session])
            .unwrap();
        let event = PayloadEvent::user_payload_plain(ICMP, b"retained protocol");
        let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 41902)));
        let protocol: RetainedPreparedDataProtocolV1<'_> =
            prepare_outbound_data_event(&event, 2107, true, 2107, Some(session), None, &anchor)
                .expect("prepare data")
                .bind_protocol(true, false)
                .acquire_protocol()
                .expect("reserve exact sequence")
                .seal_without_relay()
                .retain_prepared(
                    &destination,
                    SocketSendPolicy {
                        icmp_checksum: IcmpChecksumMode::ApplicationComputed,
                        ip_header: IpHeaderMode::PayloadOnly,
                    },
                    None,
                )
                .expect("retain data");
        let (((), frees), allocations) =
            count_allocations(|| count_deallocations(|| drop(protocol)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(
            arena.observation().remaining_outbound_sequences([session]),
            Some(remaining - 1)
        );
        let _retained = ManuallyDrop::new((anchor, arena, flow));
    }

    #[test]
    #[doc = "pkthere-miri|Actual persistent data-send custody preserves packet, physical buffer, stats frontier, sequence reservation and all companion lanes through consuming cancellation"]
    fn actual_data_prepared_owner_cancels_and_terminalizes_every_companion_once() {
        let client = SocketAddr::from(([127, 0, 0, 1], 41901));
        let key = ClientFlowKey::Icmp(LogicalEndpoint::from_socket_addr(client));
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        flow.reserve_client_flow()
            .publish_locked(key)
            .expect("publish exact data flow");
        activate_upstream_session(&flow, 713);
        #[cfg(miri)]
        let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
        #[cfg(not(miri))]
        let arena = IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let session = SessionId::new(713).expect("session");
        install_outbound_request_session(&arena, session).expect("request namespace");
        let anchor = arena.worker_capability();
        let remaining_before = arena
            .observation()
            .remaining_outbound_sequences([session])
            .expect("sequence observation");

        let mut stats = Stats::with_worker_shards(1);
        let mut recorder = stats.recorder(0);
        let payload = physical_payload(key, &mut recorder);
        let (mut idle, graph) = MiriCustodyGraphV1::new(Arc::clone(&flow), Some(payload));
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let origin = Instant::now() - period + period / 4;
        *idle.schedule_slot() = Some(
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, origin), origin)
                .expect("bounded exact schedule"),
        );
        let mut returns = ReceiveBufferLocalReturnsV1::new(1).expect("one planned return");
        let cfg = test_config(IcmpReplyIdRequest::Default);
        let task = idle
            .pending
            .bind_due_attempt()
            .finalize_before_prepare(
                WorkerSyncPayloadFinalityV1::for_local_returns(&mut returns, &mut recorder),
                &cfg,
            )
            .expect("actual prepared packet task");
        let destination_address = SocketAddr::from(([127, 0, 0, 1], 41902));
        let destination = SockAddr::from(destination_address);
        let (protocol, event) = {
            let event = task.payload().expect("data-bearing task").as_event();
            let event_identity = super::PacketSendEventIdentityV1::from_event(&event);
            let protocol: RetainedPreparedDataProtocolV1<'_> =
                prepare_outbound_data_event(&event, 2107, true, 2107, Some(session), None, &anchor)
                    .expect("actual outbound event")
                    .bind_protocol(true, false)
                    .acquire_protocol()
                    .expect("actual nonwrapping sequence")
                    .seal_without_relay()
                    .retain_prepared(
                        &destination,
                        SocketSendPolicy {
                            icmp_checksum: IcmpChecksumMode::ApplicationComputed,
                            ip_header: IpHeaderMode::PayloadOnly,
                        },
                        None,
                    )
                    .expect("actual retained framing and protocol");
            (protocol, event_identity)
        };
        idle.prepared_task = Some(task);
        idle.schedule
            .as_mut()
            .expect("schedule owner")
            .bind_retained_preparation();
        let owner = PersistentDataSendV1 {
            idle: ManuallyDrop::new(Some(idle)),
            protocol: ManuallyDrop::new(Some(protocol)),
            route: WorkerRouteIdentityV1 {
                evidence: SocketEvidenceKey::initial(SocketRole::Upstream, 0, destination_address),
                destination: LogicalEndpoint::from_socket_addr(destination_address),
            },
            destination,
            event,
            received_at: Instant::now(),
            expires_at: Some(Instant::now() + Duration::from_secs(1)),
            _worker_local: std::marker::PhantomData,
        };
        let terminal = PersistentSyncSendV1::data(owner).cancel();
        assert_eq!(
            arena.observation().remaining_outbound_sequences([session]),
            Some(remaining_before - 1),
            "normal cancellation consumes exactly one nonwrapping sequence"
        );
        let idle = terminal.finish_cancelled();
        let mut packets = graph.finish(idle);
        let payload = packets[0].take().expect("exact cancelled packet returned");
        assert!(packets.into_iter().flatten().next().is_none());
        payload
            .bind_return_without_send(&mut recorder, &mut returns)
            .terminalize()
            .expect("packet, physical buffer and stats terminalize together");
        assert!(!returns.is_empty(), "physical receive owner returned once");
        assert_eq!(recorder.publish_final(), ProducerSealResult::Sealed);
        crate::net::packet_transaction::receive_return::prepared_owner_test_support::
            reclaim_and_retire(returns);
        stats.terminal_release();
        anchor.retire_control_plane();
        let _reset = flow.reset();
    }
}
