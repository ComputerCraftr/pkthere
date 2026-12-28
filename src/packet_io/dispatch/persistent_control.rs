//! Prepared negotiation custody retains bytes and completion endpoint, not I/O guards.
use super::sync_custody::{IdleSyncCustodyV1, PersistentSyncTerminalV1};
use super::{ControlFrameAccountingV1, RetainedPreparedControlProtocolV1};
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::cli::SupportedProtocol;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::flow_state::{PreparedReplyIdControlSendV1, ReplyIdControlSendCompletionV1};
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::pacing::{
    IcmpPacketStageBudgetV1, IcmpPacketStageV1, IcmpRealtimeScheduleErrorV1,
    IcmpRealtimeScheduleV1, IcmpSlotPollV1,
};
use crate::net::packet_transaction::send_capability::WorkerRouteIdentityV1;
use crate::net::packet_transaction::{
    PacketContext, StableForwardPermitV1, WorkerSendCapabilityV1,
};
use crate::net::payload::{OwnedIcmpFrameV1, PayloadEvent, outbound_control_payload_event};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_socket_policy::v1::SocketSendPolicy;
use socket2::SockAddr;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

#[must_use = "retained control must publish its exact completion or cancellation"]
pub(in crate::net::packet_transaction) struct PersistentControlSendV1 {
    idle: ManuallyDrop<Option<IdleSyncCustodyV1>>,
    protocol: ManuallyDrop<Option<RetainedPreparedControlProtocolV1>>,
    route: WorkerRouteIdentityV1,
    destination: SockAddr,
    _worker_local: PhantomData<Rc<()>>,
}

#[must_use = "published control completion retains its exact common custody"]
pub(super) struct CompletedPersistentControlCustodyV1 {
    idle: ManuallyDrop<Option<IdleSyncCustodyV1>>,
}

impl CompletedPersistentControlCustodyV1 {
    fn publish(mut idle: IdleSyncCustodyV1, completion: ReplyIdControlSendCompletionV1) -> Self {
        if idle.control.publish_send_completion(completion).is_err() {
            let _retained = ManuallyDrop::new(idle);
            fatal_invariant_or_shutdown_static("retained control completion publication failed");
        }
        idle.prepared_snapshot = None;
        Self {
            idle: ManuallyDrop::new(Some(idle)),
        }
    }

    pub(super) fn into_idle(mut self) -> IdleSyncCustodyV1 {
        self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("completed control lost exact common custody")
        })
    }
}

impl Drop for CompletedPersistentControlCustodyV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-completed-persistent-control|drop"]
    fn drop(&mut self) {
        if self.idle.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

impl RetainedPreparedControlProtocolV1 {
    fn prepare(
        task: PreparedReplyIdControlSendV1,
        destination: &SockAddr,
        policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
        icmp_header_id: u16,
        source_id: u16,
    ) -> Self {
        let accounting = ControlFrameAccountingV1 {
            source_id,
            header_id: icmp_header_id,
            sequence: task.sequence(),
            control: task.control(),
        };
        let outbound = outbound_control_payload_event(
            accounting.control,
            icmp_header_id,
            true,
            accounting.sequence,
            source_id,
            task.session_id(),
        );
        let frame = outbound
            .prepare_wire(destination, policy, source_ip)
            .ok()
            .and_then(OwnedIcmpFrameV1::from_encoded)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "retained control could not encode fixed ICMP framing",
                )
            });
        Self {
            task: ManuallyDrop::new(Some(task)),
            frame,
            accounting,
            worker_local: PhantomData,
        }
    }

    fn cancel(mut self) -> ReplyIdControlSendCompletionV1 {
        self.task
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("retained control cancellation lost its task")
            })
            .cancel_before_submission()
    }
}

impl Drop for RetainedPreparedControlProtocolV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-retained-control-protocol|drop"]
    fn drop(&mut self) {
        if self.task.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(31));
        }
    }
}

impl Drop for PersistentControlSendV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-persistent-control-send|drop"]
    fn drop(&mut self) {
        if self.idle.is_some() || self.protocol.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(30));
        }
    }
}

impl PersistentControlSendV1 {
    pub(in crate::net::packet_transaction) fn prepare(
        mut idle: IdleSyncCustodyV1,
        context: &ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> Result<Self, PersistentSyncTerminalV1> {
        idle.schedule
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("control preparation lost timing owner")
            })
            .timing_capture()
            .preparation_started();
        let task = idle.control.retained_send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("control preparation lost queued ownership")
        });
        let destination_evidence = match send.expected_upstream_ack_destination(handles) {
            Ok(destination) => destination,
            Err(_) => return Err(Self::cancel_before_preparation(idle, task)),
        };
        if task
            .validate_expected_ack_destination(&destination_evidence)
            .is_err()
        {
            return Err(Self::cancel_before_preparation(idle, task));
        }
        let read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(_) => return Err(Self::cancel_before_preparation(idle, task)),
        };
        let snapshot = match context.flow_state.admission_snapshot_with_read(&read) {
            Ok(snapshot) => snapshot.for_packet(None),
            Err(_) => {
                read.release();
                return Err(Self::cancel_before_preparation(idle, task));
            }
        };
        let permit = StableForwardPermitV1::for_upstream_packet(read, &snapshot, handles);
        let route = send.publication_identity();
        let lease = match send.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(_) => {
                permit.release();
                return Err(Self::cancel_before_preparation(idle, task));
            }
        };
        if permit.validate(context.flow_state, handles).is_err() {
            lease.socket.release();
            permit.release();
            return Err(Self::cancel_before_preparation(idle, task));
        }
        let destination = lease.destination.clone();
        let protocol = RetainedPreparedControlProtocolV1::prepare(
            task,
            &destination,
            handles.route.upstream.policy.send_policy,
            lease.source_ip,
            lease.icmp_header_id,
            lease.icmp_source_id,
        );
        lease.socket.release();
        permit.release();
        idle.schedule
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("control preparation lost exact schedule")
            })
            .bind_retained_preparation();
        idle.prepared_snapshot = Some(snapshot);
        Ok(Self {
            idle: ManuallyDrop::new(Some(idle)),
            protocol: ManuallyDrop::new(Some(protocol)),
            route,
            destination,
            _worker_local: PhantomData,
        })
    }

    fn cancel_before_preparation(
        mut idle: IdleSyncCustodyV1,
        task: PreparedReplyIdControlSendV1,
    ) -> PersistentSyncTerminalV1 {
        let completion = task.cancel_before_submission();
        let schedule = idle.schedule.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("control cancellation lost schedule")
        });
        idle.schedule = Some(schedule.cancel_retained_preparation());
        PersistentSyncTerminalV1::control_completed(CompletedPersistentControlCustodyV1::publish(
            idle, completion,
        ))
    }

    #[cfg(all(test, not(loom)))]
    fn prepare_retained_without_socket_for_owner_test(mut idle: IdleSyncCustodyV1) -> Self {
        idle.schedule
            .as_mut()
            .expect("Miri control owner has exact schedule")
            .timing_capture()
            .preparation_started();
        let task = idle
            .control
            .retained_send
            .take()
            .expect("Miri control owner has actual queued task");
        let destination_address = std::net::SocketAddr::from(([127, 0, 0, 1], 41912));
        let destination = SockAddr::from(destination_address);
        let protocol = RetainedPreparedControlProtocolV1::prepare(
            task,
            &destination,
            SocketSendPolicy {
                icmp_checksum: pkthere_socket_policy::v1::IcmpChecksumMode::ApplicationComputed,
                ip_header: pkthere_socket_policy::v1::IpHeaderMode::PayloadOnly,
            },
            None,
            2107,
            1,
        );
        idle.schedule
            .as_mut()
            .expect("Miri control owner retained schedule")
            .bind_retained_preparation();
        Self {
            idle: ManuallyDrop::new(Some(idle)),
            protocol: ManuallyDrop::new(Some(protocol)),
            route: WorkerRouteIdentityV1 {
                evidence: pkthere_socket_policy::v1::SocketEvidenceKey::initial(
                    pkthere_socket_policy::v1::SocketRole::Upstream,
                    0,
                    destination_address,
                ),
                destination: crate::endpoint::LogicalEndpoint::from_socket_addr(
                    destination_address,
                ),
            },
            destination,
            _worker_local: PhantomData,
        }
    }

    pub(super) fn idle_resources(&mut self) -> &mut IdleSyncCustodyV1 {
        self.idle.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost resources")
        })
    }

    pub(super) fn pending(&self) -> &PendingIcmpDatagramV1 {
        &self
            .idle
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("retained control lost resources")
            })
            .pending
    }

    fn schedule(&mut self) -> &mut IcmpRealtimeScheduleV1 {
        self.idle_resources()
            .schedule
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained control lost schedule"))
    }

    pub(super) fn timing_capture(
        &mut self,
    ) -> &mut crate::net::packet_transaction::pacing::IcmpTimingCaptureV1 {
        self.schedule().timing_capture()
    }

    pub(super) fn packet_resources(
        &mut self,
    ) -> (
        &mut PendingIcmpDatagramV1,
        Option<IcmpPacketStageBudgetV1<'_>>,
    ) {
        self.idle_resources().packet_resources()
    }

    pub(super) fn requires_immediate_service(
        &mut self,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule()
            .poll(now)
            .map(|poll| !matches!(poll, IcmpSlotPollV1::BeforeGuard { .. }))
    }

    pub(super) fn permits_packet_stage(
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

    pub(super) fn cancel(mut self) -> PersistentSyncTerminalV1 {
        let completion = self
            .protocol
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained control lost protocol"))
            .cancel();
        let mut idle = self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost resources")
        });
        let schedule = idle.schedule.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost schedule")
        });
        idle.schedule = Some(schedule.cancel_retained_preparation());
        PersistentSyncTerminalV1::control_completed(CompletedPersistentControlCustodyV1::publish(
            idle, completion,
        ))
    }

    pub(super) fn execute(
        mut self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        self.schedule().timing_capture().revalidation_started();
        let route = send.publication_identity();
        if route.evidence != self.route.evidence || route.destination != self.route.destination {
            self.timing_capture().observed_identity_invalidation();
            return self.cancel();
        }
        let read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(_) => {
                self.timing_capture().observed_topology_unavailable();
                return self.cancel();
            }
        };
        let snapshot = match context.flow_state.admission_snapshot_with_read(&read) {
            Ok(snapshot) => snapshot.for_packet(None),
            Err(_) => {
                read.release();
                return self.cancel();
            }
        };
        let permit = StableForwardPermitV1::for_upstream_packet(read, &snapshot, handles);
        let prepared = self.idle_resources().prepared_snapshot.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost prepared identity")
        });
        if !snapshot.same_prepared_send_identity(&prepared)
            || permit.validate(context.flow_state, handles).is_err()
        {
            self.timing_capture().observed_identity_invalidation();
            permit.release();
            return self.cancel();
        }
        self.schedule().timing_capture().revalidation_completed();
        let lease = match send.acquire_prepared_send() {
            Ok(lease) => lease,
            Err(_) => {
                self.timing_capture().observed_descriptor_unavailable();
                permit.release();
                return self.cancel();
            }
        };
        let mut protocol = self.protocol.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost protocol")
        });
        let mut idle = self.idle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control lost resources")
        });
        let slices = protocol.frame.slices(&[]);
        let schedule = idle.schedule.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retained control backend lost its schedule")
        });
        let terminal = protocol
            .task
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("retained control backend lost its task")
            })
            .bind_realtime_backend(
                lease.socket,
                schedule.socket_worker_lane(),
                schedule.transmit_direction(),
                slices.as_slice(),
                &self.destination,
                &mut idle.schedule,
            )
            .execute();
        let accounting = &protocol.accounting;
        let event = PayloadEvent::session_control_v3(
            accounting.source_id,
            accounting.header_id,
            accounting.sequence,
            SupportedProtocol::ICMP,
            accounting.control,
        );
        permit.release();
        let completion = terminal
            .bind_accounting(
                &mut PacketContext::new(
                    context.worker_id,
                    context.t_start,
                    Instant::now(),
                    context.cfg,
                    context.stats,
                    context.flow_state,
                ),
                &event,
                &self.destination,
            )
            .terminalize();
        PersistentSyncTerminalV1::control_completed(CompletedPersistentControlCustodyV1::publish(
            idle, completion,
        ))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::super::prepared_custody::PersistentSyncSendV1;
    use super::super::sync_custody::prepared_owner_test_support::MiriCustodyGraphV1;
    #[cfg(not(miri))]
    use super::CompletedPersistentControlCustodyV1;
    use super::PersistentControlSendV1;
    use super::RetainedPreparedControlProtocolV1;
    use crate::allocation_test_support::count_allocations;
    #[cfg(not(miri))]
    use crate::allocation_test_support::count_deallocations;
    use crate::cli::SupportedProtocol;
    use crate::flow_state::{FlowRuntimeStateV1, PreparedReplyIdControlSendV1};
    use crate::net::packet_transaction::ScriptedControlSendHarnessV1;
    use crate::net::packet_transaction::admission_test_support::test_config;
    use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use crate::net::payload::{BufferedPayload, PayloadEvent};
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_socket_policy::v1::{IcmpChecksumMode, IpHeaderMode, SocketSendPolicy};
    use socket2::SockAddr;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn reserve_actual_control(
        flow: &FlowRuntimeStateV1,
        transport: &mut ScriptedControlSendHarnessV1,
    ) -> PreparedReplyIdControlSendV1 {
        let event = PayloadEvent::user_payload_plain(SupportedProtocol::ICMP, b"retained control");
        flow.begin_upstream_reply_id_handshake(
            2002,
            9100,
            1,
            BufferedPayload::from_event(&event, None),
        )
        .assert_started_for_test();
        transport
            .reserve_due(flow)
            .expect("actual control reservation")
            .expect("due task")
            .into_prepared_for_allocation_test()
    }

    fn retain_control(task: PreparedReplyIdControlSendV1) -> RetainedPreparedControlProtocolV1 {
        let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
        RetainedPreparedControlProtocolV1::prepare(
            task,
            &destination,
            SocketSendPolicy {
                icmp_checksum: IcmpChecksumMode::ApplicationComputed,
                ip_header: IpHeaderMode::PayloadOnly,
            },
            None,
            2002,
            1,
        )
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|retained-control-causal-cancellation"]
    fn retained_control_cancellation_completes_the_actual_handshake_without_allocation() {
        let flow = FlowRuntimeStateV1::new();
        let mut transport =
            ScriptedControlSendHarnessV1::at(Instant::now() + Duration::from_secs(1), 0);
        let task = reserve_actual_control(&flow, &mut transport);
        let (completion, allocations) = count_allocations(|| {
            let prepared = retain_control(task);
            assert!(
                flow.tx_control_in_flight_fixture_v1(),
                "retention keeps exact task in flight"
            );
            prepared.cancel()
        });
        assert_eq!(allocations, 0);
        let _outcome = completion
            .bind_exact_owner()
            .complete()
            .into_result()
            .expect("exact control terminal")
            .execute_deferred_control_plane(&test_config(Default::default()))
            .expect("control finality");
        assert!(!flow.tx_control_in_flight_fixture_v1());
        let _reset = flow.reset();
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-retained-control-protocol|drop"]
    fn retained_control_abandonment_keeps_actual_task_in_flight_without_allocation() {
        let flow = FlowRuntimeStateV1::new();
        let mut transport =
            ScriptedControlSendHarnessV1::at(Instant::now() + Duration::from_secs(1), 0);
        let task = reserve_actual_control(&flow, &mut transport);
        let owner = retain_control(task);
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert!(
            flow.tx_control_in_flight_fixture_v1(),
            "abandonment cannot invent normal cancellation or free protocol ownership"
        );
    }

    #[cfg(not(miri))]
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-completed-persistent-control|drop"]
    fn published_control_abandonment_retains_custody_without_losing_completion() {
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        let mut transport =
            ScriptedControlSendHarnessV1::at(Instant::now() + Duration::from_secs(1), 0);
        let task = reserve_actual_control(&flow, &mut transport);
        let (mut idle, graph) = MiriCustodyGraphV1::new(Arc::clone(&flow), None);
        let published = graph.publish_control_task(task);
        idle.control
            .poll_control_send()
            .expect("receive actual control");
        let completion = idle
            .control
            .retained_send
            .take()
            .expect("retained task")
            .cancel_before_submission();
        let completed: CompletedPersistentControlCustodyV1 =
            CompletedPersistentControlCustodyV1::publish(idle, completion);
        let refs = Arc::strong_count(&flow);
        let (((), frees), allocations) =
            count_allocations(|| count_deallocations(|| drop(completed)));
        assert_eq!(allocations, 0);
        assert_eq!(frees, 0);
        assert_eq!(Arc::strong_count(&flow), refs);
        assert!(flow.tx_control_in_flight_fixture_v1());
        let graph = published.complete();
        assert!(!flow.tx_control_in_flight_fixture_v1());
        let _retained = std::mem::ManuallyDrop::new((graph, flow));
    }

    #[test]
    #[doc = "pkthere-miri|Actual persistent control-send custody retains its queued protocol task and every companion lane through consuming cancellation"]
    fn actual_control_prepared_owner_cancels_and_terminalizes_every_companion_once() {
        let flow = Arc::new(FlowRuntimeStateV1::for_single_owner_test());
        let client = "127.0.0.1:41911".parse().expect("client");
        flow.reserve_client_flow()
            .publish_locked(crate::flow_key::ClientFlowKey::Icmp(
                crate::endpoint::LogicalEndpoint::from_socket_addr(client),
            ))
            .expect("publish exact control flow");
        let mut transport =
            ScriptedControlSendHarnessV1::at(Instant::now() + Duration::from_secs(1), 0);
        let task = reserve_actual_control(&flow, &mut transport);
        let (mut idle, graph) = MiriCustodyGraphV1::new(Arc::clone(&flow), None);
        let graph = graph.publish_control_task(task);
        idle.control
            .poll_control_send()
            .expect("worker receives task");
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let origin = Instant::now() - period + period / 4;
        *idle.schedule_slot() = Some(
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, origin), origin)
                .expect("bounded exact schedule"),
        );
        let owner = PersistentControlSendV1::prepare_retained_without_socket_for_owner_test(idle);
        let idle = PersistentSyncSendV1::control(owner)
            .cancel()
            .finish_cancelled();
        assert!(
            flow.tx_control_in_flight_fixture_v1(),
            "completion remains owned by the exact control endpoint"
        );
        let graph = graph.complete();
        assert!(!flow.tx_control_in_flight_fixture_v1());
        assert!(graph.finish(idle).into_iter().flatten().next().is_none());
        let _reset = flow.reset();
    }
}
