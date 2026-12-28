use crate::authority::WorkerAuditIdentity;
#[cfg(not(test))]
use crate::authority::{latch_emergency_failure_code, receiver_claim_emergency_failure_code};
use crate::control_plane::{WorkerDeferredUpstreamControlProducerV1, WorkerRxControlV1};
use crate::flow_state::PreparedReplyIdControlSendV1;
use crate::flow_state::WorkerCommandWakeRegistrationV1;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::icmp_sequence::BoundOutboundDataProtocolV1;
use crate::net::icmp_sequence::RetainedOutboundDataProtocolV1;
use crate::net::payload::PayloadEvent;
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use crate::stats::StatsRecorder;
use pkthere_socket_policy::v1::SocketSendPolicy;
use socket2::SockAddr;
use std::io;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Instant;

mod retained_wire;
mod send;
#[cfg(test)]
mod send_test_packets;
pub(crate) use retained_wire::{OwnedIcmpFrameV1, PreparedWirePacketV1};
pub(crate) use send::{
    OutboundPayloadEvent, PreparedControlPayloadBackendV1, PreparedDataProtocolV1,
    PreparedOutboundPayloadEvent, PreparedReplyProtocolV1, outbound_control_payload_event,
    prepare_outbound_data_event, prepare_outbound_payload_event,
};

pub(crate) const REGISTERED_INGRESS_WAIT_MAX: std::time::Duration =
    std::time::Duration::from_millis(i32::MAX as u64);
const CLIENT_TO_UPSTREAM: bool = true;
pub(crate) const UPSTREAM_TO_CLIENT: bool = false;

#[must_use = "bound data protocol must consume its exact backend completion"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPreparedDataProtocolV1<'event, 'capability> {
    outbound: OutboundPayloadEvent<'event>,
    protocol: BoundOutboundDataProtocolV1<'capability>,
}

impl<'capability> BoundPreparedDataProtocolV1<'_, 'capability> {
    pub(crate) fn retain_prepared(
        self,
        destination: &SockAddr,
        policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> io::Result<RetainedPreparedDataProtocolV1<'capability>> {
        match self.prepare_wire(destination, policy, source_ip) {
            Ok(wire) => {
                let protocol = self.protocol.retain_between_iterations();
                let Some(frame) = OwnedIcmpFrameV1::from_encoded(wire) else {
                    protocol.cancel();
                    fatal_invariant_or_shutdown_static(
                        "synchronized retained framing was not ICMP",
                    );
                };
                Ok(RetainedPreparedDataProtocolV1 {
                    protocol: ManuallyDrop::new(Some(protocol)),
                    frame,
                })
            }
            Err(error) => {
                self.terminalize_pre_backend_rejection();
                Err(error)
            }
        }
    }
}
#[cfg(test)]
pub(crate) use send::{build_test_icmp_echo_packet, build_test_ipv4_icmp_packet};

#[must_use = "retained framing/protocol must submit or cancel its exact reservation"]
pub(crate) struct RetainedPreparedDataProtocolV1<'anchor> {
    protocol: ManuallyDrop<Option<RetainedOutboundDataProtocolV1<'anchor>>>,
    frame: OwnedIcmpFrameV1,
}

#[must_use = "retained control must submit or cancel its exact protocol task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RetainedPreparedControlProtocolV1 {
    task: ManuallyDrop<Option<PreparedReplyIdControlSendV1>>,
    frame: OwnedIcmpFrameV1,
    accounting: ControlFrameAccountingV1,
    worker_local: PhantomData<Rc<()>>,
}

struct ControlFrameAccountingV1 {
    source_id: u16,
    header_id: u16,
    sequence: u16,
    control: IcmpTunnelControl,
}

struct ClientLoopState<'runtime> {
    clock: client_loop::ClientSchedulingClockV1,
    #[cfg(test)]
    exclude_prepared_background_for_test: bool,
    #[cfg(test)]
    forced_packet_stage_failure: Option<IcmpPacketStageV1>,
    #[cfg(test)]
    force_sync_topology_read_failure: bool,
    pending_iteration_failure: Option<RuntimeFailure>,
    identity: WorkerAuditIdentity,
    send: WorkerSendPublicationParticipantV1,
    active_serving: Option<ManuallyDrop<WorkerSendServingPermitV1>>,
    pending_wait: Option<ClientReadinessWaitV1>,
    receive_readiness_observed: bool,
    was_locked: bool,
    worker_command_wake: WorkerCommandWakeRegistrationV1<'runtime>,
    client_flow_transitions: Option<client_loop::ClientFlowWorkerTransitionV1>,
    activated_client_packet: Option<client_loop::ActivatedClientFlowPacketV1>,
    stale_association_transitions: Option<client_loop::StaleAssociationWorkerTransitionV1>,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_rollover: Option<client_loop::TxRolloverWorkerTransitionV1>,
    sync_startup: Option<client_loop::ClientSyncStartupV1>,
    sync_payload: Option<dispatch::SyncWorkerCustodyV1<'runtime>>,
    sync_terminal: Option<ManuallyDrop<dispatch::PersistentSyncTerminalV1>>,
    rx_control: WorkerRxControlV1,
    receive_returns: ReceiveBufferLocalReturnsV1,
}

enum ClientWaitTargetV1 {
    Receive,
    Control,
}

#[must_use = "client readiness wait must be executed or retained"]
struct ClientReadinessWaitV1 {
    target: ClientWaitTargetV1,
    deadline: Instant,
}

#[must_use = "client worker resources must reach explicit terminal finality"]
struct ClientWorkerResourcesV1<'runtime> {
    context: ClientWorkerContext<'runtime>,
    state: ClientLoopState<'runtime>,
}

#[must_use = "the complete client worker must drain its own packet and resource finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct CompleteClientWorkerV1<'runtime> {
    resources: Option<ManuallyDrop<ClientWorkerResourcesV1<'runtime>>>,
}

impl<'runtime> CompleteClientWorkerV1<'runtime> {
    fn into_finality_resources(mut self) -> ClientWorkerResourcesV1<'runtime> {
        if self.resources.as_ref().is_some_and(|resources| {
            resources.state.sync_terminal.is_some() || resources.state.active_serving.is_some()
        }) {
            fatal_invariant_or_shutdown_static("client finality retained an unconsumed terminal");
        }
        ManuallyDrop::into_inner(self.resources.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete client resources already consumed")
        }))
    }
}

impl Drop for CompleteClientWorkerV1<'_> {
    #[doc = "pkthere-allocation-owner|complete-client-worker-abandonment|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(15));
        }
    }
}

/// The schedule mints this once and the receive operation consumes it after
/// readiness. Neither a timestamp getter nor a Boolean authorization API exists.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct IcmpReceiveStartGateV1 {
    latest_start: Instant,
    clock: client_loop::ClientSchedulingClockV1,
}
mod client;
mod client_dispatch;
mod client_lock;
mod client_loop;
#[cfg(all(test, not(loom), not(miri)))]
pub(crate) use client_loop::corrupted_publication_retention_process_failure;
mod client_process;
mod client_process_outbound;
pub(crate) use client_process_outbound::retain_recovery_packet_and_build_control_proxy;
mod context;
pub(crate) use context::prepared_upstream_permit;
mod dispatch;
pub(crate) use dispatch::SyncCustodyBootstrapV1;
pub(crate) use dispatch::sync_custody_workspace_bytes_v1;
pub(crate) use dispatch::{
    PacketBackendSendInputsV1, PayloadSendFailureV1, PreparedPacketBackendSendV1,
    StableSendPurposeV1, publish_deferred_upstream_control,
};
mod finality;
pub(crate) use crate::flow_state::send_transaction_core::handshake_payload;
mod send_capability;
pub(crate) use send_capability::{AcquiredRelayTransportPublicationV1, WorkerSendLeaseV1};
mod worker_state_publication;
pub(crate) use handshake_payload::{
    BoundReplyPayloadTaskV1, CompletedReplyPayloadSendV1, ReplyPayloadSendCompletionV1,
};

pub(crate) use handshake_payload::handshake_trace::{log_handshake_reset, log_handshake_timeout};
#[cfg(all(test, not(miri)))]
pub(crate) use packet_admission::icmp_pipeline_fixture;
mod pacing;
pub(crate) use pacing::IcmpTimingSlotRecordV1;
mod packet_admission;
pub(crate) use packet_admission::{AdmittedPacketIdentityV1, PreparedAdmittedPacketActivationV1};
mod packet_dump;
mod pipeline_audit;
pub(crate) use pipeline_audit::checkpoint as pipeline_checkpoint;
mod readiness_resources {
    use crate::authority::WorkerAuditIdentity;
    use crate::runtime_support::{RuntimeFailure, WorkerBootstrapTokenV1};

    pub(crate) trait ReadinessResourceSealed {}

    /// Resources proving that one forwarding worker completed initialization.
    pub(crate) trait InitializedWorkerResourcesV1: ReadinessResourceSealed {
        type Rejection;
        fn readiness_identity(&self) -> WorkerAuditIdentity;
        fn reject_initialization(
            self,
            cause: RuntimeFailure,
            readiness: WorkerBootstrapTokenV1,
        ) -> Self::Rejection;
    }
}
mod receive;
pub(in crate::net) use receive::AuthorizedActivationPacketV1;
pub(crate) use receive::{ReceiveCadenceFinalityV1, ReceivedAdmittedPacketV1, ReceivedWirePacket};
mod receive_return;
pub(crate) use receive_return::{ReceiveBufferLocalReturnsV1, ReceiveBufferOwnerV1};
mod receive_retirement {
    #[cfg(not(test))]
    use crate::authority::latch_emergency_failure_code;
    #[cfg(not(test))]
    use crate::authority::socket_io_owner_emergency_failure_code;

    use crate::net::sock_mgr::RetiredReceiverPublicationV1;
    #[cfg(test)]
    use crate::runtime_support::acknowledge_unavailable_target_input;

    use std::io;

    #[must_use]
    pub(crate) struct RetiredReceiveTransportV1 {
        pub(super) receiver_publication: Option<RetiredReceiverPublicationV1>,
    }

    impl RetiredReceiveTransportV1 {
        pub(crate) fn retire(self) {
            let Self {
                receiver_publication,
            } = self;
            if receiver_publication
                .is_some_and(|publication| publication.retire_control_plane().is_err())
            {
                latch_receive_transport_failure_v1(4);
            }
        }
    }

    #[must_use]
    pub(crate) struct PacketReceiverRetirementV1 {
        pub(super) result: io::Result<()>,
        pub(super) transport: RetiredReceiveTransportV1,
    }

    impl PacketReceiverRetirementV1 {
        pub(crate) fn into_parts(self) -> (io::Result<()>, RetiredReceiveTransportV1) {
            (self.result, self.transport)
        }
    }

    #[cfg(not(test))]
    pub(super) fn latch_receive_transport_failure_v1(reason: u8) {
        latch_emergency_failure_code(socket_io_owner_emergency_failure_code(reason));
    }

    #[cfg(test)]
    pub(super) fn latch_receive_transport_failure_v1(reason: u8) {
        acknowledge_unavailable_target_input(reason);
    }
}
mod sync_buffer;
#[cfg(test)]
pub(crate) use client_loop::test_support;
mod upstream;
pub(crate) use upstream::ObservedRelayTransportPublicationV1;
mod upstream_ack;
#[cfg(all(test, not(miri)))]
mod upstream_overlap_tests;
pub(crate) use crate::flow_state::send_transaction_core::listener_send as upstream_send;

pub(crate) use dispatch::outbound_upstream_session_id;
pub(crate) use dispatch::send_outcome::PacketSendEventIdentityV1;
pub(crate) use dispatch::send_outcome::{
    PacketBackendStatsEvidenceV1, PacketSendAccountingPermitV1,
};
mod work_budget;
use crate::net::icmp_sequence::SequenceAdmissionError;
use crate::net::icmp_sequence::SequenceAdmissionError::{
    Duplicate, FutureSync, InactiveSession, StaleReplay, StaleSync, UnexpectedEventKind,
    WrongSession,
};

#[inline]
fn record_sequence_rejection(
    stats: &mut StatsRecorder,
    c2u: bool,
    error: SequenceAdmissionError,
) -> PacketDisposition {
    match error {
        InactiveSession | WrongSession => {
            stats.stale_session_drop(c2u);
            PacketDisposition::DropSyncInvalid
        }
        Duplicate => {
            stats.replay_drop(c2u);
            PacketDisposition::DropDuplicate
        }
        FutureSync
        | StaleSync
        | StaleReplay
        | UnexpectedEventKind
        | SequenceAdmissionError::RequestNotSubmitted
        | SequenceAdmissionError::SubmissionPending => {
            stats.replay_drop(c2u);
            PacketDisposition::DropSyncInvalid
        }
    }
}

pub(crate) use crate::diagnostics::PacketTraceId;
pub(crate) use client::{ClientWorkerContext, run_client_to_upstream_thread};
pub(crate) use client_loop::{
    ClientStartupResourcesV1, TxRolloverPacketPermitV1, assemble_client_startup_resources_v1,
};
pub(crate) use context::{
    PacketContext, SequenceContext, StableForwardPermitV1, StableProtocolReservationV1,
    StableSendV1, StableSocketTerminalV1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use dispatch::FabricatedPayloadSendResultV1;
#[cfg(test)]
pub(crate) use dispatch::ScriptedRecoveryPayloadSendHarnessV1;
#[cfg(all(test, loom))]
pub(crate) use dispatch::{
    ModeledInitialRecoveryBackendV1, ModeledRecoverySocketBackendV1, ModeledSyncSocketBackendV1,
};
pub(crate) use dispatch::{
    PayloadSendResult, RecoveryPayloadRetentionV1, SyncBackendTerminalV1, SyncSendAttemptV1,
    SyncSendFailureEvidenceV1, UserPayloadRoute, record_user_payload_route,
};
#[cfg(test)]
pub(crate) use dispatch::{
    ScriptedControlAttemptV1, ScriptedControlExchangeV1, ScriptedControlSendHarnessV1,
};
pub(crate) use finality::{WorkerPacketFinalityDrainedV1, WorkerStatsSealedV1};
#[cfg(test)]
pub(crate) use pacing::with_forced_realtime_poll_failure;
pub(crate) use pacing::{
    AuthorizedIcmpSlotV1, EnteredIcmpSlotV1, IcmpRealtimeScheduleErrorV1, UtcPhaseAnchorV1,
};
pub(crate) use pacing::{
    DueIcmpSlotV1, IcmpPacketStageV1, IcmpRealtimeScheduleBootstrapV1, IcmpRealtimeScheduleV1,
    IcmpRealtimeTransmitDirectionV1, IcmpSlotAuthorizationFailureV1, IcmpSlotPollV1,
    IcmpUnstartedScheduleV1,
};
#[cfg(test)]
pub(crate) use packet_admission::WirePacketRejection;
#[cfg(test)]
pub(crate) use packet_admission::admit_wire_packet;
#[cfg(test)]
pub(crate) use packet_admission::test_support as admission_test_support;
pub(crate) use packet_admission::{AdmittedWirePacket, RejectionReason};
pub(crate) use packet_admission::{SocketLeg, client_receive_context, upstream_receive_context};
pub(crate) use packet_dump::{
    PacketDisposition, PacketDumpAdmissionContext, ReceivedPacketAdmission,
    admit_received_packet_with_dump, log_packet_disposition, log_packet_send_disposition,
};
pub(crate) use pipeline_audit::PipelineStage;
pub(crate) use readiness_resources::InitializedWorkerResourcesV1;
#[cfg(all(test, not(miri)))]
pub(crate) use receive::ReceiveAuthority;
pub(crate) use receive::{PacketReceiver, ReceiveMutationAuthority, ReceivePacketContext};
pub(crate) use send_capability::{
    ExpectedUpstreamAckDestinationV1, WorkerSendCapabilityV1, WorkerSendRouteV1,
};
pub(crate) use send_capability::{auxiliary_socket_io_owner_lane, socket_io_owner_lane_count};
pub(crate) use upstream::{UpstreamStartupAssemblyV1, UpstreamStartupResourcesV1};
pub(crate) use worker_state_publication::{
    RetiredWorkerSendPublicationV1, WorkerPublishedSendStateV1, WorkerSendPublicationControlV1,
    WorkerSendPublicationExitV1, WorkerSendPublicationParticipantV1,
    WorkerSendPublicationProgressV1, WorkerSendPublicationTransactionV1, WorkerSendServingPermitV1,
    worker_send_publication_v1,
};

#[cfg(test)]
pub(crate) use sync_buffer::ScriptedCandidateAckSendHarnessV1;
pub(crate) use sync_buffer::{
    BufferedSyncUpdate, SessionControlReplyContext, SessionControlSendEvidenceV1,
    TerminalSyncPayloadV1, WorkerSyncPayloadFinalityV1, buffer_sync_event,
    execute_rx_control_reply_v1, handle_c2u_session_control,
};
pub(crate) use upstream::{
    UpstreamWorkerContext, assemble_upstream_startup_resources_v1, run_upstream_to_client_thread,
};
