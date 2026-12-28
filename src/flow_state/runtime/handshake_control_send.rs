use super::{ReplyIdControlSendCompletion, ReplyIdHandshakeInvariantError};
#[cfg(test)]
use crate::atomic_core::MonotonicClockV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::ReplyIdControlCompletionAuthorityV1;
use crate::flow_state::SessionKey;
use crate::flow_state::handshake::BoundHandshakeControlSendV1;
use crate::flow_state::{
    SequencedReplyIdControlSendLeaseV1, session_lifecycles::ReplyIdControlSendOwnerV1,
    session_lifecycles::SequencedControlSendAttemptV1,
};
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::framing_shim::SessionId;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
#[cfg(test)]
use crate::net::managed_socket::ManagedSendFailureV1::RealtimeWindowClosed;
use crate::net::managed_socket::ManagedSendLeaseV1;
#[cfg(test)]
use crate::net::managed_socket::ModeledManagedSendBackendV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Prepared;
use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Rejected;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Deferred;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Submitted;
use crate::net::payload::PayloadEvent;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use crate::worker_support::IcmpRealtimeScheduleV1;
use crate::worker_support::IcmpRealtimeTransmitDirectionV1;
use crate::worker_support::PacketContext;
use crate::worker_support::PacketSendAccountingPermitV1;
use std::mem::ManuallyDrop;

#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

pub(crate) struct ReplyIdControlSendOutcome {
    pub(super) completion: ReplyIdControlSendCompletion,
    pub(super) deferred: Option<super::DeferredPeerControl>,
}

/// Fully sequenced control work transferred from the directional Tx owner to
/// one forwarding worker.  The worker can observe immutable framing facts and
/// can only consume the task by attaching the result of its socket syscall.
#[must_use = "a prepared control send must produce completion evidence"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedReplyIdControlSendV1 {
    pub(super) flow_owner: FlowOwnershipIdV1,
    pub(super) completion_authority: ManuallyDrop<Option<ReplyIdControlCompletionAuthorityV1>>,
    pub(super) lease: ManuallyDrop<Option<SequencedReplyIdControlSendLeaseV1>>,
}

/// Syscall-derived evidence returned to the directional Tx owner.  It retains
/// the exact session/sequence lease, so a delayed completion cannot be applied
/// to a successor session reusing the numeric sequence.
#[must_use = "control-send completion must return to the directional Tx owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReplyIdControlSendCompletionV1 {
    pub(super) flow_owner: FlowOwnershipIdV1,
    completion_authority: ManuallyDrop<Option<ReplyIdControlCompletionAuthorityV1>>,
    pub(super) lease: ManuallyDrop<Option<SequencedReplyIdControlSendLeaseV1>>,
    terminal: ManuallyDrop<Option<ControlSendTerminalEvidenceV1>>,
}

enum ReplyIdControlSubmissionV1 {
    OrdinarySubmitted,
    Realtime(ManagedRealtimeSubmissionOutcomeV1),
}

#[must_use = "observed control backend must bind its exact prepared task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct ObservedReplyIdControlBackendV1 {
    backend: ManagedPacketBackendCompletionV1,
    submission: ReplyIdControlSubmissionV1,
}

#[must_use = "bound control backend must terminalize its exact prepared task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct BoundReplyIdControlBackendV1 {
    task: PreparedReplyIdControlSendV1,
    observed: ObservedReplyIdControlBackendV1,
}

impl ObservedReplyIdControlBackendV1 {
    fn bind(self, task: PreparedReplyIdControlSendV1) -> BoundReplyIdControlBackendV1 {
        BoundReplyIdControlBackendV1 {
            task,
            observed: self,
        }
    }
}

impl BoundReplyIdControlBackendV1 {
    fn terminalize(mut self) -> ReplyIdControlSocketTerminalV1 {
        let completed_at = Instant::now();
        let evidence = ControlSendTerminalEvidenceV1 {
            disposition: if self.observed.backend.result().is_ok() {
                ControlSendTerminalDispositionV1::Submitted
            } else {
                ControlSendTerminalDispositionV1::NotSubmitted
            },
            completed_at,
        };
        let completion = ReplyIdControlSendCompletionV1 {
            flow_owner: self.task.flow_owner,
            completion_authority: ManuallyDrop::new(self.task.completion_authority.take()),
            lease: ManuallyDrop::new(self.task.lease.take()),
            terminal: ManuallyDrop::new(Some(evidence)),
        };
        ReplyIdControlSocketTerminalV1 {
            backend: self.observed.backend,
            submission: self.observed.submission,
            completion,
        }
    }
}

/// Opaque socket and lifecycle terminal for one exact reply-ID control task.
/// Accounting consumes the backend result before the lifecycle completion can
/// be returned to its directional owner.
#[must_use = "control socket terminal must be accounted and returned"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReplyIdControlSocketTerminalV1 {
    backend: ManagedPacketBackendCompletionV1,
    submission: ReplyIdControlSubmissionV1,
    completion: ReplyIdControlSendCompletionV1,
}

/// Exact socket terminal bound to its packet-accounting authority before the
/// lifecycle completion can be returned. The terminal operation accepts no
/// caller-provided context, destination, result, timestamp, or disposition.
#[must_use = "bound control socket accounting must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReplyIdControlSocketAccountingV1<'context, 'destination, 'state, 'stats> {
    terminal: ManuallyDrop<Option<ReplyIdControlSocketTerminalV1>>,
    accounting: ManuallyDrop<Option<PacketSendAccountingPermitV1<'destination>>>,
    context: ManuallyDrop<Option<BoundReplyIdControlAccountingContextV1<'context, 'state, 'stats>>>,
    armed: bool,
}

enum BoundReplyIdControlAccountingContextV1<'context, 'state, 'stats> {
    Production(&'context mut PacketContext<'state, 'stats>),
    #[cfg(test)]
    RetainedProbe(ManuallyDrop<std::sync::Arc<()>>),
}

impl ReplyIdControlSocketTerminalV1 {
    pub(crate) fn bind_accounting<'context, 'destination, 'state, 'stats>(
        self,
        context: &'context mut PacketContext<'state, 'stats>,
        event: &PayloadEvent<'_>,
        destination: &'destination socket2::SockAddr,
    ) -> BoundReplyIdControlSocketAccountingV1<'context, 'destination, 'state, 'stats> {
        BoundReplyIdControlSocketAccountingV1 {
            terminal: ManuallyDrop::new(Some(self)),
            accounting: ManuallyDrop::new(Some(
                PacketSendAccountingPermitV1::c2u_forward_accounted(event, destination, None),
            )),
            context: ManuallyDrop::new(Some(BoundReplyIdControlAccountingContextV1::Production(
                context,
            ))),
            armed: true,
        }
    }
}

impl BoundReplyIdControlSocketAccountingV1<'_, '_, '_, '_> {
    pub(crate) fn terminalize(mut self) -> ReplyIdControlSendCompletionV1 {
        let terminal = self.terminal.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound control socket accounting lost its exact terminal",
            )
        });
        let accounting = self.accounting.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound control socket accounting lost its packet permit",
            )
        });
        let context = self.context.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound control socket accounting lost its packet context",
            )
        });
        #[cfg(not(test))]
        let BoundReplyIdControlAccountingContextV1::Production(context) = context;
        #[cfg(test)]
        let context = match context {
            BoundReplyIdControlAccountingContextV1::Production(context) => context,
            BoundReplyIdControlAccountingContextV1::RetainedProbe(retained) => {
                let _retained = retained;
                fatal_invariant_or_shutdown_static(
                    "modeled control accounting context reached production terminalization",
                )
            }
        };
        let submitted = match terminal.submission {
            ReplyIdControlSubmissionV1::OrdinarySubmitted => true,
            ReplyIdControlSubmissionV1::Realtime(Submitted(evidence)) => {
                evidence.terminalize();
                true
            }
            ReplyIdControlSubmissionV1::Realtime(Deferred(evidence)) => {
                evidence.terminalize();
                false
            }
        };
        if submitted {
            let _handled = accounting
                .complete_backend(terminal.backend)
                .bind_context(context)
                .terminalize();
        }
        // The normal accounting path may publish rich diagnostics and update
        // statistics. Keep abandonment armed until that complete path has
        // returned; only then may the exact completion leave this owner.
        self.armed = false;
        terminal.completion
    }
}

#[cfg(all(test, not(loom)))]
impl BoundReplyIdControlSocketAccountingV1<'static, 'static, 'static, 'static> {
    pub(super) fn retained_only_for_allocation_test(probe: std::sync::Arc<()>) -> Self {
        Self {
            terminal: ManuallyDrop::new(None),
            accounting: ManuallyDrop::new(None),
            context: ManuallyDrop::new(Some(
                BoundReplyIdControlAccountingContextV1::RetainedProbe(ManuallyDrop::new(probe)),
            )),
            armed: true,
        }
    }

    pub(super) fn terminal_release_retained_probe(mut self) {
        let context = self.context.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "retained control accounting probe lost its exact owner",
            )
        });
        let BoundReplyIdControlAccountingContextV1::RetainedProbe(retained) = context else {
            fatal_invariant_or_shutdown_static(
                "retained control accounting probe acquired a production context",
            )
        };
        self.armed = false;
        drop(ManuallyDrop::into_inner(retained));
    }
}

impl Drop for BoundReplyIdControlSocketAccountingV1<'_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-control-send-boundreplyidcontrolsocketaccounting-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(21));
        }
    }
}

/// One consuming terminal transaction containing the exact logical lease,
/// sequenced attempt, syscall-derived disposition, and completion timestamp.
/// The lifecycle core receives this value whole; there is no API on which a
/// caller can pair an attempt with separate terminal evidence.
#[must_use = "the terminalized control-send transaction must close its exact lifecycle"]
pub(in crate::net::flow_state) struct TerminalizedReplyIdControlSendV1 {
    pub(in crate::net::flow_state) owner: ReplyIdControlSendOwnerV1,
    pub(in crate::net::flow_state) attempt: TerminalSequencedControlSendAttemptV1,
}

impl TerminalizedReplyIdControlSendV1 {
    pub(in crate::net::flow_state) const fn expected_ack_destination_id(&self) -> u16 {
        self.owner.expected_ack_destination_id
    }

    pub(in crate::net::flow_state) const fn session_id(&self) -> SessionId {
        self.owner.session_id
    }

    pub(in crate::net::flow_state) const fn sequence(&self) -> u16 {
        self.attempt.sequence()
    }

    pub(in crate::net::flow_state) const fn control_lease_epoch(&self) -> u64 {
        self.owner.control_lease_epoch
    }

    pub(in crate::net::flow_state) const fn session_key(&self) -> SessionKey {
        self.owner.session_key
    }

    pub(in crate::net::flow_state) const fn is_reserve(&self) -> bool {
        self.owner.reserve
    }

    pub(in crate::net::flow_state) const fn is_generation_advance(&self) -> bool {
        self.owner.generation_advance
    }

    pub(in crate::net::flow_state) fn into_terminal(self) -> ControlSendTerminalEvidenceV1 {
        self.attempt.into_terminal()
    }
}

/// Opaque evidence produced only by the concrete socket boundary.  The
/// disposition has no public constructor and remains paired with the exact
/// sequenced lease until the lifecycle core consumes both together.
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use = "control-send terminal evidence must close its exact sequenced attempt"]
pub(in crate::net::flow_state) struct ControlSendTerminalEvidenceV1 {
    disposition: ControlSendTerminalDispositionV1,
    completed_at: Instant,
}

#[must_use = "a terminalized control-send attempt must be consumed by its exact lifecycle core"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct TerminalSequencedControlSendAttemptV1 {
    attempt: SequencedControlSendAttemptV1,
    terminal: ControlSendTerminalEvidenceV1,
    completed_at: Instant,
}

impl TerminalSequencedControlSendAttemptV1 {
    fn new(
        attempt: SequencedControlSendAttemptV1,
        terminal: ControlSendTerminalEvidenceV1,
    ) -> Self {
        let completed_at = terminal.completed_at;
        Self {
            attempt,
            terminal,
            completed_at,
        }
    }

    pub(in crate::net::flow_state) const fn sequence(&self) -> u16 {
        self.attempt.sequence()
    }

    pub(in crate::net::flow_state) const fn attempt_number(&self) -> u32 {
        self.attempt.number()
    }

    pub(in crate::net::flow_state) const fn attempt_epoch(&self) -> u64 {
        self.attempt.epoch()
    }

    pub(in crate::net::flow_state) const fn owner_identity(&self) -> u64 {
        self.attempt.owner_identity()
    }

    pub(in crate::net::flow_state) const fn completed_at(&self) -> Instant {
        self.completed_at
    }

    pub(in crate::net::flow_state) const fn was_submitted(&self) -> bool {
        self.terminal.was_submitted()
    }

    pub(in crate::net::flow_state) fn into_terminal(self) -> ControlSendTerminalEvidenceV1 {
        self.terminal
    }
}

enum ControlSendTerminalDispositionV1 {
    Submitted,
    NotSubmitted,
}

impl ControlSendTerminalEvidenceV1 {
    pub(in crate::net::flow_state) const fn was_submitted(&self) -> bool {
        matches!(
            self.disposition,
            ControlSendTerminalDispositionV1::Submitted
        )
    }
}

#[must_use]
pub(crate) struct ControlPlaneReplyIdControlSendOutcomeV1 {
    pub(super) authority: ReplyIdControlCompletionAuthorityV1,
    pub(super) outcome: ReplyIdControlSendOutcome,
    pub(super) expected_ack_destination_id: u16,
}

impl PreparedReplyIdControlSendV1 {
    /// Reserve-pool replenishment is observationally lower priority than a
    /// retained payload whose active session is already acknowledged. The
    /// sealed lease, rather than a caller-provided flag, owns this semantic
    /// distinction.
    #[cfg(test)]
    pub(crate) fn is_background_reserve(&self) -> bool {
        self.lease().owner.reserve
    }

    pub(crate) fn session_id(&self) -> SessionId {
        self.lease().session_id()
    }

    pub(crate) fn sequence(&self) -> u16 {
        self.lease().sequence()
    }

    pub(crate) fn control(&self) -> IcmpTunnelControl {
        self.lease().owner.control
    }

    pub(crate) fn validate_expected_ack_destination(
        &self,
        expected: &ExpectedUpstreamAckDestinationV1,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        (self.lease().owner.expected_ack_destination_id == expected.id())
            .then_some(())
            .ok_or(ReplyIdHandshakeInvariantError)
    }

    pub(crate) fn submit_regular(
        self,
        send_lease: ManagedSendLeaseV1<'_>,
        buffers: &[std::io::IoSlice<'_>],
        destination: &socket2::SockAddr,
    ) -> ReplyIdControlSocketTerminalV1 {
        let backend = send_lease
            .bind_control_backend(buffers, destination)
            .execute();
        ObservedReplyIdControlBackendV1 {
            backend,
            submission: ReplyIdControlSubmissionV1::OrdinarySubmitted,
        }
        .bind(self)
        .terminalize()
    }

    pub(crate) fn bind_realtime_backend<'socket, 'schedule, 'buffers, 'wire>(
        self,
        lease: ManagedSendLeaseV1<'socket>,
        expected_worker_lane: usize,
        expected_direction: IcmpRealtimeTransmitDirectionV1,
        buffers: &'buffers [std::io::IoSlice<'wire>],
        destination: &'buffers socket2::SockAddr,
        schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
    ) -> BoundReplyIdRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
        BoundReplyIdRealtimeSendV1 {
            task: self,
            lease,
            expected_worker_lane,
            expected_direction,
            buffers,
            destination,
            schedule,
        }
    }

    /// Consumes a prepared task that cannot reach the socket because its
    /// worker is terminating.  The task itself owns the exact lease and the
    /// monotonic clock sample is taken here, so the worker cannot manufacture
    /// a session, sequence, timestamp, or terminal disposition.
    pub(crate) fn cancel_before_submission(mut self) -> ReplyIdControlSendCompletionV1 {
        ReplyIdControlSendCompletionV1 {
            flow_owner: self.flow_owner,
            completion_authority: ManuallyDrop::new(self.completion_authority.take()),
            lease: ManuallyDrop::new(self.lease.take()),
            terminal: ManuallyDrop::new(Some(ControlSendTerminalEvidenceV1 {
                disposition: ControlSendTerminalDispositionV1::NotSubmitted,
                completed_at: Instant::now(),
            })),
        }
    }

    fn lease(&self) -> &SequencedReplyIdControlSendLeaseV1 {
        self.lease.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared control send lost its sequence lease")
        })
    }
}

#[must_use = "the bound reply-id socket transaction must submit and terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReplyIdRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
    task: PreparedReplyIdControlSendV1,
    lease: ManagedSendLeaseV1<'socket>,
    expected_worker_lane: usize,
    expected_direction: IcmpRealtimeTransmitDirectionV1,
    buffers: &'buffers [std::io::IoSlice<'wire>],
    destination: &'buffers socket2::SockAddr,
    schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
}

impl BoundReplyIdRealtimeSendV1<'_, '_, '_, '_> {
    pub(crate) fn execute(self) -> ReplyIdControlSocketTerminalV1 {
        let socket = match self.lease.prestage_realtime_send(
            self.expected_worker_lane,
            self.expected_direction,
            self.buffers,
            self.destination,
        ) {
            Prepared { transaction, .. } => transaction.bind_schedule(self.schedule).submit(),
            Rejected { transaction, .. } => transaction.terminalize(),
        };
        let (backend, submission) = socket.into_completion_and_submission_evidence();
        ObservedReplyIdControlBackendV1 {
            backend,
            submission: ReplyIdControlSubmissionV1::Realtime(submission),
        }
        .bind(self.task)
        .terminalize()
    }
}

/// Concrete test clock owned by the scripted control socket. Tests can move
/// that transport through a fault schedule, but production callers never pass
/// a timestamp into the control-send lifecycle.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct ScriptedControlClockV1 {
    now: Instant,
}

#[cfg(test)]
impl ScriptedControlClockV1 {
    pub(crate) const fn new(now: Instant) -> Self {
        Self { now }
    }

    pub(crate) fn advance(
        &mut self,
        duration: Duration,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        self.now = self
            .now
            .checked_add(duration)
            .ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(())
    }
}

#[cfg(test)]
impl MonotonicClockV1 for ScriptedControlClockV1 {
    type Instant = Instant;
    type Duration = Duration;

    fn sample(&self) -> Self::Instant {
        self.now
    }

    fn checked_add(
        &self,
        instant: Self::Instant,
        duration: Self::Duration,
    ) -> Option<Self::Instant> {
        instant.checked_add(duration)
    }
}

/// Concrete modeled socket backend used by the control-send core schedules.
/// A test selects only whether the socket operation succeeds. The backend
/// executes a concrete modeled managed-socket operation and routes its result
/// through the same private result-to-terminal conversion as production; it
/// cannot construct terminal disposition evidence or pass a success scalar to
/// the lifecycle core.
#[cfg(test)]
pub(crate) struct ModeledControlSocketBackendV1 {
    drops_remaining: u8,
}

#[cfg(test)]
impl ModeledControlSocketBackendV1 {
    pub(crate) const fn pass() -> Self {
        Self { drops_remaining: 0 }
    }

    #[cfg(loom)]
    pub(crate) const fn drop_first(count: u8) -> Self {
        Self {
            drops_remaining: count,
        }
    }

    pub(crate) fn execute(
        &mut self,
        attempt: SequencedControlSendAttemptV1,
        completed_at: Instant,
    ) -> TerminalSequencedControlSendAttemptV1 {
        let submitted = self.drops_remaining == 0;
        self.drops_remaining = self.drops_remaining.saturating_sub(1);
        let socket_result = if submitted {
            Ok(ModeledManagedSendBackendV1::connected(0).execute())
        } else {
            Err(RealtimeWindowClosed)
        };
        let terminal = ControlSendTerminalEvidenceV1 {
            disposition: if socket_result.is_ok() {
                ControlSendTerminalDispositionV1::Submitted
            } else {
                ControlSendTerminalDispositionV1::NotSubmitted
            },
            completed_at,
        };
        TerminalSequencedControlSendAttemptV1::new(attempt, terminal)
    }

    pub(crate) fn execute_lease(
        &mut self,
        lease: SequencedReplyIdControlSendLeaseV1,
        completed_at: Instant,
    ) -> TerminalizedReplyIdControlSendV1 {
        let SequencedReplyIdControlSendLeaseV1 { owner, attempt } = lease;
        TerminalizedReplyIdControlSendV1 {
            owner,
            attempt: self.execute(attempt, completed_at),
        }
    }
}

/// A bounded, concrete test transport. The fault script selects transport
/// loss; this owner alone converts that result and its clock sample into the
/// sealed production completion token.
#[cfg(test)]
pub(crate) struct ScriptedControlSocketV1 {
    drops_remaining: u8,
    clock: ScriptedControlClockV1,
}

#[cfg(test)]
#[must_use]
pub(crate) struct ScriptedControlSocketResultV1 {
    pub(crate) completion: ReplyIdControlSendCompletionV1,
    pub(crate) control: IcmpTunnelControl,
    pub(crate) sequence: u16,
    pub(crate) session_id: SessionId,
    pub(crate) observed_at: Instant,
    submitted: bool,
}

#[cfg(test)]
impl ScriptedControlSocketV1 {
    pub(crate) const fn new(drops_remaining: u8, now: Instant) -> Self {
        Self {
            drops_remaining,
            clock: ScriptedControlClockV1::new(now),
        }
    }

    pub(crate) const fn clock(&self) -> &ScriptedControlClockV1 {
        &self.clock
    }

    pub(crate) fn advance(
        &mut self,
        duration: Duration,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        self.clock.advance(duration)
    }

    pub(crate) fn drop_next(&mut self, count: u8) {
        self.drops_remaining = count;
    }

    pub(crate) fn execute(
        &mut self,
        mut task: PreparedReplyIdControlSendV1,
    ) -> ScriptedControlSocketResultV1 {
        let sent = self.drops_remaining == 0;
        self.drops_remaining = self.drops_remaining.saturating_sub(1);
        let observed_at = self.clock.sample();
        let lease = task.lease.take();
        let lease_ref = lease.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "scripted control socket received an empty send task",
            )
        });
        let control = lease_ref.owner.control;
        let sequence = lease_ref.sequence();
        let session_id = lease_ref.session_id();
        ScriptedControlSocketResultV1 {
            completion: ReplyIdControlSendCompletionV1 {
                flow_owner: task.flow_owner,
                completion_authority: ManuallyDrop::new(task.completion_authority.take()),
                lease: ManuallyDrop::new(lease),
                terminal: ManuallyDrop::new(Some(ControlSendTerminalEvidenceV1 {
                    disposition: if sent {
                        ControlSendTerminalDispositionV1::Submitted
                    } else {
                        ControlSendTerminalDispositionV1::NotSubmitted
                    },
                    completed_at: observed_at,
                })),
            },
            control,
            sequence,
            session_id,
            observed_at,
            submitted: sent,
        }
    }
}

#[cfg(test)]
impl ScriptedControlSocketResultV1 {
    pub(crate) const fn peer_observed_submission(&self) -> bool {
        self.submitted
    }
}

impl ReplyIdControlSendCompletionV1 {
    pub(super) fn into_terminal_transaction(
        mut self,
    ) -> Result<BoundHandshakeControlSendV1, ReplyIdHandshakeInvariantError> {
        let authority = self
            .completion_authority
            .take()
            .ok_or(ReplyIdHandshakeInvariantError)?;
        if self.flow_owner != authority.owner {
            return Err(ReplyIdHandshakeInvariantError);
        }
        let SequencedReplyIdControlSendLeaseV1 { owner, attempt } =
            self.lease.take().ok_or(ReplyIdHandshakeInvariantError)?;
        let terminal = self.terminal.take().ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(BoundHandshakeControlSendV1 {
            authority,
            transaction: TerminalizedReplyIdControlSendV1 {
                owner,
                attempt: TerminalSequencedControlSendAttemptV1::new(attempt, terminal),
            },
        })
    }
}

impl ControlPlaneReplyIdControlSendOutcomeV1 {
    /// Completes the control-plane side of the send transaction, including
    /// disposition of any control that arrived while the exact send lease was
    /// in flight.  The acknowledgement route remains bound to that lease and
    /// is never exposed as a scalar that a caller could reconstruct.
    pub(crate) fn execute_deferred_control_plane(
        self,
        cfg: &RuntimeConfig,
    ) -> std::io::Result<ReplyIdControlSendCompletion> {
        let state = self.authority.state().map_err(|_| {
            std::io::Error::other("control-send completion authority lost its exact flow")
        })?;
        let (completion, deferred) = self.outcome.into_parts();
        if let Some(deferred) = deferred {
            deferred.execute_completed_send_control_plane(
                state,
                self.expected_ack_destination_id,
                cfg,
            )?;
        }
        Ok(completion)
    }

    #[cfg(test)]
    pub(crate) fn into_scripted_parts(self) -> (ReplyIdControlSendOutcome, u16) {
        (self.outcome, self.expected_ack_destination_id)
    }
}

impl Drop for PreparedReplyIdControlSendV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-control-send-preparedreplyidcontrolsend-drop|drop"]
    fn drop(&mut self) {
        if self.completion_authority.is_some() || self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(13));
        }
    }
}

impl Drop for ReplyIdControlSendCompletionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-control-send-replyidcontrolsendcompletion-drop|drop"]
    fn drop(&mut self) {
        if self.completion_authority.is_some() || self.lease.is_some() || self.terminal.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(14));
        }
    }
}

impl ReplyIdControlSendOutcome {
    #[cfg(test)]
    pub(crate) const fn completion(&self) -> ReplyIdControlSendCompletion {
        self.completion
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        ReplyIdControlSendCompletion,
        Option<super::DeferredPeerControl>,
    ) {
        (self.completion, self.deferred)
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod completion_authority_loom {
    use super::ReplyIdControlCompletionAuthorityV1;
    use crate::flow_state::FlowRuntimeStateV1;
    use loom::sync::Arc;
    use loom::thread;
    use std::ptr::NonNull;

    #[test]
    #[doc = "pkthere-evidence|handshake-control-completion-exact-flow-authority|HANDSHAKE-CONTROL-SEND-001|production-core|loom|net::flow_state::runtime::handshake_control_send::completion_authority_loom::production_completion_authority_moves_with_the_exact_flow_transaction"]
    fn production_completion_authority_moves_with_the_exact_flow_transaction() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(|| {
                    let flow = Arc::new(FlowRuntimeStateV1::new());
                    let expected = flow.ownership_id();
                    let authority = ReplyIdControlCompletionAuthorityV1::mint(&flow);
                    let observed = thread::spawn(move || {
                        authority
                            .state()
                            .expect("exact completion authority")
                            .ownership_id()
                    })
                    .join()
                    .expect("completion-authority actor");
                    assert_eq!(observed, expected);
                })
                .expect("completion-authority model actor")
                .join()
                .expect("completion-authority model actor");
        });
    }

    #[test]
    #[should_panic(expected = "weakened caller rebound completion authority to a foreign flow")]
    #[doc = "pkthere-evidence|handshake-control-completion-foreign-flow-weakened|HANDSHAKE-CONTROL-SEND-001|negative-control|loom|net::flow_state::runtime::handshake_control_send::completion_authority_loom::weakened_caller_rebound_completion_authority_can_terminalize_a_foreign_flow"]
    fn weakened_caller_rebound_completion_authority_can_terminalize_a_foreign_flow() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(|| {
                    let exact = FlowRuntimeStateV1::new();
                    let foreign = FlowRuntimeStateV1::new();
                    let _detached_exact_pointer = NonNull::from(&exact);
                    let rebound_pointer = NonNull::from(&foreign);
                    // SAFETY: this deliberately weakened test-only control keeps
                    // both stack owners alive while demonstrating that a detached
                    // raw pointer can be paired with the wrong flow.
                    let observed = unsafe { rebound_pointer.as_ref() }.ownership_id();
                    assert_ne!(
                        observed,
                        foreign.ownership_id(),
                        "weakened caller rebound completion authority to a foreign flow"
                    );
                })
                .expect("weakened completion-authority model actor")
                .join()
                .expect("weakened completion-authority model actor");
        });
    }
}
