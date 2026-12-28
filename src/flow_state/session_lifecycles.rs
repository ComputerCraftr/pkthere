use super::{PendingIcmpClientLockMismatch, ReplyIdHandshakeInvariantError, SessionId, SessionKey};
use crate::app_runtime::{ControlBitmapAllocationDimensionV1, ControlSendAllocationDimensionV1};
use crate::atomic_core::MonotonicClockV1 as _;
use crate::atomic_core::SystemMonotonicClockV1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::MAX_FORWARDING_THREADS;
use crate::flow_state::handshake::retry_backoff;
use crate::flow_state::runtime::handshake_control_send::ControlSendTerminalEvidenceV1;
use crate::flow_state::runtime::handshake_control_send::TerminalSequencedControlSendAttemptV1;
use crate::flow_state::runtime::handshake_control_send::TerminalizedReplyIdControlSendV1;
use crate::net::framing_shim::IcmpTunnelControl;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::SessionControlSendEvidenceV1;
use std::mem::ManuallyDrop;
use std::time::Instant;

pub(crate) fn take_retained_owner_v1<T>(
    slot: &mut ManuallyDrop<Option<T>>,
    message: &'static str,
) -> T {
    slot.take()
        .unwrap_or_else(|| fatal_invariant_or_shutdown_static(message))
}

pub(super) struct SentControlSequences {
    bitmap: Box<[u64]>,
}

impl SentControlSequences {
    pub(super) const WORD_COUNT: usize = (u16::MAX as usize + 1) / u64::BITS as usize;

    fn from_workspace(dimension: ControlBitmapAllocationDimensionV1) -> Self {
        Self {
            bitmap: vec![0; dimension.into_word_count()].into_boxed_slice(),
        }
    }

    fn insert(&mut self, sequence: u16) -> Result<(), ReplyIdHandshakeInvariantError> {
        let index = usize::from(sequence);
        let bit = 1_u64 << (index % u64::BITS as usize);
        let Some(word) = self.bitmap.get_mut(index / u64::BITS as usize) else {
            return Err(ReplyIdHandshakeInvariantError);
        };
        if *word & bit != 0 {
            return Err(ReplyIdHandshakeInvariantError);
        }
        *word |= bit;
        Ok(())
    }

    fn contains(&self, sequence: u16) -> bool {
        let index = usize::from(sequence);
        self.bitmap
            .get(index / u64::BITS as usize)
            .is_some_and(|word| *word & (1_u64 << (index % u64::BITS as usize)) != 0)
    }

    fn remove(&mut self, sequence: u16) -> bool {
        let index = usize::from(sequence);
        let bit = 1_u64 << (index % u64::BITS as usize);
        let Some(word) = self.bitmap.get_mut(index / u64::BITS as usize) else {
            return false;
        };
        let existed = *word & bit != 0;
        *word &= !bit;
        existed
    }

    fn is_empty(&self) -> bool {
        self.bitmap.iter().all(|word| *word == 0)
    }

    fn clear(&mut self) {
        self.bitmap.fill(0);
    }
}

#[cfg(test)]
impl ControlSendV1 {
    pub(super) fn reserved_bitmap_words_for_test(&self) -> usize {
        self.in_flight_control_sequences.bitmap.len() + self.sent_control_sequences.bitmap.len()
    }
}

pub(super) const fn control_send_reserved_bytes_v1() -> usize {
    std::mem::size_of::<ControlSendV1>()
        .saturating_add(SentControlSequences::WORD_COUNT.saturating_mul(std::mem::size_of::<u64>()))
        .saturating_add(SentControlSequences::WORD_COUNT.saturating_mul(std::mem::size_of::<u64>()))
}

#[must_use]
pub(super) struct ControlSendV1 {
    owner_identity: u64,
    deadline: Instant,
    next_control_attempt: Instant,
    control_attempts: u32,
    control_in_flight: bool,
    in_flight_sequence: Option<u16>,
    in_flight_control_sequences: SentControlSequences,
    sent_control_sequences: SentControlSequences,
    attempt_epoch: u64,
    invalidated_lease_epoch: u64,
}

/// ACK-winning leases remain independently identifiable after their control
/// storage is recycled. Entries are consumed only by their exact completion.
#[must_use = "an ACK-winning lease must remain bound until its exact completion"]
struct AcknowledgedLeaseV1 {
    owner: u64,
    attempt: u32,
    epoch: u64,
    sequence: u16,
    flow_lease_epoch: u64,
}

pub(super) struct AcknowledgedLeaseLedgerV1 {
    slots: [Option<AcknowledgedLeaseV1>; MAX_FORWARDING_THREADS],
    outstanding: usize,
}

#[must_use = "the exact completion must remain bound to its ACK resolution"]
pub(super) enum AcknowledgedLeaseResolutionV1 {
    Matched(ControlSendTerminalEvidenceV1),
    Unmatched(TerminalizedReplyIdControlSendV1),
}

impl AcknowledgedLeaseLedgerV1 {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_FORWARDING_THREADS],
            outstanding: 0,
        }
    }

    fn record(
        &mut self,
        evidence: AcknowledgedLeaseV1,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(ReplyIdHandshakeInvariantError)?;
        *slot = Some(evidence);
        self.outstanding += 1;
        Ok(())
    }

    fn consume_exact(
        &mut self,
        attempt: &TerminalSequencedControlSendAttemptV1,
        flow_lease_epoch: u64,
    ) -> bool {
        let slot = self.slots.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|evidence| {
                evidence.owner == attempt.owner_identity()
                    && evidence.attempt == attempt.attempt_number()
                    && evidence.epoch == attempt.attempt_epoch()
                    && evidence.sequence == attempt.sequence()
                    && evidence.flow_lease_epoch == flow_lease_epoch
            })
        });
        if let Some(slot) = slot {
            let _evidence = slot.take();
            self.outstanding -= 1;
            true
        } else {
            false
        }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.outstanding == 0
    }

    pub(super) fn resolve(
        &mut self,
        transaction: TerminalizedReplyIdControlSendV1,
    ) -> AcknowledgedLeaseResolutionV1 {
        if self.consume_exact(&transaction.attempt, transaction.control_lease_epoch()) {
            AcknowledgedLeaseResolutionV1::Matched(transaction.into_terminal())
        } else {
            AcknowledgedLeaseResolutionV1::Unmatched(transaction)
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn consume_exact_for_model(
        &mut self,
        attempt: &TerminalSequencedControlSendAttemptV1,
        flow_lease_epoch: u64,
    ) -> bool {
        self.consume_exact(attempt, flow_lease_epoch)
    }
}

/// Proof that every worker-owned control-send lease minted before a pool
/// reset has been made stale before its physical storage is retired.
///
/// The directional Tx owner is the only constructor.  A delayed syscall
/// completion checks the owner's lease epoch before looking up mutable control
/// storage, so holding this proof makes it safe to clear an old in-flight bit
/// and reuse the storage for a successor transaction.
#[must_use = "invalidated control leases must retire or rearm their owned control storage"]
pub(super) struct InvalidatedControlLeasesV1 {
    lease_epoch: u64,
}

impl InvalidatedControlLeasesV1 {
    /// Advances the authoritative Tx-owner epoch and returns the only proof
    /// that can move an old control-send owner into the invalidated typestate.
    pub(in crate::net::flow_state) fn advance(owner: &mut super::SessionPoolTxLifecycleV1) -> Self {
        super::advance_nonwrapping_epoch(
            &mut owner.control.control_lease_epoch,
            &mut owner.control.control_lease_epoch_exhausted,
        );
        Self {
            lease_epoch: owner.control.control_lease_epoch,
        }
    }

    pub(super) const fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }
}

/// A control-send owner whose previously issued worker leases have been made
/// stale by the authoritative Tx epoch transition.  It must be explicitly
/// rearmed or retired; ordinary `ControlSendV1` methods cannot skip this phase.
#[must_use = "invalidated control storage must be rearmed or retired"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct InvalidatedControlSendV1 {
    control: ManuallyDrop<Option<ControlSendV1>>,
    lease_epoch: u64,
    rearm_at: Option<Instant>,
    rearm_deadline: Option<Instant>,
    terminal: bool,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) struct UnsequencedControlSendAttemptV1 {
    owner_identity: u64,
    attempt: u32,
    epoch: u64,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) struct SequencedControlSendAttemptV1 {
    owner_identity: u64,
    attempt: u32,
    sequence: u16,
    epoch: u64,
}

/// Consuming terminal transition returned by the exact control-send core.
/// It carries the socket-produced evidence forward even when the attempt is
/// stale, so no caller can replace the disposition after sequence matching.
#[must_use = "the control-send terminal transition must be propagated"]
pub(super) struct ControlSendSequenceTerminalV1 {
    applied: bool,
    terminal: ControlSendTerminalEvidenceV1,
}

#[must_use = "a bound control-send terminal must consume its exact lifecycle"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct BoundControlSendTerminalV1<'owner> {
    control: &'owner mut ControlSendV1,
    attempt: TerminalSequencedControlSendAttemptV1,
}

impl BoundControlSendTerminalV1<'_> {
    pub(in crate::net::flow_state) fn terminalize(
        self,
    ) -> Result<ControlSendSequenceTerminalV1, ReplyIdHandshakeInvariantError> {
        self.control.complete_sequence(self.attempt)
    }
}

impl ControlSendSequenceTerminalV1 {
    pub(super) const fn applied(&self) -> bool {
        self.applied
    }

    pub(super) fn into_terminal(self) -> ControlSendTerminalEvidenceV1 {
        self.terminal
    }
}

impl UnsequencedControlSendAttemptV1 {
    pub(super) const fn number(&self) -> u32 {
        self.attempt
    }
}

impl SequencedControlSendAttemptV1 {
    pub(super) const fn number(&self) -> u32 {
        self.attempt
    }

    pub(super) const fn sequence(&self) -> u16 {
        self.sequence
    }

    pub(super) const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(super) const fn owner_identity(&self) -> u64 {
        self.owner_identity
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ReplyIdControlSendLeaseV1 {
    pub(super) owner: ReplyIdControlSendOwnerV1,
    pub(super) attempt: UnsequencedControlSendAttemptV1,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ReplyIdControlSendOwnerV1 {
    pub(crate) expected_ack_destination_id: u16,
    pub(crate) session_key: SessionKey,
    pub(crate) session_id: SessionId,
    pub(crate) reset_challenge: u64,
    pub(crate) control: IcmpTunnelControl,
    pub(super) control_lease_epoch: u64,
    pub(super) reserve: bool,
    pub(super) generation_advance: bool,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct SequencedReplyIdControlSendLeaseV1 {
    pub(super) owner: ReplyIdControlSendOwnerV1,
    pub(super) attempt: SequencedControlSendAttemptV1,
}

impl SequencedReplyIdControlSendLeaseV1 {
    pub(crate) const fn sequence(&self) -> u16 {
        self.attempt.sequence()
    }

    pub(crate) const fn session_id(&self) -> SessionId {
        self.owner.session_id
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyIdControlSequenceRecordV1 {
    Recorded(SequencedReplyIdControlSendLeaseV1),
    HandshakeAdvanced,
    ResetWon,
}

impl ControlSendV1 {
    pub(in crate::net::flow_state) fn bind_terminal(
        &mut self,
        attempt: TerminalSequencedControlSendAttemptV1,
    ) -> BoundControlSendTerminalV1<'_> {
        BoundControlSendTerminalV1 {
            control: self,
            attempt,
        }
    }

    #[cfg(test)]
    pub(super) fn new(owner_identity: u64, now: Instant, deadline: Instant) -> Self {
        Self::from_workspace(
            ControlSendAllocationDimensionV1::for_test(),
            owner_identity,
            now,
            deadline,
        )
    }

    pub(super) fn from_workspace(
        dimension: ControlSendAllocationDimensionV1,
        owner_identity: u64,
        now: Instant,
        deadline: Instant,
    ) -> Self {
        let [in_flight, sent] = dimension.into_bitmaps();
        Self {
            owner_identity,
            deadline,
            next_control_attempt: now,
            control_attempts: 0,
            control_in_flight: false,
            in_flight_sequence: None,
            in_flight_control_sequences: SentControlSequences::from_workspace(in_flight),
            sent_control_sequences: SentControlSequences::from_workspace(sent),
            attempt_epoch: 0,
            invalidated_lease_epoch: 0,
        }
    }

    pub(super) fn lease_due(
        &mut self,
        now: Instant,
        maximum_attempts: u32,
    ) -> Result<Option<UnsequencedControlSendAttemptV1>, ReplyIdHandshakeInvariantError> {
        if self.control_in_flight
            || now >= self.deadline
            || now < self.next_control_attempt
            || self.control_attempts >= maximum_attempts
        {
            return Ok(None);
        }
        self.control_attempts = self
            .control_attempts
            .checked_add(1)
            .ok_or(ReplyIdHandshakeInvariantError)?;
        self.control_in_flight = true;
        Ok(Some(UnsequencedControlSendAttemptV1 {
            owner_identity: self.owner_identity,
            attempt: self.control_attempts,
            epoch: self.attempt_epoch,
        }))
    }

    pub(super) fn is_due(&self, now: Instant, maximum_attempts: u32) -> bool {
        !self.control_in_flight
            && now < self.deadline
            && now >= self.next_control_attempt
            && self.control_attempts < maximum_attempts
    }

    pub(super) fn record_sequence(
        &mut self,
        attempt: UnsequencedControlSendAttemptV1,
        sequence: u16,
    ) -> Result<SequencedControlSendAttemptV1, ReplyIdHandshakeInvariantError> {
        if !self.matches_in_flight(attempt.number(), attempt.epoch)
            || attempt.owner_identity != self.owner_identity
            || self.sent_control_sequences.contains(sequence)
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.in_flight_control_sequences.insert(sequence)?;
        self.in_flight_sequence = Some(sequence);
        Ok(SequencedControlSendAttemptV1 {
            owner_identity: attempt.owner_identity,
            attempt: attempt.attempt,
            sequence,
            epoch: attempt.epoch,
        })
    }

    pub(super) fn complete_sequence(
        &mut self,
        terminal_attempt: TerminalSequencedControlSendAttemptV1,
    ) -> Result<ControlSendSequenceTerminalV1, ReplyIdHandshakeInvariantError> {
        if !self.matches_in_flight(
            terminal_attempt.attempt_number(),
            terminal_attempt.attempt_epoch(),
        ) || terminal_attempt.owner_identity() != self.owner_identity
            || !self
                .in_flight_control_sequences
                .remove(terminal_attempt.sequence())
        {
            return Ok(ControlSendSequenceTerminalV1 {
                applied: false,
                terminal: terminal_attempt.into_terminal(),
            });
        }
        if terminal_attempt.was_submitted() {
            self.sent_control_sequences
                .insert(terminal_attempt.sequence())?;
        }
        self.control_in_flight = false;
        self.in_flight_sequence = None;
        self.next_control_attempt = terminal_attempt
            .completed_at()
            .checked_add(retry_backoff())
            .ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(ControlSendSequenceTerminalV1 {
            applied: true,
            terminal: terminal_attempt.into_terminal(),
        })
    }

    pub(super) fn release_unsequenced(
        &mut self,
        attempt: UnsequencedControlSendAttemptV1,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        if !self.matches_in_flight(attempt.number(), attempt.epoch)
            || !self.in_flight_control_sequences.is_empty()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.control_in_flight = false;
        self.next_control_attempt = SystemMonotonicClockV1.sample();
        Ok(())
    }

    pub(super) fn acknowledges(&self, sequence: u16) -> bool {
        self.sent_control_sequences.contains(sequence)
            || self.in_flight_control_sequences.contains(sequence)
    }

    /// Consumes exact peer acknowledgement evidence for this control send.
    ///
    /// An acknowledgement can race ahead of local syscall-completion delivery.
    /// In that ordering, peer observation proves that the sequenced send
    /// occurred, so this transition closes the in-flight attempt before the
    /// lifecycle owner can recycle its physical control storage. A later local
    /// completion is stale and cannot mutate a successor transaction.
    pub(super) fn accept_acknowledged_sequence_with_ledger(
        &mut self,
        sequence: u16,
        ledger: &mut AcknowledgedLeaseLedgerV1,
        flow_lease_epoch: u64,
    ) -> Result<bool, ReplyIdHandshakeInvariantError> {
        if self.sent_control_sequences.contains(sequence) {
            if self.control_in_flight {
                self.record_ack_winner(ledger, flow_lease_epoch)?;
                self.advance_attempt_epoch()?;
                self.control_in_flight = false;
                self.in_flight_sequence = None;
                self.in_flight_control_sequences.clear();
            }
            return Ok(true);
        }
        if !self.in_flight_control_sequences.contains(sequence) {
            return Ok(false);
        }
        if !self.control_in_flight || self.in_flight_sequence != Some(sequence) {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.record_ack_winner(ledger, flow_lease_epoch)?;
        if !self.in_flight_control_sequences.remove(sequence)
            || !self.in_flight_control_sequences.is_empty()
        {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.sent_control_sequences.insert(sequence)?;
        self.control_in_flight = false;
        self.in_flight_sequence = None;
        Ok(true)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn accept_acknowledged_sequence(
        &mut self,
        sequence: u16,
    ) -> Result<bool, ReplyIdHandshakeInvariantError> {
        self.accept_acknowledged_sequence_with_ledger(
            sequence,
            &mut AcknowledgedLeaseLedgerV1::new(),
            0,
        )
    }

    fn record_ack_winner(
        &self,
        ledger: &mut AcknowledgedLeaseLedgerV1,
        flow_lease_epoch: u64,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        if let Some(sequence) = self.in_flight_sequence {
            ledger.record(AcknowledgedLeaseV1 {
                owner: self.owner_identity,
                attempt: self.control_attempts,
                epoch: self.attempt_epoch,
                sequence,
                flow_lease_epoch,
            })?;
        }
        Ok(())
    }

    pub(super) fn sequence_in_flight(&self, sequence: u16) -> bool {
        self.in_flight_control_sequences.contains(sequence)
    }

    pub(super) fn was_sent(&self, sequence: u16) -> bool {
        self.sent_control_sequences.contains(sequence)
    }

    pub(super) fn restart(&mut self, now: Instant) -> Result<(), ReplyIdHandshakeInvariantError> {
        if self.control_in_flight || !self.in_flight_control_sequences.is_empty() {
            return Err(ReplyIdHandshakeInvariantError);
        }
        // A quiescent owner can still have a delayed ACK-winning completion.
        // Advancing the epoch prevents a restarted numeric attempt from
        // matching that receipt after control storage is reused.
        self.advance_attempt_epoch()?;
        self.next_control_attempt = now;
        self.control_attempts = 0;
        Ok(())
    }

    pub(super) fn reset_for_new_transaction(
        &mut self,
        now: Instant,
        deadline: Instant,
    ) -> Result<(), ReplyIdHandshakeInvariantError> {
        if self.control_in_flight || !self.in_flight_control_sequences.is_empty() {
            return Err(ReplyIdHandshakeInvariantError);
        }
        self.advance_attempt_epoch()?;
        self.deadline = deadline;
        self.next_control_attempt = now;
        self.control_attempts = 0;
        self.control_in_flight = false;
        self.in_flight_sequence = None;
        self.in_flight_control_sequences.clear();
        self.sent_control_sequences.clear();
        Ok(())
    }

    /// Rearms storage only after the owning lifecycle has invalidated every
    /// previously minted lease.  This is distinct from ordinary reset: an
    /// in-flight operation may be abandoned here because its delayed
    /// completion can no longer address this transaction.
    pub(super) fn invalidate_leases(
        self,
        proof: &InvalidatedControlLeasesV1,
    ) -> InvalidatedControlSendV1 {
        InvalidatedControlSendV1 {
            control: ManuallyDrop::new(Some(self)),
            lease_epoch: proof.lease_epoch,
            rearm_at: None,
            rearm_deadline: None,
            terminal: false,
        }
    }

    /// Binds the exact replacement schedule before the invalidated owner can
    /// reach its terminal rearm. The terminal transition itself accepts no
    /// caller-provided timestamps or disposition.
    pub(super) fn invalidate_leases_for_rearm(
        self,
        proof: &InvalidatedControlLeasesV1,
        now: Instant,
        deadline: Instant,
    ) -> InvalidatedControlSendV1 {
        InvalidatedControlSendV1 {
            control: ManuallyDrop::new(Some(self)),
            lease_epoch: proof.lease_epoch,
            rearm_at: Some(now),
            rearm_deadline: Some(deadline),
            terminal: false,
        }
    }
}

impl InvalidatedControlSendV1 {
    pub(super) fn rearm(mut self) -> ControlSendV1 {
        let now = self.rearm_at.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "invalidated control-send owner reached rearm without a bound schedule",
            )
        });
        let deadline = self.rearm_deadline.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "invalidated control-send owner reached rearm without a bound deadline",
            )
        });
        let control = self.control.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("invalidated control-send owner was consumed twice")
        });
        if self.lease_epoch <= control.invalidated_lease_epoch {
            fatal_invariant_or_shutdown_static(
                "control-send storage received stale lease-invalidation evidence",
            );
        }
        control.invalidated_lease_epoch = self.lease_epoch;
        control.attempt_epoch = control.attempt_epoch.checked_add(1).unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "control-send attempt epoch exhausted during lease invalidation",
            )
        });
        control.deadline = deadline;
        control.next_control_attempt = now;
        control.control_attempts = 0;
        control.control_in_flight = false;
        control.in_flight_sequence = None;
        control.in_flight_control_sequences.clear();
        control.sent_control_sequences.clear();
        self.terminal = true;
        self.control.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "invalidated control-send owner disappeared before rearm",
            )
        })
    }

    pub(super) fn retire(self) -> ControlSendV1 {
        let mut owner = self;
        let deadline = owner
            .control
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "invalidated control-send owner disappeared before retirement",
                )
            })
            .deadline;
        owner.rearm_at = Some(deadline);
        owner.rearm_deadline = Some(deadline);
        owner.rearm()
    }
}

impl Drop for InvalidatedControlSendV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-lifecycles-invalidatedcontrolsend-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(15));
        }
    }
}

impl ControlSendV1 {
    pub(super) fn is_quiescent(&self) -> bool {
        !self.control_in_flight && self.in_flight_control_sequences.is_empty()
    }

    pub(super) const fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(super) const fn next_attempt(&self) -> Instant {
        self.next_control_attempt
    }

    pub(super) const fn in_flight(&self) -> bool {
        self.control_in_flight
    }

    fn matches_in_flight(&self, attempt: u32, epoch: u64) -> bool {
        self.control_in_flight && self.control_attempts == attempt && self.attempt_epoch == epoch
    }

    fn advance_attempt_epoch(&mut self) -> Result<(), ReplyIdHandshakeInvariantError> {
        self.attempt_epoch = self
            .attempt_epoch
            .checked_add(1)
            .ok_or(ReplyIdHandshakeInvariantError)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiveCandidateState {
    Negotiating,
    Expired,
    AckSending {
        installation_order: u64,
        in_flight: u16,
    },
    NegotiatedReady {
        installation_order: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ReceiveCandidateAckCoreV1 {
    absolute_deadline: Instant,
    state: ReceiveCandidateState,
}

#[must_use]
pub(super) struct ReceiveCandidateAckTransactionV1<'a> {
    candidate: &'a mut ReceiveCandidateAckCoreV1,
    next_installation_order: &'a mut u64,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) struct ReceiveCandidateAckPermitV1 {
    installation_order: u64,
}

impl ReceiveCandidateAckPermitV1 {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) const fn installation_order(&self) -> u64 {
        self.installation_order
    }
}

impl<'a> ReceiveCandidateAckTransactionV1<'a> {
    pub(super) const fn new(
        candidate: &'a mut ReceiveCandidateAckCoreV1,
        next_installation_order: &'a mut u64,
    ) -> Self {
        Self {
            candidate,
            next_installation_order,
        }
    }

    pub(super) fn begin_send(
        self,
        observed_at: Instant,
    ) -> Result<Option<ReceiveCandidateAckPermitV1>, PendingIcmpClientLockMismatch> {
        self.candidate
            .begin_send_owned(observed_at, self.next_installation_order)
    }
}

impl ReceiveCandidateAckCoreV1 {
    pub(super) const fn new(absolute_deadline: Instant) -> Self {
        Self {
            absolute_deadline,
            state: ReceiveCandidateState::Negotiating,
        }
    }

    pub(super) fn is_expired(self, now: Instant) -> bool {
        now >= self.absolute_deadline
            && matches!(
                self.state,
                ReceiveCandidateState::Negotiating | ReceiveCandidateState::AckSending { .. }
            )
    }

    pub(super) fn expire_if_due(&mut self, now: Instant, exact_observation_blocks: bool) -> bool {
        if !exact_observation_blocks && self.is_expired(now) {
            self.state = ReceiveCandidateState::Expired;
            true
        } else {
            false
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) const fn is_expired_terminal(self) -> bool {
        matches!(self.state, ReceiveCandidateState::Expired)
    }

    pub(super) fn is_live_at(self, observed_at: Instant) -> bool {
        match self.state {
            ReceiveCandidateState::Negotiating | ReceiveCandidateState::AckSending { .. } => {
                observed_at < self.absolute_deadline
            }
            ReceiveCandidateState::NegotiatedReady { .. } => true,
            ReceiveCandidateState::Expired => false,
        }
    }

    pub(super) fn is_negotiating(self) -> bool {
        matches!(self.state, ReceiveCandidateState::Negotiating)
    }

    pub(super) fn is_promotable(self) -> bool {
        matches!(
            self.state,
            ReceiveCandidateState::AckSending { .. }
                | ReceiveCandidateState::NegotiatedReady { .. }
        )
    }

    fn begin_send_owned(
        &mut self,
        observed_at: Instant,
        next_installation_order: &mut u64,
    ) -> Result<Option<ReceiveCandidateAckPermitV1>, PendingIcmpClientLockMismatch> {
        match self.state {
            ReceiveCandidateState::NegotiatedReady { .. } => Ok(None),
            ReceiveCandidateState::Expired => Err(PendingIcmpClientLockMismatch),
            ReceiveCandidateState::Negotiating | ReceiveCandidateState::AckSending { .. }
                if observed_at >= self.absolute_deadline =>
            {
                Err(PendingIcmpClientLockMismatch)
            }
            ReceiveCandidateState::AckSending {
                installation_order,
                in_flight,
            } => {
                let next_in_flight = in_flight
                    .checked_add(1)
                    .ok_or(PendingIcmpClientLockMismatch)?;
                self.state = ReceiveCandidateState::AckSending {
                    installation_order,
                    in_flight: next_in_flight,
                };
                Ok(Some(ReceiveCandidateAckPermitV1 { installation_order }))
            }
            ReceiveCandidateState::Negotiating => {
                let installation_order = *next_installation_order;
                *next_installation_order = installation_order
                    .checked_add(1)
                    .ok_or(PendingIcmpClientLockMismatch)?;
                self.state = ReceiveCandidateState::AckSending {
                    installation_order,
                    in_flight: 1,
                };
                Ok(Some(ReceiveCandidateAckPermitV1 { installation_order }))
            }
        }
    }

    pub(super) fn complete_bound_send(
        &mut self,
        permit: ReceiveCandidateAckPermitV1,
        completion: SessionControlSendEvidenceV1,
    ) -> Result<(), PendingIcmpClientLockMismatch> {
        let installation_order = permit.installation_order;
        match self.state {
            ReceiveCandidateState::NegotiatedReady {
                installation_order: current,
            } if current == installation_order => Ok(()),
            ReceiveCandidateState::AckSending {
                installation_order: current,
                in_flight,
            } if current == installation_order => {
                self.state = if completion.was_submitted() {
                    ReceiveCandidateState::NegotiatedReady { installation_order }
                } else if in_flight == 1 {
                    ReceiveCandidateState::Negotiating
                } else {
                    ReceiveCandidateState::AckSending {
                        installation_order,
                        in_flight: in_flight - 1,
                    }
                };
                Ok(())
            }
            ReceiveCandidateState::Negotiating
            | ReceiveCandidateState::Expired
            | ReceiveCandidateState::NegotiatedReady { .. }
            | ReceiveCandidateState::AckSending { .. } => Err(PendingIcmpClientLockMismatch),
        }
    }

    pub(super) fn ready_installation_order(self) -> Option<u64> {
        match self.state {
            ReceiveCandidateState::NegotiatedReady { installation_order } => {
                Some(installation_order)
            }
            ReceiveCandidateState::Negotiating
            | ReceiveCandidateState::Expired
            | ReceiveCandidateState::AckSending { .. } => None,
        }
    }

    pub(super) fn promotable_installation_order(self) -> Option<u64> {
        match self.state {
            ReceiveCandidateState::AckSending {
                installation_order, ..
            }
            | ReceiveCandidateState::NegotiatedReady { installation_order } => {
                Some(installation_order)
            }
            ReceiveCandidateState::Negotiating | ReceiveCandidateState::Expired => None,
        }
    }

    pub(super) const fn deadline(self) -> Instant {
        self.absolute_deadline
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) mod loom_test_support {
    use super::{ReceiveCandidateAckCoreV1, ReceiveCandidateAckPermitV1, ReceiveCandidateState};

    pub(in crate::net::flow_state) fn complete_after_expiry(
        core: &mut ReceiveCandidateAckCoreV1,
        permit: ReceiveCandidateAckPermitV1,
    ) {
        core.state = ReceiveCandidateState::NegotiatedReady {
            installation_order: permit.installation_order,
        };
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod invalidated_control_allocation_tests {
    use super::{
        AcknowledgedLeaseLedgerV1, ControlSendV1, InvalidatedControlLeasesV1,
        InvalidatedControlSendV1,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::cli::MAX_FORWARDING_THREADS;
    use crate::flow_state::SessionPoolTxLifecycleV1;
    use crate::flow_state::runtime::handshake_control_send::ModeledControlSocketBackendV1;
    use std::time::{Duration, Instant};

    #[test]
    fn full_ack_ledger_rejects_without_releasing_the_live_control_lease() {
        let now = Instant::now();
        let mut ledger = AcknowledgedLeaseLedgerV1::new();
        let mut backend = ModeledControlSocketBackendV1::pass();
        let mut completions = Vec::with_capacity(MAX_FORWARDING_THREADS);
        for identity in 0..MAX_FORWARDING_THREADS {
            let mut control =
                ControlSendV1::new(identity as u64, now, now + Duration::from_secs(4));
            let lease = control
                .lease_due(now, 1)
                .expect("lease state")
                .expect("lease due");
            let sequenced = control.record_sequence(lease, 7).expect("sequence");
            assert!(
                control
                    .accept_acknowledged_sequence_with_ledger(7, &mut ledger, 0)
                    .expect("ACK receipt")
            );
            completions.push(backend.execute(sequenced, now));
        }
        let mut overflow = ControlSendV1::new(u64::MAX, now, now + Duration::from_secs(4));
        let lease = overflow
            .lease_due(now, 1)
            .expect("overflow lease state")
            .expect("overflow lease due");
        let sequenced = overflow
            .record_sequence(lease, 9)
            .expect("overflow sequence");
        assert!(
            overflow
                .accept_acknowledged_sequence_with_ledger(9, &mut ledger, 0)
                .is_err()
        );
        assert!(overflow.in_flight());
        assert!(overflow.sequence_in_flight(9));
        assert!(
            overflow
                .bind_terminal(backend.execute(sequenced, now))
                .terminalize()
                .expect("complete overflow lease")
                .applied()
        );
        for completion in completions {
            assert!(ledger.consume_exact(&completion, 0));
            let _terminal = completion.into_terminal();
        }
        assert!(ledger.is_empty());
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-lifecycles-invalidatedcontrolsend-drop|drop"]
    fn armed_invalidated_control_drop_is_fixed_and_allocation_free() {
        let now = Instant::now();
        let control = ControlSendV1::new(91, now, now + Duration::from_secs(1));
        let mut owner = SessionPoolTxLifecycleV1::new(1);
        let proof = InvalidatedControlLeasesV1::advance(&mut owner);
        let invalidated: InvalidatedControlSendV1 = control.invalidate_leases(&proof);
        let ((), allocations) = count_allocations(|| drop(invalidated));
        assert_eq!(allocations, 0);
    }
}
#[cfg(all(test, miri))]
mod invalidated_control_miri_tests {
    use super::{ControlSendV1, InvalidatedControlLeasesV1};
    use crate::flow_state::SessionPoolTxLifecycleV1;
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-miri|Invalidated control-send ownership transfers exactly once through rearm and retirement"]
    fn invalidated_control_terminals_transfer_the_exact_owner_once() {
        let now = Instant::now();
        let mut pool = SessionPoolTxLifecycleV1::new(1);
        let first = ControlSendV1::new(71, now, now + Duration::from_secs(1));
        let first_proof = InvalidatedControlLeasesV1::advance(&mut pool);
        let first = first
            .invalidate_leases_for_rearm(
                &first_proof,
                now + Duration::from_millis(10),
                now + Duration::from_secs(2),
            )
            .rearm();
        assert!(first.is_quiescent());

        let second = ControlSendV1::new(72, now, now + Duration::from_secs(1));
        let second_proof = InvalidatedControlLeasesV1::advance(&mut pool);
        let second = second.invalidate_leases(&second_proof).retire();
        assert!(second.is_quiescent());
    }
}
