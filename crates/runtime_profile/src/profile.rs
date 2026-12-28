use std::time::Duration;

/// Versioned, authority-free timing observation wire contract. Changing the
/// event shape cannot silently validate records emitted by an older candidate.
pub const ICMP_TIMING_RECORD_SCHEMA_V1: u64 = 4;
pub const ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1: usize = 4;
pub const ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1: u16 = 1 << 4;
pub const ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1: u16 = 1 << 5;
pub const ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1: u16 = 1 << 6;
pub const ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1: u16 = 1 << 7;
pub const ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1: u16 = 1 << 8;
/// The most recent bounded pre-guard preparation attempt could not obtain the
/// exact flow admission snapshot under its topology read authority.
pub const ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1: u16 = 1 << 9;
/// The most recent bounded pre-guard preparation attempt observed that the
/// synchronized ready-session runway was not yet usable.
pub const ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1: u16 = 1 << 10;
/// The most recent bounded pre-guard preparation attempt found no active
/// upstream transmit session in the admitted flow snapshot.
pub const ICMP_ACTIVE_SESSION_UNAVAILABLE_SECONDARY_BIT_V1: u16 = 1 << 11;
/// The most recent bounded pre-guard preparation attempt found that the peer
/// had not acknowledged the active request/reply identity.
pub const ICMP_REPLY_ID_UNACKED_SECONDARY_BIT_V1: u16 = 1 << 12;
/// The most recent bounded pre-guard preparation attempt found that the active
/// session must be replaced before another nonwrapping sequence reservation.
pub const ICMP_OUTBOUND_REKEY_REQUIRED_SECONDARY_BIT_V1: u16 = 1 << 13;
/// The owning loop reached the exact pre-guard slot branch while preparation
/// was still legal for this assignment.
pub const ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1: u16 = 1 << 14;
/// The owning loop entered the bounded primary preparation probe for this
/// assignment. This is distinct from preparation itself beginning.
pub const ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1: u16 = 1 << 15;
pub const ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1: u16 =
    ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1
        | ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1
        | ICMP_ACTIVE_SESSION_UNAVAILABLE_SECONDARY_BIT_V1
        | ICMP_REPLY_ID_UNACKED_SECONDARY_BIT_V1
        | ICMP_OUTBOUND_REKEY_REQUIRED_SECONDARY_BIT_V1;

pub const READY_SESSION_MARGIN_V1: usize = 2;
/// Certified maximum sequence-consuming rate for each independent directional
/// session-sequence owner. Shared workers assigned to one owner aggregate into
/// this bound; disjoint owners each receive the full bound.
pub const CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1: u32 = 1_000;
/// Immutable userspace submission window. Lower configured cadences do not
/// widen this release-domain contract.
pub const SYNC_SUBMISSION_WINDOW_V1: Duration = Duration::from_nanos(
    1_000_000_000 / CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 as u64 / 4,
);
/// No synchronized user-service slots exist during this fixed calibration.
pub const SYNC_PRE_SERVICE_CALIBRATION_V1: Duration = Duration::from_secs(2);
pub const CERTIFIED_COMPLETE_TIMEOUTS_V1: u8 = 1;
pub const CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_V1: Duration =
    IcmpReadyPublicationProtocolV1::SUCCESSFUL_REPLACEMENT_MAX;
const _: () = assert!(CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_V1.as_millis() == 250);

/// Authority-free stage identities in the versioned timing observation schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IcmpTimingOverrunStageV1 {
    Parse = 4,
    Admission = 5,
    Dispatch = 6,
}

impl TryFrom<u8> for IcmpTimingOverrunStageV1 {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            4 => Ok(Self::Parse),
            5 => Ok(Self::Admission),
            6 => Ok(Self::Dispatch),
            other => Err(other),
        }
    }
}

/// Tuning changes preparation/wakeup preferences, never assigned deadlines.
pub struct IcmpTimingTuningProfileV1;

impl IcmpTimingTuningProfileV1 {
    pub const QUANTUM_NS: u64 =
        1_000_000_000 / CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 as u64 / 64;
    pub const PREPARATION_INITIAL: u8 = 16;
    pub const PREPARATION_MIN: u8 = 8;
    pub const PREPARATION_MAX: u8 = 32;
    pub const WAKE_INITIAL: u8 = 4;
    /// Synchronized workers return to useful work between timer chunks. The
    /// same bound is exercised before activation; it is not a spin/guard width.
    pub const TIMER_CHUNK_NS: u64 = Self::WAKE_INITIAL as u64 * Self::QUANTUM_NS;
    pub const WAKE_MIN: u8 = 1;
    pub const WAKE_MAX: u8 = 16;
    pub const PREPARATION_INCREASE: u8 = 4;
    pub const WAKE_INCREASE: u8 = 2;
    pub const CLEAN_DECREASE_INTERVAL: u16 = 4_096;
}
/// Ordinary forwarding has no configured cadence. Keeping this policy's input
/// surface empty prevents synchronized rate/timeout arithmetic from sizing its
/// default reserve. Explicit overrides are checked by the workspace plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrdinaryIcmpReservePolicyV1;

impl OrdinaryIcmpReservePolicyV1 {
    pub const fn default_ready_session_target() -> usize {
        4
    }
}

/// Authoritative end-to-end publication protocol. The complete transaction is
/// bounded by one absolute deadline shared with reserve arithmetic and the
/// production retry scheduler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpReadyPublicationProtocolV1;

impl IcmpReadyPublicationProtocolV1 {
    pub const MAX_RETRY_ATTEMPTS: u32 = u16::MAX as u32;
    pub const RETRY_SCHEDULING_MAX: Duration = Duration::from_millis(10);
    /// One whole measured transaction: retry scheduling, preparation,
    /// transport, ACK validation, sequence binding, terminal finality, and
    /// insertion into the ready pool. Production checks this absolute
    /// deadline at actual publication rather than assigning unverifiable
    /// sub-budgets to individual implementation stages.
    pub const SUCCESSFUL_REPLACEMENT_MAX: Duration = Duration::from_millis(250);

    pub const fn retry_backoff() -> Duration {
        Self::RETRY_SCHEDULING_MAX
    }

    pub const fn maximum_handshake_retry_attempts(timeout_seconds: u64) -> u32 {
        let deadline_ms = timeout_seconds.saturating_mul(1_000);
        let delay_ms = Self::RETRY_SCHEDULING_MAX.as_millis() as u64;
        if delay_ms == 0 {
            return 0;
        }
        let attempts = deadline_ms / delay_ms + 1;
        if attempts > Self::MAX_RETRY_ATTEMPTS as u64 {
            Self::MAX_RETRY_ATTEMPTS
        } else {
            attempts as u32
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpSyncReserveErrorV1 {
    ReserveOverflow,
    ZeroRequestedSequenceRate,
    ZeroSequenceCardinality,
    UnsupportedCompleteTimeoutCount,
    RequestedRateExceedsCertifiedPeak,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpReserveReplenishmentErrorV1 {
    MeasurementDoesNotCoverReadyGap,
    CertifiedOutageNotExercised,
    SuccessfulReplacementExceededBound,
    ReadyPublicationGapExceededBound,
    InsufficientSustainedReplenishment,
    PoolDrained,
    UnreadyHandoff,
    ArithmeticOverflow,
}

/// Runtime/evidence counters for one sequence-owning directional session
/// pool. Durations cover the same end-to-end publication transaction used by
/// reserve sizing; no wait-stage surrogate can satisfy this contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct IcmpReserveReplenishmentObservationV1 {
    pub measurement_elapsed: Duration,
    pub ready_publications: u64,
    pub longest_ready_publication_gap: Duration,
    pub certified_outage_withheld_for: Duration,
    pub successful_replacement_elapsed: Duration,
    pub pool_drains: u64,
    pub unready_handoffs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct IcmpSyncReserveRequestV1 {
    pub requested_sequence_pps_per_session_owner: u32,
    pub handshake_timeout: Duration,
    pub complete_timeout_count: u8,
    pub ready_session_margin: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct IcmpSyncReservePlanV1 {
    pub requested_sequence_pps_per_session_owner: u32,
    pub handshake_timeout: Duration,
    pub ready_publication_gap_max: Duration,
    pub complete_timeout_count: u8,
    pub required_ready_sessions: usize,
}

impl IcmpSyncReserveRequestV1 {
    pub const fn new(
        requested_sequence_pps_per_session_owner: u32,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            requested_sequence_pps_per_session_owner,
            handshake_timeout,
            complete_timeout_count: CERTIFIED_COMPLETE_TIMEOUTS_V1,
            ready_session_margin: READY_SESSION_MARGIN_V1,
        }
    }

    /// Constructs an explicit loss model for validation. V1 certifies exactly
    /// one complete candidate timeout followed by one successful replacement;
    /// any larger timeout count must fail closed.
    pub const fn with_complete_timeout_count(
        requested_sequence_pps_per_session_owner: u32,
        handshake_timeout: Duration,
        complete_timeout_count: u8,
    ) -> Self {
        Self {
            requested_sequence_pps_per_session_owner,
            handshake_timeout,
            complete_timeout_count,
            ready_session_margin: READY_SESSION_MARGIN_V1,
        }
    }

    pub fn plan(self) -> Result<IcmpSyncReservePlanV1, IcmpSyncReserveErrorV1> {
        if self.requested_sequence_pps_per_session_owner == 0 {
            return Err(IcmpSyncReserveErrorV1::ZeroRequestedSequenceRate);
        }
        if self.requested_sequence_pps_per_session_owner
            > CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1
        {
            return Err(IcmpSyncReserveErrorV1::RequestedRateExceedsCertifiedPeak);
        }
        if self.complete_timeout_count != CERTIFIED_COMPLETE_TIMEOUTS_V1 {
            return Err(IcmpSyncReserveErrorV1::UnsupportedCompleteTimeoutCount);
        }
        let ready_publication_gap_max = self
            .handshake_timeout
            .checked_add(IcmpReadyPublicationProtocolV1::SUCCESSFUL_REPLACEMENT_MAX)
            .ok_or(IcmpSyncReserveErrorV1::ReserveOverflow)?;
        let cardinality = u128::from(pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get());
        if cardinality == 0 {
            return Err(IcmpSyncReserveErrorV1::ZeroSequenceCardinality);
        }
        let packets = u128::from(self.requested_sequence_pps_per_session_owner)
            .checked_mul(ready_publication_gap_max.as_nanos())
            .ok_or(IcmpSyncReserveErrorV1::ReserveOverflow)?;
        let denominator = cardinality
            .checked_mul(1_000_000_000)
            .ok_or(IcmpSyncReserveErrorV1::ReserveOverflow)?;
        let sequence_spaces = packets
            .checked_add(denominator - 1)
            .ok_or(IcmpSyncReserveErrorV1::ReserveOverflow)?
            / denominator;
        let required = sequence_spaces
            .checked_add(self.ready_session_margin as u128)
            .ok_or(IcmpSyncReserveErrorV1::ReserveOverflow)?;
        Ok(IcmpSyncReservePlanV1 {
            requested_sequence_pps_per_session_owner: self.requested_sequence_pps_per_session_owner,
            handshake_timeout: self.handshake_timeout,
            ready_publication_gap_max,
            complete_timeout_count: self.complete_timeout_count,
            required_ready_sessions: usize::try_from(required)
                .map_err(|_| IcmpSyncReserveErrorV1::ReserveOverflow)?,
        })
    }
}

impl IcmpSyncReservePlanV1 {
    pub const fn default_ready_session_target(self) -> usize {
        self.required_ready_sessions
    }

    pub fn certify_replenishment(
        self,
        observation: IcmpReserveReplenishmentObservationV1,
    ) -> Result<(), IcmpReserveReplenishmentErrorV1> {
        if observation.measurement_elapsed < self.ready_publication_gap_max {
            return Err(IcmpReserveReplenishmentErrorV1::MeasurementDoesNotCoverReadyGap);
        }
        if observation.certified_outage_withheld_for < self.handshake_timeout {
            return Err(IcmpReserveReplenishmentErrorV1::CertifiedOutageNotExercised);
        }
        if observation.successful_replacement_elapsed
            > IcmpReadyPublicationProtocolV1::SUCCESSFUL_REPLACEMENT_MAX
        {
            return Err(IcmpReserveReplenishmentErrorV1::SuccessfulReplacementExceededBound);
        }
        let exercised_ready_gap = observation
            .certified_outage_withheld_for
            .checked_add(observation.successful_replacement_elapsed)
            .ok_or(IcmpReserveReplenishmentErrorV1::ArithmeticOverflow)?;
        if exercised_ready_gap > self.ready_publication_gap_max {
            return Err(IcmpReserveReplenishmentErrorV1::ReadyPublicationGapExceededBound);
        }
        if observation.longest_ready_publication_gap < exercised_ready_gap {
            return Err(IcmpReserveReplenishmentErrorV1::CertifiedOutageNotExercised);
        }
        if observation.longest_ready_publication_gap > self.ready_publication_gap_max {
            return Err(IcmpReserveReplenishmentErrorV1::ReadyPublicationGapExceededBound);
        }
        if observation.pool_drains != 0 {
            return Err(IcmpReserveReplenishmentErrorV1::PoolDrained);
        }
        if observation.unready_handoffs != 0 {
            return Err(IcmpReserveReplenishmentErrorV1::UnreadyHandoff);
        }

        let publication_capacity = u128::from(observation.ready_publications)
            .checked_mul(u128::from(
                pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1.get(),
            ))
            .and_then(|value| value.checked_mul(1_000_000_000))
            .ok_or(IcmpReserveReplenishmentErrorV1::ArithmeticOverflow)?;
        let required_packets = u128::from(self.requested_sequence_pps_per_session_owner)
            .checked_mul(observation.measurement_elapsed.as_nanos())
            .ok_or(IcmpReserveReplenishmentErrorV1::ArithmeticOverflow)?;
        if publication_capacity <= required_packets {
            return Err(IcmpReserveReplenishmentErrorV1::InsufficientSustainedReplenishment);
        }
        Ok(())
    }
}
