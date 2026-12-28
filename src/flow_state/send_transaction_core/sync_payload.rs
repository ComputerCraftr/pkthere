use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{DeferredSpscConsumerV1, DeferredSpscProducerV1};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PendingIcmpClientLock;
use crate::flow_state::ReplyPayloadSendTaskV1;
use crate::flow_state::RxInitialCandidateActivationV1;
use crate::net::payload::BufferedPayload;
#[cfg(test)]
use crate::net::payload::PayloadEvent;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::StatsRecorder;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::CompletedReplyPayloadSendV1;
use crate::worker_support::PacketDisposition;
use crate::worker_support::PacketDisposition::HandshakeResetDrop;
use crate::worker_support::PacketDisposition::HandshakeTimeoutDrop;
use crate::worker_support::PayloadSendResult;
use crate::worker_support::TerminalSyncPayloadV1;
use crate::worker_support::TxRolloverPacketPermitV1;
use crate::worker_support::WorkerSyncPayloadFinalityV1;
use crate::worker_support::log_packet_disposition;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::{Duration, Instant};

const RESET_CAPACITY: usize = 1;

pub(crate) const fn workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<SyncPayloadRetirementV1, RESET_CAPACITY>(false)
        .saturating_add(std::mem::size_of::<PendingIcmpDatagramV1>())
        .saturating_add(std::mem::size_of::<ControlSyncPayloadLaneV1>())
}

#[derive(Clone, Copy)]
enum SyncPayloadRetirementV1 {
    Reset,
    HandshakeTimeout,
}

#[must_use = "the exact datagram admission result must be consumed"]
pub(crate) enum IcmpDatagramAdmissionV1 {
    Admitted(Option<BufferedPayload>),
    Rejected(BufferedPayload),
}

impl IcmpDatagramAdmissionV1 {
    const fn admitted(replaced: Option<BufferedPayload>) -> Self {
        Self::Admitted(replaced)
    }

    const fn rejected(payload: BufferedPayload) -> Self {
        Self::Rejected(payload)
    }

    #[cfg(test)]
    pub(crate) fn expect_admitted(self, message: &'static str) -> Option<BufferedPayload> {
        match self {
            Self::Admitted(replaced) => replaced,
            Self::Rejected(_) => panic!("{message}"),
        }
    }

    #[cfg(test)]
    pub(crate) const fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }
}

#[must_use = "a synchronized send task must be completed by its worker"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct WorkerSyncSendTaskV1 {
    send_identity: SyncSendTaskIdentityV1,
    payload: ManuallyDrop<Option<BufferedPayload>>,
    identity: Option<AdmittedPacketIdentityV1>,
    freshness: Option<PacketFreshnessDeadlineV1>,
    initial_candidate: Option<PendingIcmpClientLock>,
    terminal: bool,
}

#[must_use = "owned sync payload permit must restore its exact task owner"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct WorkerSyncPayloadPermitV1 {
    pub(crate) task: ManuallyDrop<Option<WorkerSyncSendTaskV1>>,
    pub(crate) payload: ManuallyDrop<Option<BufferedPayload>>,
    pub(crate) armed: bool,
}

#[must_use = "the exact payload-present or payload-absent observation must be consumed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum WorkerSyncPayloadClaimV1 {
    Present(WorkerSyncPayloadPermitV1),
    Absent(WorkerSyncPayloadAbsentV1),
}

#[must_use = "payload-absence evidence must return its exact owned task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct WorkerSyncPayloadAbsentV1 {
    task: ManuallyDrop<Option<WorkerSyncSendTaskV1>>,
    armed: bool,
    // Keep the sealed branch inline without introducing a hot-path Box. This
    // storage is never initialized or inspected; it only prevents the absent
    // causal-evidence variant from inflating the enum's stack layout.
    _inline_payload_width: std::mem::MaybeUninit<BufferedPayload>,
}

#[cfg(test)]
impl WorkerSyncPayloadClaimV1 {
    pub(crate) fn expect_present(self, message: &'static str) -> WorkerSyncPayloadPermitV1 {
        match self {
            Self::Present(permit) => permit,
            Self::Absent(absent) => {
                let _task = absent.into_task();
                fatal_invariant_or_shutdown_static(message)
            }
        }
    }
}

/// Runtime-lane-qualified identity for one worker-local sync send. Per-lane
/// counters may reuse the same numeric value concurrently, so a bare token is
/// not sufficient terminal authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct SyncSendTaskIdentityV1 {
    lane: usize,
    token: u64,
}

pub(crate) use super::CompletedWorkerSyncSendV1;

impl CompletedWorkerSyncSendV1 {
    pub(crate) fn complete_reply_task(
        &mut self,
        task: ReplyPayloadSendTaskV1,
    ) -> CompletedReplyPayloadSendV1 {
        let terminal = if self.result.has_recovery() {
            super::ReplyPayloadSendTerminalV1::TransferredToRecovery
        } else if matches!(
            self.result.outcome(),
            crate::net::session::HandledSendOutcome::Sent { .. }
        ) {
            super::ReplyPayloadSendTerminalV1::Submitted
        } else {
            super::ReplyPayloadSendTerminalV1::NotSubmitted
        };
        CompletedReplyPayloadSendV1 {
            task,
            completion: super::ReplyPayloadSendCompletionV1 { terminal },
            recovery: self.result.take_recovery(),
        }
    }

    pub(crate) const fn result(&self) -> &PayloadSendResult {
        &self.result
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn payload(&self) -> Option<&BufferedPayload> {
        self.task.payload()
    }
}

#[must_use = "a retained datagram entry must remain with its worker-local terminal owner"]
struct PendingIcmpDatagramEntryV1 {
    payload: BufferedPayload,
    identity: AdmittedPacketIdentityV1,
    freshness: PacketFreshnessDeadlineV1,
    initial_candidate: Option<PendingIcmpClientLock>,
}

/// Immutable deadline minted exactly once from admission time. Moving an
/// entry through retry, rekey, reset, publication, or schedule-rebase paths
/// cannot renew it because none of those paths receives the configured
/// duration or can construct this field.
#[derive(Clone, Copy)]
#[must_use = "packet freshness evidence must remain bound to its retained datagram"]
struct PacketFreshnessDeadlineV1 {
    fresh_until: Instant,
}

impl PacketFreshnessDeadlineV1 {
    fn from_original_receive(
        received_at: Instant,
        freshness: Duration,
    ) -> Result<Self, RuntimeFailure> {
        received_at
            .checked_add(freshness)
            .map(|fresh_until| Self { fresh_until })
            .ok_or_else(|| RuntimeFailure::fatal_static("sync payload freshness exhausted"))
    }

    fn is_expired(self, now: Instant) -> bool {
        now > self.fresh_until
    }

    fn terminal_at(self) -> Result<Instant, RuntimeFailure> {
        self.fresh_until
            .checked_add(Duration::from_nanos(1))
            .ok_or_else(|| RuntimeFailure::fatal_static("sync payload freshness exhausted"))
    }
}

/// Worker-local owner for the next pending datagram attached to this worker's
/// exact flow/transition binding. Physical packet ownership never crosses the
/// control-plane lane.
#[must_use = "a pending datagram owner must remain installed until worker packet finality"]
pub(crate) struct PendingIcmpDatagramV1 {
    lane: usize,
    reset: DeferredSpscConsumerV1<SyncPayloadRetirementV1, RESET_CAPACITY>,
    pending: Option<PendingIcmpDatagramEntryV1>,
    retired: Option<RetiredIcmpDatagramV1>,
    completed_retired: Option<RetiredIcmpDatagramV1>,
    sending: Option<SyncSendTaskIdentityV1>,
    sending_admission: Option<(AdmittedPacketIdentityV1, Instant)>,
    reset_sending: Option<(SyncSendTaskIdentityV1, SyncPayloadRetirementV1)>,
    next_token: u64,
    freshness: Duration,
    replacements: u64,
    expirations: u64,
}

#[must_use = "bound sync due-attempt authority must mint exactly one task"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundSyncDueAttemptV1<'worker> {
    worker: &'worker mut PendingIcmpDatagramV1,
}

#[must_use = "retired worker-local packet ownership must be terminalized"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct RetiredIcmpDatagramV1 {
    pending: ManuallyDrop<Option<PendingIcmpDatagramEntryV1>>,
    disposition: PacketDisposition,
    armed: bool,
}

#[must_use = "expired worker-local packet ownership must be consumed as excluded"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ExpiredIcmpDatagramV1 {
    pending: ManuallyDrop<Option<PendingIcmpDatagramEntryV1>>,
    armed: bool,
}

#[must_use = "bound worker-local ICMP datagram finality must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundIcmpDatagramFinalityV1<'worker> {
    owner: std::mem::ManuallyDrop<Option<IcmpDatagramTerminalCauseV1>>,
    finality: std::mem::ManuallyDrop<Option<WorkerSyncPayloadFinalityV1<'worker>>>,
    cfg: Option<&'worker RuntimeConfig>,
    armed: bool,
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use]
enum IcmpDatagramTerminalCauseV1 {
    Retired(RetiredIcmpDatagramV1),
    Expired(ExpiredIcmpDatagramV1),
}

#[cfg(test)]
std::thread_local! {
    static BOUND_ICMP_DATAGRAM_ABANDONMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static RETAINED_ICMP_DATAGRAM_ABANDONMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_bound_icmp_datagram_abandonment_v1() {
    #[cfg(test)]
    BOUND_ICMP_DATAGRAM_ABANDONMENTS_V1.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(43));
}

#[cfg(test)]
fn reset_bound_icmp_datagram_abandonments_v1() {
    BOUND_ICMP_DATAGRAM_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
fn bound_icmp_datagram_abandonments_v1() -> u64 {
    BOUND_ICMP_DATAGRAM_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

fn record_retained_icmp_datagram_abandonment_v1(code: u8) {
    #[cfg(test)]
    {
        let _fixed_code = code;
        RETAINED_ICMP_DATAGRAM_ABANDONMENTS_V1
            .with(|count| count.set(count.get().saturating_add(1)));
    }
    #[cfg(not(test))]
    latch_emergency_failure_code(control_send_emergency_failure_code(code));
}

#[cfg(test)]
fn reset_retained_icmp_datagram_abandonments_v1() {
    RETAINED_ICMP_DATAGRAM_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
fn retained_icmp_datagram_abandonments_v1() -> u64 {
    RETAINED_ICMP_DATAGRAM_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

#[must_use = "initial activation lookup must preserve or terminalize worker-local packet ownership"]
pub(crate) enum InitialCandidatePacketV1 {
    Ready {
        payload: BufferedPayload,
        candidate: PendingIcmpClientLock,
    },
    Expired(ExpiredIcmpDatagramV1),
    Missing,
}

#[must_use = "worker-local packet finality must return every retained payload"]
pub(crate) struct PendingIcmpDatagramFinalityV1 {
    pending: [Option<RetiredIcmpDatagramV1>; 3],
}

struct ControlSyncPayloadLaneV1 {
    reset: DeferredSpscProducerV1<SyncPayloadRetirementV1, RESET_CAPACITY>,
    wake: SyncRetirementWakeV1,
}

enum SyncRetirementWakeV1 {
    Bound(Arc<FlowRuntimeStateV1>),
    // Queue-only models do not construct unrelated runtime flow state. Wake
    // models use the same Bound variant as the production bootstrap.
    #[cfg(test)]
    IsolatedQueue,
}

#[must_use]
pub(crate) struct SyncPayloadBootstrapV1 {
    workers: Box<[Option<PendingIcmpDatagramV1>]>,
    control: Option<Box<[ControlSyncPayloadLaneV1]>>,
}

#[must_use]
pub(crate) struct ControlSyncPayloadsV1 {
    lanes: Box<[ControlSyncPayloadLaneV1]>,
}

impl PendingIcmpDatagramV1 {
    #[cfg(test)]
    pub(crate) fn consume_actual_activation_reset_for_test(&mut self) -> bool {
        matches!(
            self.reset.try_pop().expect("actual reset queue"),
            Some(SyncPayloadRetirementV1::Reset)
        )
    }

    #[cfg(test)]
    pub(crate) fn pending_matches_bytes_for_test(&self, expected: &[u8]) -> bool {
        self.pending.as_ref().is_some_and(|pending| {
            matches!(pending.payload.as_event(), PayloadEvent::UserPayload { bytes, .. } if bytes == expected)
        })
    }

    pub(crate) const fn has_pending_payload(&self) -> bool {
        self.pending.is_some()
    }

    pub(crate) fn admit_or_supersede(
        &mut self,
        payload: BufferedPayload,
    ) -> IcmpDatagramAdmissionV1 {
        if self.apply_reset().is_err() {
            return IcmpDatagramAdmissionV1::rejected(payload);
        }
        let Some(identity) = payload.admitted_identity() else {
            return IcmpDatagramAdmissionV1::rejected(payload);
        };
        // Preparing commits the old packet to its slot, not the ingress lane.
        // A later exact-flow packet waits independently for the following slot.
        if self.reset_sending.is_none()
            && let Some((prepared_identity, prepared_at)) = self.sending_admission
            && (payload.received_at() <= prepared_at || !identity.can_supersede(prepared_identity))
        {
            return IcmpDatagramAdmissionV1::rejected(payload);
        }
        if let Some(current) = self.pending.as_ref()
            && (payload.received_at() <= current.payload.received_at()
                || !identity.can_supersede(current.identity))
        {
            return IcmpDatagramAdmissionV1::rejected(payload);
        }
        let freshness = match PacketFreshnessDeadlineV1::from_original_receive(
            payload.received_at(),
            self.freshness,
        ) {
            Ok(deadline) => deadline,
            Err(_) => return IcmpDatagramAdmissionV1::rejected(payload),
        };
        let initial_candidate = self
            .pending
            .as_ref()
            .and_then(|pending| pending.initial_candidate);
        let replaced = self.pending.replace(PendingIcmpDatagramEntryV1 {
            payload,
            identity,
            freshness,
            initial_candidate,
        });
        if replaced.is_some() {
            self.replacements = increment_evidence(self.replacements);
        }
        IcmpDatagramAdmissionV1::admitted(replaced.map(|entry| entry.payload))
    }

    pub(crate) fn admit_initial_candidate(
        &mut self,
        payload: BufferedPayload,
        candidate: PendingIcmpClientLock,
    ) -> IcmpDatagramAdmissionV1 {
        let outcome = self.admit_or_supersede(payload);
        match outcome {
            IcmpDatagramAdmissionV1::Admitted(replaced) => {
                let pending = self.pending.as_mut().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "accepted initial candidate lost worker-local packet ownership",
                    )
                });
                if !pending.identity.matches_initial_candidate(candidate) {
                    fatal_invariant_or_shutdown_static(
                        "initial candidate did not match admitted packet identity",
                    )
                }
                match pending.initial_candidate {
                    Some(existing) if existing != candidate => fatal_invariant_or_shutdown_static(
                        "initial candidate supersession changed lifecycle identity",
                    ),
                    Some(_) => {}
                    None => pending.initial_candidate = Some(candidate),
                }
                IcmpDatagramAdmissionV1::admitted(replaced)
            }
            IcmpDatagramAdmissionV1::Rejected(payload) => {
                IcmpDatagramAdmissionV1::rejected(payload)
            }
        }
    }

    pub(crate) fn take_for_initial_candidate_activation(
        &mut self,
        activation: &RxInitialCandidateActivationV1,
        now: Instant,
    ) -> Result<InitialCandidatePacketV1, RuntimeFailure> {
        self.apply_reset()?;
        if self.sending.is_some() {
            return Ok(InitialCandidatePacketV1::Missing);
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.freshness.is_expired(now))
        {
            self.expirations = increment_evidence(self.expirations);
            return Ok(InitialCandidatePacketV1::Expired(ExpiredIcmpDatagramV1 {
                pending: ManuallyDrop::new(Some(self.pending.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "expired initial candidate lost its retained packet",
                    )
                }))),
                armed: true,
            }));
        }
        let matches = self.pending.as_ref().is_some_and(|pending| {
            pending
                .initial_candidate
                .is_some_and(|candidate| activation.matches_retained_candidate(candidate))
        });
        if !matches {
            return Ok(InitialCandidatePacketV1::Missing);
        }
        let pending = self.pending.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "initial candidate activation lost its retained packet",
            )
        });
        let candidate = pending.initial_candidate.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "initial activation lost its worker-local candidate owner",
            )
        });
        Ok(InitialCandidatePacketV1::Ready {
            payload: pending.payload,
            candidate,
        })
    }

    pub(crate) fn expire_stale_now(
        &mut self,
    ) -> Result<Option<ExpiredIcmpDatagramV1>, RuntimeFailure> {
        self.expire_stale_at(Instant::now())
    }

    fn expire_stale_at(
        &mut self,
        now: Instant,
    ) -> Result<Option<ExpiredIcmpDatagramV1>, RuntimeFailure> {
        self.apply_reset()?;
        let stale = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.freshness.is_expired(now));
        let expired =
            stale
                .then(|| self.pending.take())
                .flatten()
                .map(|pending| ExpiredIcmpDatagramV1 {
                    pending: ManuallyDrop::new(Some(pending)),
                    armed: true,
                });
        if expired.is_some() {
            self.expirations = increment_evidence(self.expirations);
        }
        Ok(expired)
    }

    /// Returns the bounded ingress wait that preserves this worker's packet
    /// freshness deadline. The boundary itself remains fresh, so the first
    /// instant after it is the terminal observation point.
    pub(crate) fn wait_until_stale(
        &self,
        now: Instant,
    ) -> Result<Option<Duration>, RuntimeFailure> {
        // Other consuming operations can observe a reset after the serving
        // iteration's initial retirement poll. That leaves immediate local
        // work even when the pending slot is empty and its wake was consumed.
        if self.retired.is_some() || self.completed_retired.is_some() {
            return Ok(Some(Duration::ZERO));
        }
        let Some(pending) = self.pending.as_ref() else {
            return Ok(None);
        };
        let terminal_at = pending.freshness.terminal_at()?;
        Ok(Some(
            terminal_at.checked_duration_since(now).unwrap_or_default(),
        ))
    }

    pub(crate) fn bind_due_attempt(&mut self) -> BoundSyncDueAttemptV1<'_> {
        BoundSyncDueAttemptV1 { worker: self }
    }

    pub(crate) fn take_retired(&mut self) -> Result<Option<RetiredIcmpDatagramV1>, RuntimeFailure> {
        self.apply_reset()?;
        Ok(self
            .completed_retired
            .take()
            .or_else(|| self.retired.take()))
    }

    pub(crate) fn take_after_rollover(
        &mut self,
        permit: TxRolloverPacketPermitV1,
    ) -> Result<Option<BufferedPayload>, RuntimeFailure> {
        permit.consume();
        self.take_transition_payload()
    }

    pub(crate) fn finish_for_worker_shutdown(
        mut self,
    ) -> Result<PendingIcmpDatagramFinalityV1, RuntimeFailure> {
        self.apply_reset()?;
        self.ensure_no_active_send_for_shutdown()?;
        let pending = [
            self.pending.take().map(|pending| RetiredIcmpDatagramV1 {
                pending: ManuallyDrop::new(Some(pending)),
                disposition: PacketDisposition::DropShutdown,
                armed: true,
            }),
            self.retired.take(),
            self.completed_retired.take(),
        ];
        self.reset.close();
        Ok(PendingIcmpDatagramFinalityV1 { pending })
    }

    /// Cancels the worker-local lane before the worker has begun serving.
    /// No packet can have entered this owner yet: packet admission is itself
    /// worker-owned. A payload or active send here is therefore fatal evidence
    /// of startup ownership escaping before the thread-start transition, not a
    /// resource that this authority-free path may richly retire.
    pub(crate) fn cancel_before_worker_start(mut self) -> Result<(), RuntimeFailure> {
        self.apply_reset()?;
        self.ensure_no_active_send_for_shutdown()?;
        if self.pending.is_some() || self.retired.is_some() || self.completed_retired.is_some() {
            fatal_invariant_or_shutdown_static(
                "prestart synchronized payload cancellation observed packet ownership",
            );
        }
        self.reset.close();
        Ok(())
    }

    fn ensure_no_active_send_for_shutdown(&self) -> Result<(), RuntimeFailure> {
        if self.sending.is_some() || self.reset_sending.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "worker shutdown overtook an active synchronized send lease",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn active_send_blocks_shutdown_for_test(&self) -> bool {
        self.ensure_no_active_send_for_shutdown().is_err()
    }

    pub(crate) const fn audit_evidence(&self) -> (u64, u64) {
        (self.replacements, self.expirations)
    }

    #[cfg(test)]
    pub(crate) fn freshness_deadline_for_test(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .map(|pending| pending.freshness.fresh_until)
    }

    fn apply_reset(&mut self) -> Result<(), RuntimeFailure> {
        let Some(retirement) = self
            .reset
            .try_pop()
            .map_err(|_| RuntimeFailure::fatal_static("sync reset lane was corrupted"))?
        else {
            return Ok(());
        };
        if self.retired.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "sync reset overtook unretired packet ownership",
            ));
        }
        self.retired = self
            .pending
            .take()
            .map(|pending| retired_packet(pending, retirement));
        self.reset_sending = self.sending.map(|token| (token, retirement));
        Ok(())
    }

    fn take_transition_payload(&mut self) -> Result<Option<BufferedPayload>, RuntimeFailure> {
        self.apply_reset()?;
        if self.sending.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "rollover completion overtook an active worker-local send lease",
            ));
        }
        Ok(self.pending.take().map(|pending| pending.payload))
    }
}

impl BoundSyncDueAttemptV1<'_> {
    #[cfg(test)]
    pub(crate) fn begin(self) -> Result<WorkerSyncSendTaskV1, RuntimeFailure> {
        self.worker.apply_reset()?;
        self.begin_without_reset()
    }

    fn begin_without_reset(self) -> Result<WorkerSyncSendTaskV1, RuntimeFailure> {
        let worker = self.worker;
        if worker.sending.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "sync slot attempted to reuse an active worker-local lease",
            ));
        }
        if worker.completed_retired.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "sync preparation overtook prior completed packet finality",
            ));
        }
        worker.next_token = worker
            .next_token
            .checked_add(1)
            .ok_or_else(|| RuntimeFailure::fatal_static("sync send token exhausted"))?;
        let send_identity = SyncSendTaskIdentityV1 {
            lane: worker.lane,
            token: worker.next_token,
        };
        worker.sending = Some(send_identity);
        let pending = worker.pending.take();
        worker.sending_admission = pending
            .as_ref()
            .map(|entry| (entry.identity, entry.payload.received_at()));
        let (payload, identity, freshness, initial_candidate) =
            pending.map_or((None, None, None, None), |pending| {
                (
                    Some(pending.payload),
                    Some(pending.identity),
                    Some(pending.freshness),
                    pending.initial_candidate,
                )
            });
        Ok(WorkerSyncSendTaskV1 {
            send_identity,
            payload: ManuallyDrop::new(payload),
            identity,
            freshness,
            initial_candidate,
            terminal: false,
        })
    }
}

impl PendingIcmpDatagramFinalityV1 {
    /// Consumes every retained synchronized packet through the fatal
    /// no-send retirement transaction when the worker can no longer acquire
    /// its receive publication. No packet owner or stats frontier escapes for
    /// a caller to pair with different authority.
    pub(crate) fn terminalize_retired(self, stats: &mut StatsRecorder) {
        for payload in self.pending.into_iter().flatten() {
            payload
                .into_pending()
                .payload
                .bind_retire_without_send(stats)
                .terminalize();
        }
    }

    #[cfg(test)]
    pub(crate) fn into_payloads(self) -> [Option<BufferedPayload>; 3] {
        self.pending
            .map(|pending| pending.map(|pending| pending.into_pending().payload))
    }
}

impl RetiredIcmpDatagramV1 {
    fn into_pending(mut self) -> PendingIcmpDatagramEntryV1 {
        let pending = self.pending.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("retired datagram lost retained packet ownership")
        });
        self.armed = false;
        pending
    }

    fn into_pending_and_disposition(self) -> (PendingIcmpDatagramEntryV1, PacketDisposition) {
        let disposition = self.disposition;
        (self.into_pending(), disposition)
    }

    fn into_terminal_cause(self) -> IcmpDatagramTerminalCauseV1 {
        IcmpDatagramTerminalCauseV1::Retired(self)
    }

    pub(crate) fn bind_worker_finality<'worker>(
        self,
        finality: WorkerSyncPayloadFinalityV1<'worker>,
        cfg: &'worker RuntimeConfig,
    ) -> BoundIcmpDatagramFinalityV1<'worker> {
        self.into_terminal_cause().bind(finality, Some(cfg))
    }

    #[cfg(test)]
    pub(crate) fn into_parts_for_test(self) -> (BufferedPayload, PacketDisposition) {
        let (pending, disposition) = self.into_pending_and_disposition();
        (pending.payload, disposition)
    }

    #[cfg(test)]
    fn bind_worker_finality_for_abandonment_test<'worker>(
        self,
        finality: WorkerSyncPayloadFinalityV1<'worker>,
    ) -> BoundIcmpDatagramFinalityV1<'worker> {
        self.into_terminal_cause().bind(finality, None)
    }
}

impl ExpiredIcmpDatagramV1 {
    fn into_pending(mut self) -> PendingIcmpDatagramEntryV1 {
        let pending = self.pending.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("expired datagram lost retained packet ownership")
        });
        self.armed = false;
        pending
    }

    fn into_terminal_cause(self) -> IcmpDatagramTerminalCauseV1 {
        IcmpDatagramTerminalCauseV1::Expired(self)
    }

    pub(crate) fn bind_worker_finality<'worker>(
        self,
        finality: WorkerSyncPayloadFinalityV1<'worker>,
        cfg: &'worker RuntimeConfig,
    ) -> BoundIcmpDatagramFinalityV1<'worker> {
        self.into_terminal_cause().bind(finality, Some(cfg))
    }

    #[cfg(test)]
    pub(crate) fn into_excluded_for_test(self) -> (BufferedPayload, PacketDisposition) {
        (self.into_pending().payload, HandshakeTimeoutDrop)
    }
}

impl IcmpDatagramTerminalCauseV1 {
    fn bind<'worker>(
        self,
        finality: WorkerSyncPayloadFinalityV1<'worker>,
        cfg: Option<&'worker RuntimeConfig>,
    ) -> BoundIcmpDatagramFinalityV1<'worker> {
        BoundIcmpDatagramFinalityV1 {
            owner: std::mem::ManuallyDrop::new(Some(self)),
            finality: std::mem::ManuallyDrop::new(Some(finality)),
            cfg,
            armed: true,
        }
    }
}

impl BoundIcmpDatagramFinalityV1<'_> {
    pub(crate) fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound ICMP datagram finality lost packet ownership")
        });
        let finality = self.finality.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound ICMP datagram finality lost worker authority")
        });
        self.armed = false;
        let (payload, disposition) = match owner {
            IcmpDatagramTerminalCauseV1::Retired(owner) => {
                let (pending, disposition) = owner.into_pending_and_disposition();
                (pending.payload, disposition)
            }
            IcmpDatagramTerminalCauseV1::Expired(owner) => {
                (owner.into_pending().payload, HandshakeTimeoutDrop)
            }
        };
        let trace = payload.trace();
        finality
            .bind(TerminalSyncPayloadV1::new(payload))
            .terminalize()
            .map_err(|_| {
                RuntimeFailure::fatal_static(
                    "worker packet terminal disposition duplicated receive ownership",
                )
            })?;
        let trace = trace.ok_or_else(|| {
            RuntimeFailure::fatal_static("worker packet terminal disposition lost trace identity")
        })?;
        let cfg = self.cfg.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound ICMP datagram finality lost diagnostic authority",
            )
        });
        log_packet_disposition(cfg, trace, disposition);
        Ok(())
    }
}

impl Drop for BoundIcmpDatagramFinalityV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-boundicmpdatagramfinality-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_icmp_datagram_abandonment_v1();
        }
    }
}

fn retired_packet(
    pending: PendingIcmpDatagramEntryV1,
    retirement: SyncPayloadRetirementV1,
) -> RetiredIcmpDatagramV1 {
    RetiredIcmpDatagramV1 {
        pending: ManuallyDrop::new(Some(pending)),
        disposition: match retirement {
            SyncPayloadRetirementV1::Reset => HandshakeResetDrop,
            SyncPayloadRetirementV1::HandshakeTimeout => HandshakeTimeoutDrop,
        },
        armed: true,
    }
}

impl Drop for RetiredIcmpDatagramV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-retiredicmpdatagram-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_retained_icmp_datagram_abandonment_v1(44);
        }
    }
}

impl Drop for ExpiredIcmpDatagramV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-expiredicmpdatagram-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_retained_icmp_datagram_abandonment_v1(45);
        }
    }
}

fn increment_evidence(value: u64) -> u64 {
    value.checked_add(1).unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("sync payload evidence counter exhausted")
    })
}

impl Drop for WorkerSyncPayloadPermitV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-workersyncpayloadpermit-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_icmp_datagram_abandonment_v1();
        }
    }
}

impl Drop for WorkerSyncPayloadAbsentV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-workersyncpayloadabsent-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_icmp_datagram_abandonment_v1();
        }
    }
}

impl Drop for WorkerSyncSendTaskV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-sync-payload-workersyncsendtask-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(7));
        }
    }
}

#[path = "sync_payload/bootstrap.rs"]
mod bootstrap;
pub(crate) use bootstrap::sync_payload_lanes_from_workspace_v1;
#[cfg(test)]
pub(crate) use bootstrap::sync_payload_lanes_v1;
#[path = "sync_payload/terminal.rs"]
mod terminal;
pub(crate) use terminal::BoundActivationResetV1;

#[cfg(test)]
pub(crate) mod test_support {
    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    use super::{BufferedPayload, WorkerSyncPayloadPermitV1};
    use super::{
        ExpiredIcmpDatagramV1, PendingIcmpDatagramV1, RuntimeFailure, WorkerSyncSendTaskV1,
    };
    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    use crate::runtime_support::fatal_invariant_or_shutdown_static;
    use std::time::Instant;

    pub(crate) fn expire_stale(
        worker: &mut PendingIcmpDatagramV1,
        now: Instant,
    ) -> Result<Option<ExpiredIcmpDatagramV1>, RuntimeFailure> {
        worker.expire_stale_at(now)
    }

    pub(crate) fn begin_due_attempt(
        worker: &mut PendingIcmpDatagramV1,
    ) -> Result<WorkerSyncSendTaskV1, RuntimeFailure> {
        worker.bind_due_attempt().begin()
    }

    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn weakened_restore_unbound_payload(
        task: &mut WorkerSyncSendTaskV1,
        payload: BufferedPayload,
    ) {
        assert!(task.payload.replace(payload).is_none());
    }

    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn weakened_into_unbound_payload(
        mut permit: WorkerSyncPayloadPermitV1,
    ) -> (WorkerSyncSendTaskV1, BufferedPayload) {
        let payload = permit.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("weakened sync permit lost its packet")
        });
        let task = permit.task.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("weakened sync permit lost its exact task")
        });
        permit.armed = false;
        (task, payload)
    }
}

#[cfg(test)]
#[path = "sync_payload/tests.rs"]
mod tests;
