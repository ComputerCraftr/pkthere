use crate::atomic_core::OrderedFrontierErrorV1;
use crate::authority::OperationId::StatsFlush;
use crate::authority::audited_operation;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::net::session::PacketSendFinalityV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::stats::StatsPacketCompletionErrorV1;
use crate::stats::StatsReceiveReservationV1;
use crate::stats::StatsReceivedPacketV1;
use crate::stats::finality_core::{
    ProducerLifecycle, QueuedStatsPublicationV1, StatsPublicationKind, StatsSealingResult,
};
use crate::stats::publication::StatsSealingPublicationV1;
use crate::stats::{
    EnabledRecorder, ErrorCategory, Instant, PacketRejectionCategory, ProducerSealResult,
    RecorderRuntime, Snapshot, Stats, StatsLatencyCompletionEvidenceV1,
    StatsLatencyCompletionPermitV1, StatsPublicationV1, StatsRecorder,
    record_categorical_error_snapshot, record_drop_oversize_snapshot, record_handshake_snapshot,
    record_packet_rejection_snapshot, record_send_snapshot, record_spurious_readiness_snapshot,
};

#[must_use = "bound packet statistics completion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundStatsPacketSendV1<'recorder> {
    recorder: &'recorder mut StatsRecorder,
    finality: std::mem::ManuallyDrop<Option<PacketSendFinalityV1>>,
    received: std::mem::ManuallyDrop<Option<super::StatsReceivedPacketV1>>,
    armed: bool,
}

impl super::StatsReceivedPacketV1 {
    pub(crate) fn bind_send_completion<'recorder>(
        self,
        recorder: &'recorder mut StatsRecorder,
        finality: PacketSendFinalityV1,
    ) -> BoundStatsPacketSendV1<'recorder> {
        BoundStatsPacketSendV1 {
            recorder,
            finality: std::mem::ManuallyDrop::new(Some(finality)),
            received: std::mem::ManuallyDrop::new(Some(self)),
            armed: true,
        }
    }
}

impl Drop for BoundStatsPacketSendV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-recorder-boundstatspacketsend-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(7));
        }
    }
}

impl super::BoundStatsPacketExclusionV1<'_> {
    pub(crate) fn terminalize(mut self) {
        let received = self.received.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound stats exclusion lost its packet frontier")
        });
        match (received, self.recorder.runtime_mut()) {
            (StatsReceivedPacketV1::Disabled { .. }, _) => {}
            (StatsReceivedPacketV1::Tracked(received), RecorderRuntime::Enabled(enabled)) => {
                received.exclude();
                enabled.producer.notify_progress();
            }
            (StatsReceivedPacketV1::Tracked(_), RecorderRuntime::Disabled) => {
                publish_process_fatal_static(
                    "tracked received stats packet reached a disabled recorder",
                );
            }
        }
        self.armed = false;
    }
}

impl Drop for super::BoundStatsPacketExclusionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-recorder-boundstatspacketexclusion-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            super::record_bound_stats_exclusion_abandonment_v1();
        }
    }
}

#[must_use]
enum StatsUpdateV1 {
    Send {
        c2u: bool,
        bytes: u64,
        received_at: Instant,
        attempted_at: Instant,
        completed_at: Instant,
    },
    CategorizedError {
        c2u: bool,
        category: ErrorCategory,
    },
    SpuriousReadiness,
    PacketRejection {
        category: PacketRejectionCategory,
    },
    DropOversize {
        c2u: bool,
    },
    Handshake {
        invalid_control: bool,
    },
}

impl StatsUpdateV1 {
    fn apply(self, snapshot: &mut Snapshot) {
        match self {
            Self::Send {
                c2u,
                bytes,
                received_at,
                attempted_at,
                completed_at,
            } => record_send_snapshot(
                snapshot,
                c2u,
                bytes,
                received_at,
                attempted_at,
                completed_at,
            ),
            Self::CategorizedError { c2u, category } => {
                record_categorical_error_snapshot(snapshot, c2u, category);
            }
            Self::SpuriousReadiness => record_spurious_readiness_snapshot(snapshot),
            Self::PacketRejection { category } => {
                record_packet_rejection_snapshot(snapshot, category);
            }
            Self::DropOversize { c2u } => record_drop_oversize_snapshot(snapshot, c2u),
            Self::Handshake { invalid_control } => {
                record_handshake_snapshot(snapshot, invalid_control);
            }
        }
    }
}

impl StatsRecorder {
    pub(super) fn runtime(&self) -> &RecorderRuntime {
        self.runtime.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats recorder runtime ownership is missing")
        })
    }

    pub(super) fn runtime_mut(&mut self) -> &mut RecorderRuntime {
        self.runtime.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats recorder runtime ownership is missing")
        })
    }

    fn apply_update(&mut self, update: StatsUpdateV1) {
        let RecorderRuntime::Enabled(enabled) = self.runtime_mut() else {
            return;
        };
        if !matches!(enabled.producer.lifecycle(), Ok(ProducerLifecycle::Running)) {
            publish_process_fatal_static("stats producer received accounting after sealing");
            return;
        }
        update.apply(&mut enabled.local.active);
        enabled.local.events = enabled.local.events.saturating_add(1);
        // Packet accounting is deliberately thread-local. Queue publication is
        // performed by `maintenance`, after packet flow/socket/protocol
        // authorities have been released. This prevents even the fixed-step
        // SPSC publication stores from becoming hidden packet-path authority
        // while preserving the event/time publication thresholds.
    }

    pub(crate) fn maintenance(&mut self) {
        let RecorderRuntime::Enabled(enabled) = self.runtime_mut() else {
            return;
        };
        let now = Instant::now();
        if enabled.local.events != 0 {
            enabled.publish_pending(now);
        } else {
            enabled.retry_unpublished();
        }
    }

    /// Closed producer-finality transaction. The recorder, shared generation,
    /// and deadline are selected internally; callers cannot split generation
    /// creation from sealing or supply terminal evidence.
    pub(crate) fn publish_final(mut self) -> ProducerSealResult {
        let flush = audited_operation(StatsFlush);
        let result = match self.runtime_mut() {
            RecorderRuntime::Disabled => ProducerSealResult::Sealed,
            RecorderRuntime::Enabled(enabled) => match StatsSealingTransactionV1::begin(enabled) {
                Ok(transaction) => match transaction.seal() {
                    Ok(StatsSealingResult::Sealed) => ProducerSealResult::Sealed,
                    Ok(StatsSealingResult::DeadlineExceeded) => {
                        ProducerSealResult::DeadlineExceeded
                    }
                    Err(_) => ProducerSealResult::Failed,
                },
                Err(_) => ProducerSealResult::Failed,
            },
        };
        // Normal sealing is the only production path that may destroy the
        // physical producer endpoint and its buffered state.
        self.release_runtime_after_finality();
        flush.terminal_release();
        result
    }

    /// Consuming pre-service terminal for a recorder whose worker was never
    /// started. The causal reason is fixed by this operation; callers cannot
    /// provide a disposition or reconstruct producer finality from the result.
    pub(crate) fn cancel_before_start(self) -> Result<(), RuntimeFailure> {
        match self.publish_final() {
            ProducerSealResult::Sealed => Ok(()),
            ProducerSealResult::DeadlineExceeded => Err(RuntimeFailure::fatal_static(
                "unstarted worker statistics final publication timed out",
            )),
            ProducerSealResult::Failed => Err(RuntimeFailure::fatal_static(
                "unstarted worker statistics final publication failed",
            )),
        }
    }

    fn release_runtime_after_finality(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            match std::mem::ManuallyDrop::into_inner(runtime) {
                RecorderRuntime::Disabled => {}
                RecorderRuntime::Enabled(enabled) => {
                    let EnabledRecorder {
                        producer,
                        local: _local,
                    } = *enabled;
                    producer.terminal_release();
                }
            }
        }
        self.runtime = Some(std::mem::ManuallyDrop::new(RecorderRuntime::Disabled));
        self.armed = false;
    }

    #[cfg(test)]
    pub(crate) fn is_disabled(&self) -> bool {
        matches!(self.runtime(), RecorderRuntime::Disabled)
    }
}

impl EnabledRecorder {
    pub(super) fn publish_pending(&mut self, now: Instant) {
        if self.local.sequence_exhausted || self.producer.sequence_exhausted() {
            self.producer.mark_final_flush_incomplete();
            return;
        }
        self.local.events = 0;
        self.local.last_merge = now;
        let active = std::mem::take(&mut self.local.active);
        if let Some((_, unpublished)) = &mut self.local.unpublished {
            Stats::merge_snapshot(unpublished, active);
        } else if !active.is_empty() {
            let sequence = self.producer.next_sequence();
            self.local.unpublished = Some((sequence, active));
        }
        self.retry_unpublished();
    }

    fn retry_unpublished(&mut self) {
        loop {
            let publication = {
                self.local
                    .unpublished
                    .take()
                    .map(|(sequence, delta)| StatsPublicationV1::delta(sequence, delta))
                    .or_else(|| self.local.pending_flush_marker.take())
            };
            let Some(publication) = publication else {
                return;
            };
            let queued = self.producer.queue_publication(publication);
            match queued {
                QueuedStatsPublicationV1::Queued(receipt) => {
                    receipt.terminalize();
                }
                QueuedStatsPublicationV1::Returned(publication) => {
                    match publication.kind {
                        StatsPublicationKind::Delta => {
                            self.local.unpublished =
                                Some((publication.sequence, publication.delta));
                        }
                        StatsPublicationKind::FlushMarker => {
                            self.local.pending_flush_marker = Some(publication);
                        }
                    }
                    return;
                }
                QueuedStatsPublicationV1::Failed(publication) => {
                    self.local.sequence_exhausted = true;
                    publication.discard_after_failed_publication();
                    publish_process_fatal_static("stats producer SPSC publication failed");
                    return;
                }
            }
        }
    }
}

#[must_use = "producer statistics sealing must execute exactly once"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct StatsSealingTransactionV1<'a> {
    producer: Option<StatsSealingPublicationV1<'a>>,
    local: &'a mut super::RecorderState,
}

impl<'a> StatsSealingTransactionV1<'a> {
    fn begin(enabled: &'a mut EnabledRecorder) -> Result<Self, RuntimeFailure> {
        enabled.publish_pending(Instant::now());
        let EnabledRecorder { producer, local } = enabled;
        match producer.begin_sealing() {
            Ok(producer) => Ok(Self {
                producer: Some(producer),
                local,
            }),
            Err(error) => Err(error),
        }
    }

    fn seal(mut self) -> Result<StatsSealingResult, RuntimeFailure> {
        if self.producer.is_none() {
            self.complete_incomplete();
            return Err(RuntimeFailure::fatal_static(
                "stats sealing authority was consumed before terminal publication",
            ));
        }
        if !self
            .producer
            .as_ref()
            .is_some_and(|producer| producer.flush_marker_queued())
            && self.local.pending_flush_marker.is_none()
        {
            if self.local.unpublished.is_some() {
                self.retry_unpublished();
            }
            if self.local.unpublished.is_none() {
                let Some(producer) = self.producer.as_mut() else {
                    self.complete_incomplete();
                    return Err(RuntimeFailure::fatal_static(
                        "stats sealing authority disappeared before marker publication",
                    ));
                };
                let queued = producer.queue_flush_marker();
                self.handle_queued_publication(queued);
            }
        }
        if !self
            .producer
            .as_ref()
            .is_some_and(|producer| producer.flush_marker_queued())
        {
            self.complete_incomplete();
            return Ok(StatsSealingResult::DeadlineExceeded);
        }
        let Some(producer) = self.producer.take() else {
            self.complete_incomplete();
            return Err(RuntimeFailure::fatal_static(
                "stats sealing authority was consumed twice",
            ));
        };
        match producer.finish() {
            Ok(()) => Ok(StatsSealingResult::Sealed),
            Err(error) => {
                self.complete_incomplete();
                Err(error)
            }
        }
    }

    fn retry_unpublished(&mut self) {
        loop {
            let publication = self
                .local
                .unpublished
                .take()
                .map(|(sequence, delta)| StatsPublicationV1::delta(sequence, delta))
                .or_else(|| self.local.pending_flush_marker.take());
            let Some(publication) = publication else {
                return;
            };
            let Some(producer) = self.producer.as_mut() else {
                publication.discard_after_failed_publication();
                return;
            };
            let queued = producer.queue_publication(publication);
            if !self.handle_queued_publication(queued) {
                return;
            }
        }
    }

    fn handle_queued_publication(&mut self, queued: QueuedStatsPublicationV1<Snapshot>) -> bool {
        match queued {
            QueuedStatsPublicationV1::Queued(receipt) => {
                receipt.terminalize();
                true
            }
            QueuedStatsPublicationV1::Returned(publication) => {
                match publication.kind {
                    StatsPublicationKind::Delta => {
                        self.local.unpublished = Some((publication.sequence, publication.delta));
                    }
                    StatsPublicationKind::FlushMarker => {
                        self.local.pending_flush_marker = Some(publication);
                    }
                }
                false
            }
            QueuedStatsPublicationV1::Failed(publication) => {
                self.local.sequence_exhausted = true;
                publication.discard_after_failed_publication();
                publish_process_fatal_static("stats producer SPSC publication failed");
                false
            }
        }
    }

    fn complete_incomplete(mut self) {
        let abandoned = self
            .producer
            .take()
            .is_some_and(|producer| producer.abandon());
        if !abandoned {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(3));
        }
    }
}

impl Drop for StatsSealingTransactionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-recorder-statssealingtransaction-drop|drop"]
    fn drop(&mut self) {
        if self.producer.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(3));
        }
    }
}

impl Drop for StatsRecorder {
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-recorder-statsrecorder-drop|drop"]
    fn drop(&mut self) {
        if self.armed
            && self
                .runtime
                .as_deref()
                .is_some_and(|runtime| matches!(runtime, RecorderRuntime::Enabled(_)))
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(1));
        }
        // `runtime` is ManuallyDrop: abandonment retains the producer,
        // unpublished snapshots, and queue anchors instead of running normal
        // finality or a destructor cascade from Drop.
    }
}

impl Snapshot {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl BoundStatsPacketSendV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-hot-stats-recorder-boundstatspacketsend-terminalize|hot"]
    pub(crate) fn terminalize(mut self) {
        let finality = self.finality.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound packet statistics completion lost send finality",
            )
        });
        let received = self.received.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound packet statistics completion lost receive frontier",
            )
        });
        let recorder = &mut *self.recorder;
        let Some(forwarded) = finality.into_stats_evidence() else {
            received.bind_exclusion(recorder).terminalize();
            self.armed = false;
            return;
        };
        let c2u = forwarded.c2u;
        let bytes = forwarded.payload_len;
        let attempted_at = forwarded.attempted_at;
        let completed_at = forwarded.completed_at;
        let received_at = received.received_at();
        let completion = match received {
            StatsReceivedPacketV1::Disabled { .. } => Ok(()),
            StatsReceivedPacketV1::Tracked(received) => {
                match completed_at.checked_duration_since(received.received_at()) {
                    Some(duration) => {
                        let latency_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
                        match recorder.runtime_mut() {
                            RecorderRuntime::Enabled(_) => {
                                StatsLatencyCompletionEvidenceV1::from_recorder(
                                    StatsLatencyCompletionPermitV1::mint(),
                                    received,
                                    c2u,
                                    latency_ns,
                                )
                                .terminalize();
                                Ok(())
                            }
                            RecorderRuntime::Disabled => {
                                Err(StatsPacketCompletionErrorV1::FrontierCorrupted)
                            }
                        }
                    }
                    None => match recorder.runtime_mut() {
                        RecorderRuntime::Enabled(_) => {
                            received.exclude();
                            Err(StatsPacketCompletionErrorV1::ClockRegression)
                        }
                        RecorderRuntime::Disabled => {
                            Err(StatsPacketCompletionErrorV1::FrontierCorrupted)
                        }
                    },
                }
            }
        };
        match completion {
            Ok(()) => {}
            Err(StatsPacketCompletionErrorV1::ClockRegression) => {
                if let RecorderRuntime::Enabled(enabled) = recorder.runtime_mut() {
                    enabled.local.active.accounting_overflowed = true;
                    enabled.producer.mark_final_flush_incomplete();
                }
            }
            Err(StatsPacketCompletionErrorV1::FrontierCorrupted) => {
                publish_process_fatal_static("stats receive completion frontier is corrupted");
                self.armed = false;
                return;
            }
        }
        if let RecorderRuntime::Enabled(enabled) = recorder.runtime() {
            enabled.producer.notify_latency_pressure();
        }
        recorder.apply_update(StatsUpdateV1::Send {
            c2u,
            bytes,
            received_at,
            attempted_at,
            completed_at,
        });
        self.armed = false;
    }
}

impl StatsRecorder {
    pub(crate) fn reserve_receive(&mut self) -> super::StatsReceiveReservationV1 {
        let RecorderRuntime::Enabled(enabled) = self.runtime_mut() else {
            return StatsReceiveReservationV1::Disabled;
        };
        match enabled.producer.reserve_receive() {
            Ok(reservation) => StatsReceiveReservationV1::Tracked(reservation),
            Err(error) => {
                enabled.local.active.accounting_overflowed = true;
                enabled.producer.mark_final_flush_incomplete();
                match error {
                    OrderedFrontierErrorV1::Full => {
                        // Losing an observation cannot backpressure forwarding.
                        // No frontier token was minted, and occupied slots remain
                        // untouched until the consumer returns their generations.
                        Stats::add_u64(
                            &mut enabled.local.active.latency_reservation_drops,
                            1,
                            &mut enabled.local.active.accounting_overflowed,
                        );
                    }
                    OrderedFrontierErrorV1::SequenceExhausted
                    | OrderedFrontierErrorV1::Corrupted => {
                        publish_process_fatal_static(
                            "stats receive reservation frontier is corrupted",
                        );
                    }
                }
                StatsReceiveReservationV1::Disabled
            }
        }
    }

    pub(crate) fn cancel_receive(&mut self, reservation: super::StatsReceiveReservationV1) {
        match (reservation, self.runtime_mut()) {
            (StatsReceiveReservationV1::Disabled, _) => {}
            (
                StatsReceiveReservationV1::Tracked(reservation),
                RecorderRuntime::Enabled(enabled),
            ) => {
                reservation.cancel();
                enabled.producer.notify_progress();
            }
            (StatsReceiveReservationV1::Tracked(_), RecorderRuntime::Disabled) => {
                publish_process_fatal_static(
                    "tracked stats reservation reached a disabled recorder",
                );
            }
        }
    }

    pub(crate) fn receive_succeeded(
        &mut self,
        reservation: super::StatsReceiveReservationV1,
        received_at: Instant,
    ) -> Result<super::StatsReceivedPacketV1, RuntimeFailure> {
        match (reservation, self.runtime_mut()) {
            (StatsReceiveReservationV1::Disabled, _) => {
                Ok(StatsReceivedPacketV1::Disabled { received_at })
            }
            (
                StatsReceiveReservationV1::Tracked(reservation),
                RecorderRuntime::Enabled(enabled),
            ) => enabled
                .producer
                .receive_succeeded(reservation, received_at)
                .map(StatsReceivedPacketV1::Tracked)
                .map_err(|_| RuntimeFailure::fatal_static("stats receive frontier is corrupted")),
            (StatsReceiveReservationV1::Tracked(_), RecorderRuntime::Disabled) => {
                Err(RuntimeFailure::fatal_static(
                    "tracked stats reservation reached a disabled recorder",
                ))
            }
        }
    }

    pub(crate) fn receive_error(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::Receive,
        });
    }

    pub(crate) fn spurious_readiness(&mut self) {
        self.apply_update(StatsUpdateV1::SpuriousReadiness);
    }

    pub(crate) fn user_send_error(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::UserSend,
        });
    }

    pub(crate) fn control_send_error(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::ControlSend,
        });
    }

    pub(crate) fn admission_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::Admission,
        });
    }

    pub(crate) fn topology_error(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::Topology,
        });
    }

    pub(crate) fn malformed_packet(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::MalformedPacket,
        });
    }

    pub(crate) fn wrong_peer_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::WrongPeer,
        });
    }

    pub(crate) fn wrong_source_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::WrongSource,
        });
    }

    pub(crate) fn handshake_invalid_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::HandshakeInvalid,
        });
    }

    pub(crate) fn replay_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::Replay,
        });
    }

    pub(crate) fn icmp_abuse_budget_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::IcmpAbuseBudget,
        });
    }

    pub(crate) fn stale_session_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::StaleSession,
        });
    }

    pub(crate) fn stale_authority_drop(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::StaleAuthority,
        });
    }

    pub(crate) fn packet_rejection(&mut self, category: PacketRejectionCategory) {
        self.apply_update(StatsUpdateV1::PacketRejection { category });
    }

    pub(crate) fn invariant_failure(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::CategorizedError {
            c2u,
            category: ErrorCategory::InvariantFailure,
        });
    }

    pub(crate) fn drop_oversize(&mut self, c2u: bool) {
        self.apply_update(StatsUpdateV1::DropOversize { c2u });
    }

    pub(crate) fn handshake_invalid_control(&mut self) {
        self.apply_update(StatsUpdateV1::Handshake {
            invalid_control: true,
        });
    }

    pub(crate) fn handshake_stale_ack(&mut self) {
        self.apply_update(StatsUpdateV1::Handshake {
            invalid_control: false,
        });
    }

    #[cfg(test)]
    pub(crate) fn packet_count_for_test(&self, c2u: bool) -> u64 {
        let RecorderRuntime::Enabled(enabled) = self.runtime() else {
            return 0;
        };
        if c2u {
            enabled.local.active.c2u.pkts
        } else {
            enabled.local.active.u2c.pkts
        }
    }

    #[cfg(test)]
    pub(crate) fn error_counts_for_test(&self, c2u: bool) -> (u64, u64) {
        let RecorderRuntime::Enabled(enabled) = self.runtime() else {
            return (0, 0);
        };
        let direction = if c2u {
            &enabled.local.active.c2u
        } else {
            &enabled.local.active.u2c
        };
        (direction.errs, direction.drops_oversize)
    }
}

#[cfg(all(test, not(loom)))]
mod allocation_tests;
