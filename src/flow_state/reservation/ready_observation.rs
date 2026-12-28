//! Post-finality diagnostics, never admission or send authority.
use crate::atomic_core::{AtomicBoolAuthority, AtomicObservationWord};
use crate::authority::{
    AtomicProtocolId, AuthorityAtomic, ExactAtomicProtocolOwnerV1, ReviewedSynchronizationOwnerV1,
    TypeIdentity,
    tags::{DiagnosticCounter, ReadyPublicationFinality},
};
use crate::flow_state::{FlowRuntimeStateV1, SessionPoolSnapshot};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::sync::atomic::{AtomicBool, AtomicU64};

const WORDS: usize = 11;

/// Only the parent module's sealed ready-publication terminal constructs this
/// observation, after immutable visibility and FIFO commit have succeeded.
pub(super) struct CompletedReadyObservationV1 {
    words: [u64; WORDS],
}

pub(super) struct ReadyPublicationHistoryV1 {
    pub(super) previous_elapsed: Option<u128>,
    pub(super) latency_total: u128,
    pub(super) longest_publication_gap: u128,
    pub(super) longest_obligation_gap: u128,
}

/// Per-flow serialization for the interval after the session owner is
/// released and before consumer-visible ready finality is recorded. Ordinary
/// flow transactions never acquire this gate.
pub(crate) struct ReadyPublicationFinalityCoreV1<
    Gate = AuthorityAtomic<ReadyPublicationFinality, AtomicBool>,
    Word = AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    const N: usize = WORDS,
> {
    gate: ReadyPublicationGateCoreV1<Gate>,
    observation: ReadyPublicationObservationV1<Word, N>,
}

impl ReviewedSynchronizationOwnerV1 for ReadyPublicationFinalityCoreV1 {}

impl ExactAtomicProtocolOwnerV1 for ReadyPublicationFinalityCoreV1 {
    const PROTOCOL_ID: AtomicProtocolId = AtomicProtocolId::ReadyPublicationFinality;
    const TYPE_IDENTITY: TypeIdentity = TypeIdentity::ReadyPublicationFinalityCoreV1;
}

struct ReadyPublicationGateCoreV1<Atomic> {
    in_progress: Atomic,
}

impl<Atomic: AtomicBoolAuthority> ReadyPublicationGateCoreV1<Atomic> {
    fn try_claim(&self) -> bool {
        self.in_progress.claim_acqrel()
    }

    fn is_available(&self) -> bool {
        !self.in_progress.load_acquire()
    }

    fn release(&self) {
        self.in_progress.store_release(false);
    }
}

#[must_use = "ready publication finality must publish or remain closed"]
pub(super) struct ReadyPublicationFinalityV1<
    'core,
    Gate = AuthorityAtomic<ReadyPublicationFinality, AtomicBool>,
    Word = AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    const N: usize = WORDS,
> {
    core: &'core ReadyPublicationFinalityCoreV1<Gate, Word, N>,
    armed: bool,
}

#[must_use = "candidate-start serialization must be released explicitly"]
pub(in crate::net::flow_state) struct ReadyCandidateStartGuardV1<
    'core,
    Gate = AuthorityAtomic<ReadyPublicationFinality, AtomicBool>,
    Word = AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    const N: usize = WORDS,
> {
    core: &'core ReadyPublicationFinalityCoreV1<Gate, Word, N>,
    armed: bool,
}

impl ReadyPublicationFinalityCoreV1 {
    pub(in crate::net::flow_state) fn new() -> Self {
        Self {
            gate: ReadyPublicationGateCoreV1 {
                in_progress: AuthorityAtomic::new_bool(
                    false,
                    <Self as ExactAtomicProtocolOwnerV1>::PROTOCOL_ID,
                ),
            },
            observation: ReadyPublicationObservationV1::new(),
        }
    }
}

impl<Gate: AtomicBoolAuthority, Word: AtomicObservationWord, const N: usize>
    ReadyPublicationFinalityCoreV1<Gate, Word, N>
{
    pub(super) fn try_claim(&self) -> Option<ReadyPublicationFinalityV1<'_, Gate, Word, N>> {
        self.gate.try_claim().then(|| ReadyPublicationFinalityV1 {
            core: self,
            armed: true,
        })
    }

    pub(in crate::net::flow_state) fn try_claim_candidate_start(
        &self,
    ) -> Option<ReadyCandidateStartGuardV1<'_, Gate, Word, N>> {
        self.gate.try_claim().then(|| ReadyCandidateStartGuardV1 {
            core: self,
            armed: true,
        })
    }

    fn observe_if_final(&self) -> Result<Option<[u64; N]>, ()> {
        if !self.gate.is_available() {
            return Err(());
        }
        self.observation.observe()
    }
}

impl<Gate: AtomicBoolAuthority, Word: AtomicObservationWord>
    ReadyPublicationFinalityCoreV1<Gate, Word, WORDS>
{
    fn apply(
        &self,
        flow_owner_generation: u64,
        epoch: u64,
        snapshot: &mut SessionPoolSnapshot,
    ) -> Result<(), ()> {
        self.observation.apply_observed(
            self.observe_if_final()?,
            flow_owner_generation,
            epoch,
            snapshot,
        )
    }
}

impl<Gate: AtomicBoolAuthority, Word: AtomicObservationWord, const N: usize>
    ReadyPublicationFinalityV1<'_, Gate, Word, N>
{
    fn publish_words(mut self, completed: [u64; N]) -> Result<(), ()> {
        self.core.observation.publish_words(completed)?;
        self.core.gate.release();
        self.armed = false;
        Ok(())
    }
}

impl<Gate: AtomicBoolAuthority, Word: AtomicObservationWord, const N: usize>
    ReadyCandidateStartGuardV1<'_, Gate, Word, N>
{
    pub(in crate::net::flow_state) fn complete(mut self) {
        self.core.gate.release();
        self.armed = false;
    }
}

impl<Gate: AtomicBoolAuthority, Word: AtomicObservationWord>
    ReadyPublicationFinalityV1<'_, Gate, Word, WORDS>
{
    pub(super) fn prior_finality(
        &self,
        flow_owner_generation: u64,
    ) -> Result<Option<ReadyPublicationHistoryV1>, ()> {
        self.core.observation.prior_finality(flow_owner_generation)
    }

    pub(super) fn publish(self, completed: CompletedReadyObservationV1) -> Result<(), ()> {
        self.publish_words(completed.words)
    }
}

impl<Gate, Word, const N: usize> Drop for ReadyPublicationFinalityV1<'_, Gate, Word, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-ready-publication-finality|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            crate::authority::latch_emergency_failure_code(
                crate::authority::flow_topology_emergency_failure_code(6),
            );
        }
    }
}

impl<Gate, Word, const N: usize> Drop for ReadyCandidateStartGuardV1<'_, Gate, Word, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-ready-candidate-start|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            crate::authority::latch_emergency_failure_code(
                crate::authority::flow_topology_emergency_failure_code(7),
            );
        }
    }
}

impl CompletedReadyObservationV1 {
    pub(super) fn from_finality(
        publication_epoch: u64,
        flow_owner_generation: u64,
        publications: u64,
        durations: [u128; 4],
    ) -> Self {
        let mut words = [0; WORDS];
        words[..3].copy_from_slice(&[publication_epoch, flow_owner_generation, publications]);
        for (pair, value) in words[3..].as_chunks_mut::<2>().0.iter_mut().zip(durations) {
            pair[0] = value as u64;
            pair[1] = (value >> 64) as u64;
        }
        Self { words }
    }
}

/// Fixed, control-writer-owned scalar publication. Atomic payload words avoid
/// shared-memory reclamation; readers make one bounded coherence check only.
pub(in crate::net::flow_state) struct ReadyPublicationObservationV1<
    Word = AuthorityAtomic<DiagnosticCounter, AtomicU64>,
    const N: usize = WORDS,
> {
    sequence: Word,
    incomplete: Word,
    words: [Word; N],
}

impl ReadyPublicationObservationV1 {
    pub(in crate::net::flow_state) fn new() -> Self {
        Self {
            sequence: AuthorityAtomic::new_u64(0, AtomicProtocolId::DiagnosticCounter),
            incomplete: AuthorityAtomic::new_u64(0, AtomicProtocolId::DiagnosticCounter),
            words: std::array::from_fn(|_| {
                AuthorityAtomic::new_u64(0, AtomicProtocolId::DiagnosticCounter)
            }),
        }
    }
}

impl<Word: AtomicObservationWord, const N: usize> ReadyPublicationObservationV1<Word, N> {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn with_words(mut make: impl FnMut() -> Word) -> Self {
        Self {
            sequence: make(),
            incomplete: make(),
            words: std::array::from_fn(|_| make()),
        }
    }

    fn mark_incomplete(&self) {
        // Publication overlap means at least one completed finality record was
        // not retained. This is terminal for certification evidence: a later
        // record cannot make that missing publication complete again.
        match self.incomplete.compare_acqrel(0, 1) {
            Ok(0) | Err(1) => {}
            Ok(_) | Err(_) => fatal_invariant_or_shutdown_static(
                "ready-publication incomplete marker left its binary protocol domain",
            ),
        }
    }

    fn publish_words(&self, completed: [u64; N]) -> Result<(), ()> {
        let Some(sequence) = completed[0].checked_mul(2) else {
            self.mark_incomplete();
            return Err(());
        };
        let current = self.sequence.load_acquire();
        if current & 1 != 0 || current >= sequence {
            if current < sequence {
                self.mark_incomplete();
            }
            return Err(());
        }
        if self.sequence.compare_acqrel(current, sequence | 1).is_err() {
            self.mark_incomplete();
            return Err(());
        }
        for (word, value) in self.words.iter().zip(completed) {
            // A reader that observes one of these payload stores must also
            // observe the preceding odd sequence claim.  Release/acquire on
            // each payload word establishes that ordering; Relaxed payloads
            // permit a new word to become visible while both sequence reads
            // still observe the previous even value.
            word.store_release(value);
        }
        if self
            .sequence
            .compare_release(sequence | 1, sequence)
            .is_err()
        {
            self.mark_incomplete();
            return Err(());
        }
        Ok(())
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn publish_with_relaxed_payload_for_weakened_model(
        &self,
        completed: [u64; N],
    ) -> Result<(), ()> {
        let sequence = completed[0] * 2;
        let current = self.sequence.load_acquire();
        if self.sequence.compare_acqrel(current, sequence | 1).is_err() {
            self.mark_incomplete();
            return Err(());
        }
        for (word, value) in self.words.iter().zip(completed) {
            word.store_relaxed(value);
        }
        if self
            .sequence
            .compare_release(sequence | 1, sequence)
            .is_err()
        {
            self.mark_incomplete();
            return Err(());
        }
        Ok(())
    }

    fn observe(&self) -> Result<Option<[u64; N]>, ()> {
        let before = self.sequence.load_acquire();
        if before & 1 != 0 {
            return Err(());
        }
        let words = std::array::from_fn(|index| self.words[index].load_acquire());
        if self.sequence.load_acquire() != before || self.incomplete.load_acquire() != 0 {
            return Err(());
        }
        Ok((before != 0).then_some(words))
    }
}

impl<Word: AtomicObservationWord> ReadyPublicationObservationV1<Word, WORDS> {
    #[cfg(test)]
    pub(super) fn publish(&self, completed: CompletedReadyObservationV1) -> Result<(), ()> {
        self.publish_words(completed.words)
    }

    pub(super) fn prior_finality(
        &self,
        flow_owner_generation: u64,
    ) -> Result<Option<ReadyPublicationHistoryV1>, ()> {
        let Some(words) = self.observe()? else {
            return Ok(None);
        };
        Ok((words[1] == flow_owner_generation).then(|| {
            let duration =
                |offset: usize| u128::from(words[offset]) | (u128::from(words[offset + 1]) << 64);
            ReadyPublicationHistoryV1 {
                previous_elapsed: Some(duration(9)),
                latency_total: duration(3),
                longest_publication_gap: duration(5),
                longest_obligation_gap: duration(7),
            }
        }))
    }

    #[cfg(all(test, not(loom)))]
    fn apply(
        &self,
        flow_owner_generation: u64,
        epoch: u64,
        snapshot: &mut SessionPoolSnapshot,
    ) -> Result<(), ()> {
        self.apply_observed(self.observe()?, flow_owner_generation, epoch, snapshot)
    }

    fn apply_observed(
        &self,
        observed: Option<[u64; WORDS]>,
        flow_owner_generation: u64,
        epoch: u64,
        snapshot: &mut SessionPoolSnapshot,
    ) -> Result<(), ()> {
        let Some(words) = observed else {
            return if snapshot.pool.transmit_ready == 0 {
                Ok(())
            } else {
                Err(())
            };
        };
        let [publication_epoch, observed_flow_owner, publications, ..] = words;
        if observed_flow_owner != flow_owner_generation || publication_epoch > epoch {
            return Err(());
        }
        let duration =
            |offset: usize| u128::from(words[offset]) | (u128::from(words[offset + 1]) << 64);
        if publication_epoch != epoch {
            if snapshot.metrics.ready_publications < publications {
                return Err(());
            }
            snapshot.metrics.candidate_negotiation_latency_ns_total = duration(3);
            snapshot.metrics.longest_ready_publication_gap_ns = duration(5);
            snapshot.metrics.longest_ready_obligation_gap_ns = duration(7);
            return Ok(());
        }
        let base_publications = snapshot.metrics.ready_publications;
        if base_publications != publications && base_publications.saturating_add(1) != publications
        {
            return Err(());
        }
        snapshot.metrics.ready_publications = publications;
        snapshot.metrics.candidate_negotiations_completed = publications;
        snapshot.metrics.candidate_negotiation_latency_ns_total = duration(3);
        snapshot.metrics.longest_ready_publication_gap_ns = duration(5);
        snapshot.metrics.longest_ready_obligation_gap_ns = duration(7);
        snapshot.metrics.measurement_elapsed_ns = duration(9);
        Ok(())
    }
}

impl FlowRuntimeStateV1 {
    /// Applies only observational completion fields after the caller has
    /// released its topology reader. No directional lifecycle cell is acquired.
    pub(crate) fn complete_ready_publication_diagnostics(
        &self,
        epoch: u64,
        snapshot: &mut SessionPoolSnapshot,
    ) -> Result<(), ()> {
        self.ready_publication_finality
            .apply(self.ownership_id().get(), epoch, snapshot)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{
        CompletedReadyObservationV1, ReadyCandidateStartGuardV1, ReadyPublicationFinalityCoreV1,
        ReadyPublicationFinalityV1, ReadyPublicationObservationV1,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::authority::AuthorityAtomic;
    use crate::authority::tags::DiagnosticCounter;
    use crate::flow_state::{FlowRuntimeStateV1, SessionPoolSnapshot};
    use std::sync::atomic::AtomicU64;

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-ready-publication-finality|drop"]
    #[doc = "pkthere-allocation-evidence|allocation-drop-ready-candidate-start|drop"]
    fn abandoned_publication_and_candidate_each_exclude_both_successors() {
        let first = ReadyPublicationFinalityCoreV1::new();
        let second = ReadyPublicationFinalityCoreV1::new();
        let publication: ReadyPublicationFinalityV1<'_> = first.try_claim().unwrap();
        let candidate: ReadyCandidateStartGuardV1<'_> = second.try_claim_candidate_start().unwrap();
        let ((), allocations) = count_allocations(|| {
            drop(publication);
            drop(candidate);
        });
        assert_eq!(allocations, 0);
        for core in [&first, &second] {
            assert!(core.try_claim().is_none());
            assert!(core.try_claim_candidate_start().is_none());
            assert!(core.observe_if_final().is_err());
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|ready-observation-coherence-v1"]
    fn completed_metrics_are_generation_bound_bounded_and_allocation_free() {
        let core = ReadyPublicationObservationV1::new();
        assert_eq!(
            std::mem::size_of_val(&core),
            13 * std::mem::size_of::<AuthorityAtomic<DiagnosticCounter, AtomicU64>>()
        );
        assert!(
            crate::flow_state::session_workspace_dimensions_v1(1).fixed_reserved_bytes
                >= crate::authority::shared_owner_allocation_bytes_v1::<FlowRuntimeStateV1>()
                    .expect("flow allocation layout")
        );
        let mut snapshot = SessionPoolSnapshot::default();
        snapshot.pool.transmit_activation_generation = 1;
        snapshot.pool.transmit_ready = 1;
        assert!(core.apply(1, 2, &mut snapshot).is_err());
        let (_, allocations) = count_allocations(|| {
            core.publish(CompletedReadyObservationV1::from_finality(
                2,
                1,
                1,
                [17, 19, 23, 29],
            ))
            .expect("representable exact observation");
            snapshot.metrics.ready_publications = 1;
            core.apply(1, 2, &mut snapshot).unwrap();
        });
        assert_eq!(allocations, 0);
        assert_eq!(snapshot.metrics.ready_publications, 1);
        assert_eq!(snapshot.metrics.candidate_negotiation_latency_ns_total, 17);
        assert!(core.apply(1, 3, &mut snapshot).is_ok());
        snapshot.metrics.ready_publications = 0;
        assert!(core.apply(1, 3, &mut snapshot).is_err());
        assert!(core.apply(2, 4, &mut snapshot).is_err());
        snapshot.pool.transmit_ready = 0;
        assert!(core.apply(2, 4, &mut snapshot).is_err());
        assert_eq!(snapshot.metrics.ready_publications, 0);
        assert!(core.apply(1, 1, &mut snapshot).is_err());

        let overflow = ReadyPublicationObservationV1::new();
        assert!(
            overflow
                .publish(CompletedReadyObservationV1::from_finality(
                    u64::MAX,
                    1,
                    1,
                    [0; 4],
                ))
                .is_err(),
            "unrepresentable observation must reject its terminal publication"
        );
        assert!(
            overflow.prior_finality(1).is_err(),
            "an unrepresentable publication epoch must remain incomplete"
        );

        let finality_core = ReadyPublicationFinalityCoreV1::new();
        let finality = finality_core
            .try_claim()
            .expect("initial exact ready-finality claim");
        assert!(
            finality
                .publish(CompletedReadyObservationV1::from_finality(
                    u64::MAX,
                    1,
                    1,
                    [0; 4],
                ))
                .is_err(),
            "unrepresentable finality must reject success evidence"
        );
        assert!(
            finality_core.try_claim_candidate_start().is_none(),
            "failed finality must keep the next ready candidate closed"
        );
        assert!(
            finality_core.observe_if_final().is_err(),
            "failed finality must remain incomplete to every observer"
        );
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_tests {
    use super::{
        CompletedReadyObservationV1, ReadyPublicationGateCoreV1, ReadyPublicationObservationV1,
    };
    use crate::atomic_core::{AtomicObservationWord, LoomAtomicBool, LoomAtomicU64};
    use loom::sync::Arc;
    use loom::thread;

    struct ProjectedWord(LoomAtomicU64);

    impl ProjectedWord {
        fn new(value: u64) -> Self {
            Self(LoomAtomicU64::new(value))
        }
    }

    impl AtomicObservationWord for ProjectedWord {
        fn load_acquire(&self) -> u64 {
            self.0.load_acquire()
        }

        fn load_relaxed(&self) -> u64 {
            self.0.load_relaxed()
        }

        fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
            self.0.compare_acqrel(current, next)
        }

        fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
            self.0.compare_release(current, next)
        }

        fn store_relaxed(&self, value: u64) {
            self.0.store_relaxed(value);
        }

        fn store_release(&self, value: u64) {
            self.0.store_release(value);
        }
    }

    fn model_completed_observation(weaken_coherence: bool) {
        loom::model(move || {
            let core: Arc<ReadyPublicationObservationV1<ProjectedWord, 3>> =
                Arc::new(ReadyPublicationObservationV1::with_words(|| {
                    ProjectedWord::new(0)
                }));
            let old_words = [2, 1, 17];
            core.publish_words(old_words)
                .expect("initial exact observation");
            let new_words = [4, 2, 31];
            let writer_core = Arc::clone(&core);
            let writer = thread::spawn(move || {
                if weaken_coherence {
                    writer_core.publish_with_relaxed_payload_for_weakened_model(new_words)
                } else {
                    writer_core.publish_words(new_words)
                }
            });
            let observation = core.observe();
            if let Ok(Some(words)) = observation {
                assert!(
                    words == old_words || words == new_words,
                    "completed reserve metrics mixed publication generations"
                );
            }
            writer
                .join()
                .unwrap()
                .expect("new exact observation publication");
            assert_eq!(core.observe().unwrap(), Some(new_words));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|completed-reserve-metrics-coherent-loom|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::reservation::ready_observation::loom_tests::completed_metrics_publish_one_coherent_generation"]
    fn completed_metrics_publish_one_coherent_generation() {
        model_completed_observation(false);
    }

    #[test]
    #[doc = "pkthere-evidence|ready-observation-newest-generation-wins|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::reservation::ready_observation::loom_tests::delayed_older_finality_cannot_overwrite_a_newer_publication"]
    fn delayed_older_finality_cannot_overwrite_a_newer_publication() {
        loom::model(|| {
            let core: Arc<ReadyPublicationObservationV1<ProjectedWord, 3>> =
                Arc::new(ReadyPublicationObservationV1::with_words(|| {
                    ProjectedWord::new(0)
                }));
            let older = [2, 1, 1];
            let newer_words = [4, 1, 2];
            let older_core = Arc::clone(&core);
            let older_writer = thread::spawn(move || older_core.publish_words(older));
            let newer_result = core.publish_words(newer_words);
            let older_result = older_writer.join().unwrap();
            assert!(
                newer_result.is_ok() || older_result.is_ok(),
                "concurrent observation writers lost both publications"
            );
            match core.observe() {
                Ok(Some(words)) => assert_eq!(words, newer_words),
                Err(()) => assert_eq!(core.incomplete.load_acquire(), 1),
                Ok(None) => panic!("concurrent ready finality lost every publication"),
            }
        });
    }

    #[test]
    #[doc = "pkthere-evidence|ready-publication-finality-gate-serializes-candidates|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::reservation::ready_observation::loom_tests::ready_finality_gate_defers_a_second_candidate_until_exact_release"]
    fn ready_finality_gate_defers_a_second_candidate_until_exact_release() {
        loom::model(|| {
            let core: Arc<super::ReadyPublicationFinalityCoreV1<_, _, 3>> =
                Arc::new(super::ReadyPublicationFinalityCoreV1 {
                    gate: ReadyPublicationGateCoreV1 {
                        in_progress: LoomAtomicBool::new(false),
                    },
                    observation: ReadyPublicationObservationV1::with_words(|| {
                        ProjectedWord::new(0)
                    }),
                });
            let finality = core.try_claim().expect("first ready finality claim");
            let competing = {
                let core = Arc::clone(&core);
                thread::spawn(move || {
                    core.try_claim_candidate_start()
                        .map(|claim| claim.complete())
                })
            };
            assert!(competing.join().unwrap().is_none());
            finality
                .publish_words([2, 1, 1])
                .expect("first exact ready finality");
            core.try_claim_candidate_start()
                .expect("candidate start after exact finality")
                .complete();
            assert_eq!(core.observe_if_final().unwrap(), Some([2, 1, 1]));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|ready-publication-two-finality-reader-race|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|loom|net::flow_state::reservation::ready_observation::loom_tests::reader_and_second_publisher_observe_two_exact_serialized_finalities"]
    fn reader_and_second_publisher_observe_two_exact_serialized_finalities() {
        loom::model(|| {
            let core: Arc<super::ReadyPublicationFinalityCoreV1<_, _, 3>> =
                Arc::new(super::ReadyPublicationFinalityCoreV1 {
                    gate: ReadyPublicationGateCoreV1 {
                        in_progress: LoomAtomicBool::new(false),
                    },
                    observation: ReadyPublicationObservationV1::with_words(|| {
                        ProjectedWord::new(0)
                    }),
                });
            let first = core.try_claim().expect("first exact ready finality");
            let reader = {
                let core = Arc::clone(&core);
                thread::spawn(move || core.observe_if_final())
            };
            let second = {
                let core = Arc::clone(&core);
                thread::spawn(move || {
                    core.try_claim()
                        .map(|finality| finality.publish_words([4, 1, 2]))
                })
            };
            first
                .publish_words([2, 1, 1])
                .expect("first exact ready finality publication");
            if let Ok(Some(words)) = reader.join().unwrap() {
                assert!(
                    words == [2, 1, 1] || words == [4, 1, 2],
                    "ready reader observed mixed publication identity"
                );
            }
            match second.join().unwrap() {
                Some(result) => result.expect("concurrent second exact ready finality"),
                None => core
                    .try_claim()
                    .expect("deferred second exact ready finality")
                    .publish_words([4, 1, 2])
                    .expect("deferred second exact ready finality publication"),
            }
            assert_eq!(core.observe_if_final().unwrap(), Some([4, 1, 2]));
        });
    }

    #[test]
    #[should_panic(expected = "weakened gate admitted overlapping ready finalities")]
    #[doc = "pkthere-evidence|ready-publication-finality-gate-early-release-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|net::flow_state::reservation::ready_observation::loom_tests::weakened_early_gate_release_admits_two_ready_finalities"]
    fn weakened_early_gate_release_admits_two_ready_finalities() {
        loom::model(|| {
            let gate = ReadyPublicationGateCoreV1 {
                in_progress: LoomAtomicBool::new(false),
            };
            assert!(gate.try_claim());
            gate.release();
            assert!(
                !gate.try_claim(),
                "weakened gate admitted overlapping ready finalities"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened observation overwrote a newer finality")]
    #[doc = "pkthere-evidence|ready-observation-overwrite-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|net::flow_state::reservation::ready_observation::loom_tests::weakened_unconditional_store_overwrites_newer_finality"]
    fn weakened_unconditional_store_overwrites_newer_finality() {
        loom::model(|| {
            let core = ReadyPublicationObservationV1::with_words(|| ProjectedWord::new(0));
            let newer = CompletedReadyObservationV1::from_finality(4, 1, 2, [31; 4]);
            core.publish(newer)
                .expect("newer exact observation must publish before weakening");
            let older = CompletedReadyObservationV1::from_finality(2, 1, 1, [17; 4]);
            let older_sequence = older.words[0] * 2;
            for (word, value) in core.words.iter().zip(older.words) {
                word.store_relaxed(value);
            }
            core.sequence.store_relaxed(older_sequence);
            assert_eq!(
                core.observe().unwrap().unwrap()[0],
                4,
                "weakened observation overwrote a newer finality"
            );
        });
    }

    #[test]
    #[should_panic(expected = "completed reserve metrics mixed publication generations")]
    #[doc = "pkthere-evidence|completed-reserve-metrics-coherence-weakened|ICMP-SESSION-RESERVE-CAPACITY-001|negative-control|loom|net::flow_state::reservation::ready_observation::loom_tests::weakened_payload_without_generation_check_mixes_completions"]
    fn weakened_payload_without_generation_check_mixes_completions() {
        model_completed_observation(true);
    }
}
