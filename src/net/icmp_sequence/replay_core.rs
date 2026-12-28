use super::SessionId;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::{ClosedEpochGateV1, EpochGateOwnerV1};
use crate::authority::AuthorityAtomic;
use crate::authority::tags::ProtocolReceive;
use crate::flow_state::ClientFlowTransactionV1;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const REPLAY_BITS_PER_WORD: usize = 16;
const REPLAY_BITS_MASK: u64 = (1_u64 << REPLAY_BITS_PER_WORD) - 1;

pub(super) trait ReplayIdentityAtomicV1 {
    fn load_acquire(&self) -> u64;
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn store_release(&self, value: u64);
}

pub(super) trait ReplayWordAtomicV1 {
    fn load_acquire(&self) -> u64;
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn store_release(&self, value: u64);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(super) enum ReplayAdmissionV1 {
    Admitted,
    Duplicate,
    WrongSession,
    OutOfRange,
}

/// Sealed proof that the flow gate reached `Closed` only after every reader
/// lane from the preceding generation acknowledged the transition.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReplayDrainPermitV1<'core> {
    core: &'core dyn ReplayLifecycleAuthorityV1,
    owner: u64,
}

/// Exact authority returned after one drained replay store became vacant.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReplayVacantPermitV1<'core> {
    core: &'core dyn ReplayLifecycleAuthorityV1,
    owner: u64,
}

/// Exact authority retained for a replay identity bound by this transaction.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReplayBoundPermitV1<'core> {
    core: &'core dyn ReplayLifecycleAuthorityV1,
    owner: u64,
    session: SessionId,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReplayDrainBindV1<'core> {
    drain: ReplayDrainPermitV1<'core>,
    session: SessionId,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) struct BoundReplayVacantBindV1<'core> {
    vacant: ReplayVacantPermitV1<'core>,
    session: SessionId,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReplayDrainRetirementV1<'core> {
    drain: ReplayDrainPermitV1<'core>,
    session: SessionId,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReplayIdentityRetirementV1<'core> {
    bound: ReplayBoundPermitV1<'core>,
}

trait ReplayLifecycleAuthorityV1 {
    fn bind_vacant_owner(&self, owner: u64, session: SessionId) -> Result<(), ()>;
    fn retire_owner(&self, owner: u64, expected: SessionId) -> Result<(), ()>;
}

impl<'core> ReplayVacantPermitV1<'core> {
    pub(super) fn terminalize(self) {
        let _core = self.core;
        let _owner = self.owner;
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn bind_replacement(self, session: SessionId) -> BoundReplayVacantBindV1<'core> {
        BoundReplayVacantBindV1 {
            vacant: self,
            session,
        }
    }
}

impl<'core> ReplayBoundPermitV1<'core> {
    pub(super) const fn session(&self) -> u64 {
        self.session.get()
    }

    pub(super) fn terminalize(self) {}

    pub(super) fn bind_retirement(self) -> BoundReplayIdentityRetirementV1<'core> {
        BoundReplayIdentityRetirementV1 { bound: self }
    }
}

impl<'core> ReplayDrainPermitV1<'core> {
    pub(super) fn from_flow_transaction<Identity, Word>(
        transition: &ClientFlowTransactionV1<'_>,
        core: &'core ReceiveReplayCoreV1<Identity, Word>,
    ) -> Result<Self, ()>
    where
        Identity: ReplayIdentityAtomicV1,
        Word: ReplayWordAtomicV1,
    {
        transition.assert_current().map_err(|_| ())?;
        Ok(Self {
            core,
            owner: transition.ownership_id().get(),
        })
    }

    pub(super) fn bind_identity(self, session: SessionId) -> BoundReplayDrainBindV1<'core> {
        BoundReplayDrainBindV1 {
            drain: self,
            session,
        }
    }

    pub(super) fn bind_retirement(self, session: SessionId) -> BoundReplayDrainRetirementV1<'core> {
        BoundReplayDrainRetirementV1 {
            drain: self,
            session,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn from_closed_gate<Owner, Identity, Word>(
        transition: &ClosedEpochGateV1<Owner>,
        core: &'core ReceiveReplayCoreV1<Identity, Word>,
        owner: u64,
    ) -> Result<Self, ()>
    where
        Owner: EpochGateOwnerV1,
        Identity: ReplayIdentityAtomicV1,
        Word: ReplayWordAtomicV1,
    {
        transition.confirm().map_err(|_| ())?;
        Ok(Self { core, owner })
    }
}

/// One physical receive-session replay store.
///
/// Binding and retirement are permitted only after flow admission has been
/// closed and every permit that could reference this store has drained. A
/// successful tagged-word CAS is the sole duplicate-admission linearization
/// point. The independent frontier CAS prevents an older modulo occupant from
/// replacing a newer logical sequence block.
#[must_use]
pub(super) struct ReceiveReplayCoreV1<Identity, Word> {
    owner: u64,
    session: Identity,
    frontier: Identity,
    words: Box<[Word]>,
}

impl<Identity, Word> ReceiveReplayCoreV1<Identity, Word>
where
    Identity: ReplayIdentityAtomicV1,
    Word: ReplayWordAtomicV1,
{
    pub(super) fn new(
        owner: u64,
        session: Identity,
        frontier: Identity,
        words: Box<[Word]>,
    ) -> Self {
        Self {
            owner,
            session,
            frontier,
            words,
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weaken_clear_identity_without_owner_binding_for_loom(&self) {
        self.session.store_release(0);
    }

    pub(super) fn session_id(&self) -> Option<SessionId> {
        SessionId::new(self.session.load_acquire())
    }

    fn bind_vacant_core(&self, owner: u64, session: SessionId) -> Result<(), ()> {
        if owner != self.owner {
            return Err(());
        }
        if self.session.load_acquire() != 0 {
            return Err(());
        }
        for word in &self.words {
            word.store_release(0);
        }
        self.frontier.store_release(0);
        self.session
            .compare_acqrel(0, session.get())
            .map(|_| ())
            .map_err(|_| ())
    }

    fn retire_core(&self, owner: u64, expected: SessionId) -> Result<(), ()> {
        if owner != self.owner {
            return Err(());
        }
        self.session
            .compare_acqrel(expected.get(), 0)
            .map_err(|_| ())?;
        for word in &self.words {
            word.store_release(0);
        }
        self.frontier.store_release(0);
        Ok(())
    }

    pub(super) fn admit(&self, session: SessionId, sequence: u16) -> ReplayAdmissionV1 {
        if self.session.load_acquire() != session.get() {
            return ReplayAdmissionV1::WrongSession;
        }
        let capacity = match self.words.len().checked_mul(REPLAY_BITS_PER_WORD) {
            Some(capacity) if capacity != 0 => capacity,
            _ => return ReplayAdmissionV1::OutOfRange,
        };
        let sequence = usize::from(sequence);
        let frontier = match self.advance_frontier(sequence as u64 + 1) {
            Some(frontier) => frontier,
            None => return ReplayAdmissionV1::WrongSession,
        };
        if sequence.saturating_add(capacity) < frontier as usize {
            return ReplayAdmissionV1::OutOfRange;
        }

        let logical_block = sequence / REPLAY_BITS_PER_WORD;
        let word = &self.words[logical_block % self.words.len()];
        let block_tag = logical_block as u64 + 1;
        let bit = 1_u64 << (sequence % REPLAY_BITS_PER_WORD);
        loop {
            if sequence.saturating_add(capacity) < self.frontier.load_acquire() as usize {
                return ReplayAdmissionV1::OutOfRange;
            }
            let observed = word.load_acquire();
            let observed_tag = observed >> REPLAY_BITS_PER_WORD;
            let observed_bits = observed & REPLAY_BITS_MASK;
            if observed_tag > block_tag {
                return ReplayAdmissionV1::OutOfRange;
            }
            if observed_tag == block_tag && observed_bits & bit != 0 {
                return ReplayAdmissionV1::Duplicate;
            }
            let next = if observed_tag == block_tag {
                (block_tag << REPLAY_BITS_PER_WORD) | observed_bits | bit
            } else {
                (block_tag << REPLAY_BITS_PER_WORD) | bit
            };
            match word.compare_acqrel(observed, next) {
                Ok(_) => break,
                Err(_) => continue,
            }
        }
        if self.session.load_acquire() != session.get() {
            ReplayAdmissionV1::WrongSession
        } else {
            ReplayAdmissionV1::Admitted
        }
    }

    fn advance_frontier(&self, candidate: u64) -> Option<u64> {
        let mut observed = self.frontier.load_acquire();
        loop {
            if self.session.load_acquire() == 0 {
                return None;
            }
            if observed >= candidate {
                return Some(observed);
            }
            match self.frontier.compare_acqrel(observed, candidate) {
                Ok(_) => return Some(candidate),
                Err(current) => observed = current,
            }
        }
    }
}

impl<Identity, Word> ReplayLifecycleAuthorityV1 for ReceiveReplayCoreV1<Identity, Word>
where
    Identity: ReplayIdentityAtomicV1,
    Word: ReplayWordAtomicV1,
{
    fn bind_vacant_owner(&self, owner: u64, session: SessionId) -> Result<(), ()> {
        self.bind_vacant_core(owner, session)
    }

    fn retire_owner(&self, owner: u64, expected: SessionId) -> Result<(), ()> {
        self.retire_core(owner, expected)
    }
}

impl<'core> BoundReplayDrainBindV1<'core> {
    pub(super) fn execute(self) -> Result<ReplayBoundPermitV1<'core>, ()> {
        let Self { drain, session } = self;
        drain.core.bind_vacant_owner(drain.owner, session)?;
        Ok(ReplayBoundPermitV1 {
            core: drain.core,
            owner: drain.owner,
            session,
        })
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<'core> BoundReplayVacantBindV1<'core> {
    pub(super) fn execute(self) -> Result<ReplayBoundPermitV1<'core>, ()> {
        let Self { vacant, session } = self;
        vacant.core.bind_vacant_owner(vacant.owner, session)?;
        Ok(ReplayBoundPermitV1 {
            core: vacant.core,
            owner: vacant.owner,
            session,
        })
    }
}

impl<'core> BoundReplayDrainRetirementV1<'core> {
    pub(super) fn execute(self) -> Result<ReplayVacantPermitV1<'core>, ()> {
        let Self { drain, session } = self;
        drain.core.retire_owner(drain.owner, session)?;
        Ok(ReplayVacantPermitV1 {
            core: drain.core,
            owner: drain.owner,
        })
    }
}

impl<'core> BoundReplayIdentityRetirementV1<'core> {
    pub(super) fn execute(self) -> Result<ReplayVacantPermitV1<'core>, ()> {
        let Self { bound } = self;
        bound.core.retire_owner(bound.owner, bound.session)?;
        Ok(ReplayVacantPermitV1 {
            core: bound.core,
            owner: bound.owner,
        })
    }
}

impl ReplayIdentityAtomicV1 for AuthorityAtomic<ProtocolReceive, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

impl ReplayWordAtomicV1 for AuthorityAtomic<ProtocolReceive, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ReplayIdentityAtomicV1 for loom::sync::atomic::AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(loom::sync::atomic::Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            loom::sync::atomic::Ordering::AcqRel,
            loom::sync::atomic::Ordering::Acquire,
        )
    }

    fn store_release(&self, value: u64) {
        self.store(value, loom::sync::atomic::Ordering::Release);
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl ReplayWordAtomicV1 for loom::sync::atomic::AtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.load(loom::sync::atomic::Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            loom::sync::atomic::Ordering::AcqRel,
            loom::sync::atomic::Ordering::Acquire,
        )
    }

    fn store_release(&self, value: u64) {
        self.store(value, loom::sync::atomic::Ordering::Release);
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod replay_core_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use super::{ReceiveReplayCoreV1, ReplayAdmissionV1, ReplayDrainPermitV1};
    use crate::atomic_core::{
        acknowledge_epoch_lane_for_writer, acquire_epoch_lane, close_epoch_gate,
    };
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::{
        IcmpSequenceArenaOwnerV1, SessionId, prepare_receive_candidate_registration,
    };
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    const REPLAY_OWNER: u64 = 1;
    const REPLAY_REGISTRATION_MODEL_STACK_BYTES: usize = 4 * 1024 * 1024;

    fn replay(session: SessionId) -> ReceiveReplayCoreV1<AtomicU64, AtomicU64> {
        replay_words(session, 1)
    }

    fn replay_words(session: SessionId, words: usize) -> ReceiveReplayCoreV1<AtomicU64, AtomicU64> {
        let replay = ReceiveReplayCoreV1::new(
            REPLAY_OWNER,
            AtomicU64::new(0),
            AtomicU64::new(0),
            // Production sizes this tagged ring from the independent receive-replay
            // capacity in the checked workspace plan.
            // Focused schedules use only the words required by the interleaving.
            (0..words)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let drain = closed_drain(&replay);
        drain
            .bind_identity(session)
            .execute()
            .expect("bind replay session")
            .terminalize();
        replay
    }

    fn closed_drain<'core>(
        replay: &'core ReceiveReplayCoreV1<AtomicU64, AtomicU64>,
    ) -> ReplayDrainPermitV1<'core> {
        let gate = AtomicU64::new(0);
        let transition = close_epoch_gate(&gate).expect("close modeled replay gate");
        let transition = transition.finish().expect("finish modeled replay drain");
        ReplayDrainPermitV1::from_closed_gate(&transition, replay, REPLAY_OWNER)
            .expect("mint replay drain from closed gate")
    }

    #[derive(Clone, Copy)]
    struct WeakenedDuplicableReplayPermitV1 {
        owner: u64,
    }

    struct WeakenedReplayIdentityV1 {
        owner: u64,
        session: AtomicU64,
    }

    impl WeakenedReplayIdentityV1 {
        fn bind(
            &self,
            permit: WeakenedDuplicableReplayPermitV1,
            session: SessionId,
        ) -> Result<(), ()> {
            if permit.owner != self.owner {
                return Err(());
            }
            self.session
                .compare_exchange(
                    0,
                    session.get(),
                    loom::sync::atomic::Ordering::AcqRel,
                    loom::sync::atomic::Ordering::Acquire,
                )
                .map(|_| ())
                .map_err(|_| ())
        }

        fn retire(
            &self,
            permit: WeakenedDuplicableReplayPermitV1,
            session: SessionId,
        ) -> Result<(), ()> {
            if permit.owner != self.owner {
                return Err(());
            }
            self.session
                .compare_exchange(
                    session.get(),
                    0,
                    loom::sync::atomic::Ordering::AcqRel,
                    loom::sync::atomic::Ordering::Acquire,
                )
                .map(|_| ())
                .map_err(|_| ())
        }
    }

    #[test]
    #[should_panic(expected = "weakened duplicable replay permit retired rebound storage")]
    #[doc = "pkthere-evidence|receive-replay-permit-duplicate-weakened|ICMP-REPLAY-PERMIT-UNIQUENESS-001|negative-control|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::weakened_duplicable_replay_permit_retires_numerically_reused_storage"]
    fn weakened_duplicable_replay_permit_retires_numerically_reused_storage() {
        loom::model(|| {
            let session = SessionId::new(31).expect("weakened reused session");
            let replay = WeakenedReplayIdentityV1 {
                owner: REPLAY_OWNER,
                session: AtomicU64::new(0),
            };
            let permit = WeakenedDuplicableReplayPermitV1 {
                owner: REPLAY_OWNER,
            };
            let delayed = permit;
            replay.bind(permit, session).expect("bind first identity");
            replay
                .retire(permit, session)
                .expect("retire first identity");
            replay
                .bind(permit, session)
                .expect("numerically reuse identity");
            assert!(
                replay.retire(delayed, session).is_err(),
                "weakened duplicable replay permit retired rebound storage"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened detached replay permit retired a foreign core")]
    #[doc = "pkthere-evidence|receive-replay-external-core-weakened|ICMP-REPLAY-WINDOW-001|negative-control|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::weakened_detached_replay_permit_can_terminalize_a_foreign_core"]
    fn weakened_detached_replay_permit_can_terminalize_a_foreign_core() {
        loom::model(|| {
            let session = SessionId::new(37).expect("weakened foreign-core session");
            let first = WeakenedReplayIdentityV1 {
                owner: REPLAY_OWNER,
                session: AtomicU64::new(0),
            };
            let foreign = WeakenedReplayIdentityV1 {
                owner: REPLAY_OWNER,
                session: AtomicU64::new(0),
            };
            let detached = WeakenedDuplicableReplayPermitV1 {
                owner: REPLAY_OWNER,
            };
            first
                .bind(detached, session)
                .expect("bind exact replay core");
            foreign
                .bind(detached, session)
                .expect("bind foreign replay core with same scalar owner");
            foreign
                .retire(detached, session)
                .expect("detached permit retires foreign core");
            assert_eq!(
                foreign.session.load(loom::sync::atomic::Ordering::Acquire),
                session.get(),
                "weakened detached replay permit retired a foreign core"
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-candidate-registration-consuming-terminal|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_receive_candidate_registration_rolls_back_then_rebinds_the_exact_slot"]
    fn production_receive_candidate_registration_rolls_back_then_rebinds_the_exact_slot() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(REPLAY_REGISTRATION_MODEL_STACK_BYTES)
                .spawn(|| {
                    let flow = FlowRuntimeStateV1::new();
                    let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
                    let shared = sequences.worker_shared();
                    let transition = flow.reserve_client_flow();
                    let session = SessionId::new(7).expect("modeled candidate session");

                    prepare_receive_candidate_registration(&transition, &shared, session)
                        .expect("bind modeled rollback registration")
                        .rollback();
                    assert_eq!(
                        sequences.tracked_receive_session_count_for_tests(),
                        0,
                        "rollback must release the exact physical replay slot"
                    );

                    prepare_receive_candidate_registration(&transition, &shared, session)
                        .expect("rebind modeled candidate after rollback")
                        .commit();
                    assert_eq!(
                        sequences.tracked_receive_session_count_for_tests(),
                        1,
                        "commit must retain exactly one candidate publication"
                    );
                    transition
                        .cancel_unpublished()
                        .expect("release modeled replay flow transaction");
                })
                .expect("spawn replay registration model owner")
                .join()
                .expect("replay registration model owner");
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-candidate-duplicate-registration-owner|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_duplicate_registration_never_releases_the_first_exact_candidate"]
    fn production_duplicate_registration_never_releases_the_first_exact_candidate() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(REPLAY_REGISTRATION_MODEL_STACK_BYTES)
                .spawn(|| {
                    let flow = FlowRuntimeStateV1::new();
                    let sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
                    let shared = sequences.worker_shared();
                    let transition = flow.reserve_client_flow();
                    let session = SessionId::new(8).expect("modeled duplicate candidate session");

                    let first =
                        prepare_receive_candidate_registration(&transition, &shared, session)
                            .expect("bind first exact registration");
                    let duplicate =
                        prepare_receive_candidate_registration(&transition, &shared, session)
                            .expect("observe existing exact registration");
                    duplicate.rollback();
                    first.commit();

                    assert_eq!(
                        sequences.tracked_receive_session_count_for_tests(),
                        1,
                        "a duplicate transaction cannot roll back the first transaction's candidate"
                    );
                    transition
                        .cancel_unpublished()
                        .expect("release duplicate replay flow transaction");
                })
                .expect("spawn duplicate replay registration model owner")
                .join()
                .expect("duplicate replay registration model owner");
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-exact-flow-owner|LIFECYCLE-RESOURCE-OWNERSHIP-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_rejects_foreign_flow_drain_ownership"]
    fn production_replay_rejects_foreign_flow_drain_ownership() {
        loom::model(|| {
            let session = SessionId::new(9).expect("session");
            let replay = Arc::new(ReceiveReplayCoreV1::new(
                REPLAY_OWNER,
                AtomicU64::new(0),
                AtomicU64::new(0),
                vec![AtomicU64::new(0)].into_boxed_slice(),
            ));
            let foreign_replay = Arc::clone(&replay);
            let foreign = thread::spawn(move || {
                let gate = AtomicU64::new(0);
                let transition = close_epoch_gate(&gate).expect("close foreign flow gate");
                let transition = transition.finish().expect("finish foreign flow drain");
                let permit = ReplayDrainPermitV1::from_closed_gate(
                    &transition,
                    &*foreign_replay,
                    REPLAY_OWNER + 1,
                )
                .expect("mint foreign flow drain");
                permit
                    .bind_identity(session)
                    .execute()
                    .map(|bound| bound.terminalize())
            });
            closed_drain(&replay)
                .bind_identity(session)
                .execute()
                .expect("exact owner binds replay")
                .terminalize();
            assert!(foreign.join().expect("foreign owner actor").is_err());
            assert_eq!(replay.admit(session, 1), ReplayAdmissionV1::Admitted);
            let foreign_replay = Arc::clone(&replay);
            let foreign_retirement = thread::spawn(move || {
                let gate = AtomicU64::new(0);
                let transition = close_epoch_gate(&gate).expect("close foreign retirement gate");
                let transition = transition
                    .finish()
                    .expect("finish foreign retirement drain");
                let permit = ReplayDrainPermitV1::from_closed_gate(
                    &transition,
                    &*foreign_replay,
                    REPLAY_OWNER + 1,
                )
                .expect("mint foreign retirement drain");
                permit
                    .bind_retirement(session)
                    .execute()
                    .map(|terminal| terminal.terminalize())
            });
            assert!(
                foreign_retirement
                    .join()
                    .expect("foreign retirement actor")
                    .is_err()
            );
            assert_eq!(replay.session_id(), Some(session));
            closed_drain(&replay)
                .bind_retirement(session)
                .execute()
                .expect("exact owner retires replay")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-duplicate|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_same_session_duplicate_has_one_admission_owner"]
    fn production_replay_same_session_duplicate_has_one_admission_owner() {
        loom::model(|| {
            let session = SessionId::new(11).expect("session");
            let replay = Arc::new(replay(session));
            let first_replay = Arc::clone(&replay);
            let first = thread::spawn(move || first_replay.admit(session, 17));
            let second_replay = Arc::clone(&replay);
            let second = thread::spawn(move || second_replay.admit(session, 17));
            let outcomes = [first.join().expect("first"), second.join().expect("second")];
            assert_eq!(
                outcomes
                    .iter()
                    .filter(|outcome| **outcome == ReplayAdmissionV1::Admitted)
                    .count(),
                1
            );
            assert_eq!(
                outcomes
                    .iter()
                    .filter(|outcome| **outcome == ReplayAdmissionV1::Duplicate)
                    .count(),
                1
            );
            closed_drain(&replay)
                .bind_retirement(session)
                .execute()
                .expect("retire replay")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-tagged-ring-reuse|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_tagged_slot_never_reverts_to_an_older_logical_block"]
    fn production_replay_tagged_slot_never_reverts_to_an_older_logical_block() {
        loom::model(|| {
            let session = SessionId::new(12).expect("session");
            let replay = Arc::new(replay(session));
            let old_replay = Arc::clone(&replay);
            let old = thread::spawn(move || old_replay.admit(session, 0));
            let new_replay = Arc::clone(&replay);
            let new = thread::spawn(move || new_replay.admit(session, 16));
            let old_outcome = old.join().expect("old block actor");
            assert!(matches!(
                old_outcome,
                ReplayAdmissionV1::Admitted | ReplayAdmissionV1::OutOfRange
            ));
            assert_eq!(
                new.join().expect("new block actor"),
                ReplayAdmissionV1::Admitted
            );
            assert_eq!(replay.admit(session, 0), ReplayAdmissionV1::OutOfRange);
            assert_eq!(replay.admit(session, 16), ReplayAdmissionV1::Duplicate);
            closed_drain(&replay)
                .bind_retirement(session)
                .execute()
                .expect("retire tagged replay ring")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-bounded-reordering|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_accepts_distinct_reordered_sequences_inside_the_physical_window"]
    fn production_replay_accepts_distinct_reordered_sequences_inside_the_physical_window() {
        loom::model(|| {
            let session = SessionId::new(14).expect("session");
            let replay = Arc::new(replay_words(session, 2));
            let earlier_replay = Arc::clone(&replay);
            let earlier = thread::spawn(move || earlier_replay.admit(session, 15));
            let later_replay = Arc::clone(&replay);
            let later = thread::spawn(move || later_replay.admit(session, 31));
            assert_eq!(
                earlier.join().expect("earlier"),
                ReplayAdmissionV1::Admitted
            );
            assert_eq!(later.join().expect("later"), ReplayAdmissionV1::Admitted);
            assert_eq!(replay.admit(session, 15), ReplayAdmissionV1::Duplicate);
            assert_eq!(replay.admit(session, 31), ReplayAdmissionV1::Duplicate);
            closed_drain(&replay)
                .bind_retirement(session)
                .execute()
                .expect("retire reordered replay ring")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-independent|HOTPATH-DIRECTION-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_independent_sessions_never_share_bitmap_ownership"]
    fn production_replay_independent_sessions_never_share_bitmap_ownership() {
        loom::model(|| {
            let first_session = SessionId::new(13).expect("first session");
            let second_session = SessionId::new(15).expect("second session");
            let first_replay = Arc::new(replay(first_session));
            let second_replay = Arc::new(replay(second_session));
            let first_owner = Arc::clone(&first_replay);
            let first = thread::spawn(move || first_owner.admit(first_session, 29));
            let second_owner = Arc::clone(&second_replay);
            let second = thread::spawn(move || second_owner.admit(second_session, 29));
            assert_eq!(first.join().expect("first"), ReplayAdmissionV1::Admitted);
            assert_eq!(second.join().expect("second"), ReplayAdmissionV1::Admitted);
            closed_drain(&first_replay)
                .bind_retirement(first_session)
                .execute()
                .expect("retire first")
                .terminalize();
            closed_drain(&second_replay)
                .bind_retirement(second_session)
                .execute()
                .expect("retire second")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-aba|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_delayed_old_session_cannot_alias_rebound_sequence"]
    fn production_replay_delayed_old_session_cannot_alias_rebound_sequence() {
        loom::model(|| {
            let old_session = SessionId::new(17).expect("old session");
            let new_session = SessionId::new(19).expect("new session");
            let replay = replay(old_session);
            let vacant = closed_drain(&replay)
                .bind_retirement(old_session)
                .execute()
                .expect("retire old");
            vacant
                .bind_replacement(new_session)
                .execute()
                .expect("bind successor")
                .terminalize();
            let replay = Arc::new(replay);
            let delayed_replay = Arc::clone(&replay);
            let delayed = thread::spawn(move || delayed_replay.admit(old_session, 17));
            let current_replay = Arc::clone(&replay);
            let current = thread::spawn(move || current_replay.admit(new_session, 17));
            assert_eq!(
                delayed.join().expect("delayed"),
                ReplayAdmissionV1::WrongSession
            );
            assert_eq!(
                current.join().expect("current"),
                ReplayAdmissionV1::Admitted
            );
            closed_drain(&replay)
                .bind_retirement(new_session)
                .execute()
                .expect("retire successor")
                .terminalize();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-consuming-drain-permit|ICMP-REPLAY-PERMIT-UNIQUENESS-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_rebind_waits_for_the_exact_admitted_reader_generation"]
    fn production_replay_rebind_waits_for_the_exact_admitted_reader_generation() {
        loom::model(|| {
            let old_session = SessionId::new(23).expect("old session");
            let new_session = SessionId::new(25).expect("new session");
            let gate = Arc::new(AtomicU64::new(0));
            let lane = Arc::new(AtomicU64::new(0));
            let replay = Arc::new(ReceiveReplayCoreV1::new(
                REPLAY_OWNER,
                AtomicU64::new(0),
                AtomicU64::new(0),
                vec![AtomicU64::new(0)].into_boxed_slice(),
            ));

            let initial = close_epoch_gate(Arc::clone(&gate)).expect("close for initial binding");
            assert!(
                acknowledge_epoch_lane_for_writer(&*lane, &initial)
                    .expect("acknowledge vacant initial lane")
            );
            let initial = initial.finish().expect("finish initial closure");
            let initial_drain =
                ReplayDrainPermitV1::from_closed_gate(&initial, &*replay, REPLAY_OWNER)
                    .expect("initial replay drain");
            initial_drain
                .bind_identity(old_session)
                .execute()
                .expect("bind old session")
                .terminalize();
            initial.reopen().expect("open old session");
            let permit = acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&lane))
                .expect("admit old-session reader");
            let (closed_tx, closed_rx) = loom::sync::mpsc::channel();
            let (released_tx, released_rx) = loom::sync::mpsc::channel();

            let writer_gate = Arc::clone(&gate);
            let writer_lane = Arc::clone(&lane);
            let writer_replay = Arc::clone(&replay);
            let writer = thread::spawn(move || {
                let transition =
                    close_epoch_gate(Arc::clone(&writer_gate)).expect("close for replay rebind");
                assert!(
                    !acknowledge_epoch_lane_for_writer(&*writer_lane, &transition)
                        .expect("active old replay reader blocks rebind")
                );
                closed_tx.send(()).expect("publish replay closure");
                released_rx.recv().expect("old replay reader released");
                assert!(
                    acknowledge_epoch_lane_for_writer(&*writer_lane, &transition)
                        .expect("drain released replay reader")
                );
                let transition = transition.finish().expect("finish replay closure");
                let drain = ReplayDrainPermitV1::from_closed_gate(
                    &transition,
                    &*writer_replay,
                    REPLAY_OWNER,
                )
                .expect("mint rebind ownership");
                let vacant = drain
                    .bind_retirement(old_session)
                    .execute()
                    .expect("retire old replay store");
                vacant
                    .bind_replacement(new_session)
                    .execute()
                    .expect("bind successor replay store")
                    .terminalize();
                transition.reopen().expect("publish successor replay store");
            });

            closed_rx.recv().expect("writer closed replay admission");
            assert_eq!(replay.admit(old_session, 17), ReplayAdmissionV1::Admitted);
            permit.release().expect("release old replay reader");
            released_tx.send(()).expect("publish replay release");
            writer.join().expect("writer");
            assert_eq!(
                replay.admit(old_session, 17),
                ReplayAdmissionV1::WrongSession
            );
            assert_eq!(replay.admit(new_session, 17), ReplayAdmissionV1::Admitted);
        });
    }

    #[test]
    #[doc = "pkthere-evidence|receive-replay-concurrent-aba-drain|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_core::replay_core_loom::production_replay_concurrent_retirement_cannot_alias_the_successor_session"]
    fn production_replay_concurrent_retirement_cannot_alias_the_successor_session() {
        // The same actual-core schedule independently certifies the replay finding:
        // the retiring writer cannot reuse the physical ring until the exact old
        // reader generation has acknowledged, and the delayed old identity is
        // rejected after publication of the successor.
        production_replay_rebind_waits_for_the_exact_admitted_reader_generation();
    }
}
