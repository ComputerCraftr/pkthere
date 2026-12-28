use super::{
    EmergencyFailureSource, FatalOwnerIdentityV1, OUTCOME_EMPTY, OutcomePublicationV1,
    OutcomeStore, SHUTDOWN_RUNNING, ShutdownPublicationV1, ThreadOutcomePublicationV1,
    WorkerOutcomeRole, WorkerRunTerminalEvidenceV1, WorkerStartedGenerationSourceV1,
    WorkerTerminalOutcomeV1, WorkerTerminationCleanupV1,
};
use crate::runtime_domains::shutdown_publication::outcome_store_seal::Sealed as OutcomeStoreSealedV1;
use crate::runtime_domains::shutdown_publication::worker_started_generation_seal::Sealed as StartedGenerationSealedV1;
use crate::runtime_domains::shutdown_publication::worker_terminal_evidence_seal::Sealed as TerminalEvidenceSealedV1;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static ABANDONED_CLEANUP_RELEASES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "modeled terminal outcome must be installed or explicitly classified"]
enum MiriOutcomeV1 {
    Completed,
    Failed,
    Unexpected,
    Emergency,
}

impl WorkerTerminalOutcomeV1 for MiriOutcomeV1 {
    fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::Unexpected | Self::Emergency)
    }

    fn completed() -> Self {
        Self::Completed
    }

    fn unexpected_exit() -> Self {
        Self::Unexpected
    }

    fn authority_emergency() -> Self {
        Self::Emergency
    }
}

struct MiriOutcomeStoreV1(Mutex<Option<MiriOutcomeV1>>);

impl OutcomeStoreSealedV1 for MiriOutcomeStoreV1 {}

impl OutcomeStore<MiriOutcomeV1> for MiriOutcomeStoreV1 {
    fn install(
        &self,
        publication: OutcomePublicationV1<MiriOutcomeV1>,
    ) -> Result<(), OutcomePublicationV1<MiriOutcomeV1>> {
        let outcome = publication.into_outcome();
        let Ok(mut stored) = self.0.lock() else {
            return Err(OutcomePublicationV1::new(outcome));
        };
        if stored.is_some() {
            return Err(OutcomePublicationV1::new(outcome));
        }
        *stored = Some(outcome);
        Ok(())
    }

    fn load(&self) -> Option<MiriOutcomeV1> {
        super::copied_outcome_from_lock(self.0.lock())
    }
}

#[must_use = "modeled emergency evidence must be consumed by terminal publication"]
struct MiriEmergencyV1;

impl EmergencyFailureSource for MiriEmergencyV1 {
    fn load_acquire(&self) -> u64 {
        0
    }
}

#[must_use = "modeled worker terminal evidence must publish its exact cleanup"]
struct MiriEvidenceV1 {
    outcome: MiriOutcomeV1,
    cleanup: WorkerTerminationCleanupV1,
}

impl TerminalEvidenceSealedV1 for MiriEvidenceV1 {}

impl WorkerRunTerminalEvidenceV1<MiriOutcomeV1> for MiriEvidenceV1 {
    fn outcome(&self) -> MiriOutcomeV1 {
        self.outcome
    }

    fn into_cleanup(self) -> WorkerTerminationCleanupV1 {
        self.cleanup
    }
}

type MiriShutdownV1 = ShutdownPublicationV1<AtomicU64, MiriOutcomeStoreV1, MiriOutcomeV1>;
type MiriWorkerOutcomeV1 =
    ThreadOutcomePublicationV1<AtomicU8, MiriOutcomeStoreV1, MiriOutcomeV1, WorkerOutcomeRole>;

struct MiriStartedGenerationV1<'owner> {
    shutdown: &'owner MiriShutdownV1,
    outcome: &'owner MiriWorkerOutcomeV1,
}

impl StartedGenerationSealedV1 for MiriStartedGenerationV1<'_> {}

impl<'owner>
    WorkerStartedGenerationSourceV1<
        'owner,
        'owner,
        AtomicU64,
        MiriOutcomeStoreV1,
        MiriOutcomeV1,
        AtomicU8,
        MiriOutcomeStoreV1,
        MiriEmergencyV1,
    > for MiriStartedGenerationV1<'owner>
{
    fn publication_core(&self) -> &'owner MiriShutdownV1 {
        self.shutdown
    }

    fn outcome_slot(&self) -> &'owner MiriWorkerOutcomeV1 {
        self.outcome
    }

    fn emergency_source(&self) -> MiriEmergencyV1 {
        MiriEmergencyV1
    }

    fn fatal_owner(&self) -> FatalOwnerIdentityV1 {
        FatalOwnerIdentityV1(4)
    }
}

fn owners() -> (MiriShutdownV1, MiriWorkerOutcomeV1) {
    (
        ShutdownPublicationV1::new(
            AtomicU64::new(SHUTDOWN_RUNNING),
            AtomicU64::new(0),
            MiriOutcomeStoreV1(Mutex::new(None)),
        ),
        ThreadOutcomePublicationV1::new_worker(
            AtomicU8::new(OUTCOME_EMPTY),
            MiriOutcomeStoreV1(Mutex::new(None)),
        ),
    )
}

#[test]
#[doc = "pkthere-miri|Bound worker termination retains its exact body evidence on abandonment|pkthere|--bin|pkthere|runtime_domains::shutdown_publication::miri_owner_tests::bound_publication_abandonment_retains_exact_evidence"]
fn bound_publication_abandonment_retains_exact_evidence() {
    let (shutdown, outcome) = owners();
    ABANDONED_CLEANUP_RELEASES.store(0, Ordering::Relaxed);
    let bound = MiriStartedGenerationV1 {
        shutdown: &shutdown,
        outcome: &outcome,
    }
    .bind_worker_termination(MiriEvidenceV1 {
        outcome: MiriOutcomeV1::Failed,
        cleanup: WorkerTerminationCleanupV1::miri_retention_probe(&ABANDONED_CLEANUP_RELEASES),
    });

    drop(bound);

    assert_eq!(ABANDONED_CLEANUP_RELEASES.load(Ordering::Relaxed), 0);
    assert!(outcome.load_terminal().is_none());
}

#[test]
#[doc = "pkthere-miri|Worker termination normal completion releases its exact cleanup before terminal publication|pkthere|--bin|pkthere|runtime_domains::shutdown_publication::miri_owner_tests::normal_completion_releases_exact_cleanup_before_terminal_publication"]
fn normal_completion_releases_exact_cleanup_before_terminal_publication() {
    let (shutdown, outcome) = owners();
    assert!(shutdown.request_graceful());
    let retained = Arc::new(());
    let transaction = match (MiriStartedGenerationV1 {
        shutdown: &shutdown,
        outcome: &outcome,
    })
    .bind_worker_termination(MiriEvidenceV1 {
        outcome: MiriOutcomeV1::Completed,
        cleanup: WorkerTerminationCleanupV1::retention_probe(Arc::clone(&retained)),
    })
    .publish()
    {
        Ok(transaction) => transaction,
        Err(error) => panic!("could not bind exact cleanup transaction: {error:?}"),
    };
    assert_eq!(Arc::strong_count(&retained), 2);

    assert!(transaction.complete());

    assert_eq!(Arc::strong_count(&retained), 1);
    assert_eq!(outcome.load_terminal(), Some(MiriOutcomeV1::Completed));
    assert_eq!(
        outcome.state.load(Ordering::Acquire),
        super::OUTCOME_TERMINAL_READY
    );
}
