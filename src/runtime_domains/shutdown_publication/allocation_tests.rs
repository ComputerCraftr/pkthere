use super::{
    BoundWorkerTerminationPublicationV1, EmergencyFailureSource, FatalOwnerIdentityV1,
    OUTCOME_CLEANUP_CLAIMED, OUTCOME_EMPTY, OUTCOME_TERMINAL_READY, OutcomePublicationV1,
    OutcomeStore, PanicTerminalGuardV1, SHUTDOWN_RUNNING, ShutdownPublicationV1,
    ThreadOutcomePublicationV1, WorkerOutcomeRole, WorkerRunTerminalEvidenceV1,
    WorkerTerminalOutcomeV1, WorkerTerminationCleanupV1, WorkerTerminationTransactionV1,
};
use crate::allocation_test_support::count_allocations;
use crate::runtime_domains::shutdown_publication::outcome_store_seal::Sealed as OutcomeStoreSealed;
use crate::runtime_domains::shutdown_publication::worker_terminal_evidence_seal::Sealed as TerminalEvidenceSealed;
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[derive(Clone, Copy)]
#[must_use = "the rejected modeled terminal outcome must remain classified"]
enum RejectedOutcomeV1 {
    Completed,
    Unexpected,
    Emergency,
}

impl WorkerTerminalOutcomeV1 for RejectedOutcomeV1 {
    fn is_failure(self) -> bool {
        false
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

struct RejectingOutcomeStoreV1;

impl OutcomeStoreSealed for RejectingOutcomeStoreV1 {}

impl OutcomeStore<RejectedOutcomeV1> for RejectingOutcomeStoreV1 {
    fn install(
        &self,
        publication: OutcomePublicationV1<RejectedOutcomeV1>,
    ) -> Result<(), OutcomePublicationV1<RejectedOutcomeV1>> {
        Err(publication)
    }

    fn load(&self) -> Option<RejectedOutcomeV1> {
        None
    }
}

struct AcceptingOutcomeStoreV1(std::cell::Cell<Option<RejectedOutcomeV1>>);

impl OutcomeStoreSealed for AcceptingOutcomeStoreV1 {}

impl OutcomeStore<RejectedOutcomeV1> for AcceptingOutcomeStoreV1 {
    fn install(
        &self,
        publication: OutcomePublicationV1<RejectedOutcomeV1>,
    ) -> Result<(), OutcomePublicationV1<RejectedOutcomeV1>> {
        if self.0.get().is_some() {
            return Err(publication);
        }
        self.0.set(Some(publication.into_outcome()));
        Ok(())
    }

    fn load(&self) -> Option<RejectedOutcomeV1> {
        self.0.get()
    }
}

struct NoEmergencyV1;

impl EmergencyFailureSource for NoEmergencyV1 {
    fn load_acquire(&self) -> u64 {
        0
    }
}

#[must_use = "rejected modeled terminal evidence must be published or retained"]
struct RejectedEvidenceV1 {
    retained: Arc<()>,
}

impl TerminalEvidenceSealed for RejectedEvidenceV1 {}

impl WorkerRunTerminalEvidenceV1<RejectedOutcomeV1> for RejectedEvidenceV1 {
    fn outcome(&self) -> RejectedOutcomeV1 {
        RejectedOutcomeV1::Completed
    }

    fn into_cleanup(self) -> WorkerTerminationCleanupV1 {
        WorkerTerminationCleanupV1::retention_probe(self.retained)
    }
}

#[test]
#[doc = "pkthere-allocation-evidence|bound-worker-termination-publication-v1|drop"]
fn bound_worker_termination_abandonment_retains_evidence_without_allocation() {
    let retained = Arc::new(());
    let shutdown = ShutdownPublicationV1 {
        state: AtomicU64::new(SHUTDOWN_RUNNING),
        secondary_count: AtomicU64::new(0),
        first_cause: (),
        _outcome: std::marker::PhantomData::<fn(u8)>,
    };
    let slot = ThreadOutcomePublicationV1 {
        state: AtomicU8::new(OUTCOME_EMPTY),
        outcome: (),
        _outcome: std::marker::PhantomData::<fn(u8, WorkerOutcomeRole)>,
    };
    let bound: BoundWorkerTerminationPublicationV1<'_, '_, _, _, u8, _, _, _, Arc<()>> =
        BoundWorkerTerminationPublicationV1 {
            core: &shutdown,
            slot: &slot,
            emergency_source: (),
            evidence: Some(ManuallyDrop::new(Arc::clone(&retained))),
            fatal_owner: FatalOwnerIdentityV1(1),
            armed: true,
        };

    let ((), allocations) = count_allocations(|| drop(bound));
    assert_eq!(allocations, 0, "bound termination Drop allocated");
    assert_eq!(
        Arc::strong_count(&retained),
        2,
        "exact evidence was dropped"
    );
}

#[test]
fn rejected_worker_slot_never_publishes_a_global_cause_or_extracts_cleanup() {
    let retained = Arc::new(());
    let shutdown = ShutdownPublicationV1 {
        state: AtomicU64::new(SHUTDOWN_RUNNING),
        secondary_count: AtomicU64::new(0),
        first_cause: AcceptingOutcomeStoreV1(std::cell::Cell::new(None)),
        _outcome: std::marker::PhantomData::<fn(RejectedOutcomeV1)>,
    };
    let slot = ThreadOutcomePublicationV1 {
        state: AtomicU8::new(OUTCOME_EMPTY),
        outcome: RejectingOutcomeStoreV1,
        _outcome: std::marker::PhantomData::<fn(RejectedOutcomeV1, WorkerOutcomeRole)>,
    };
    let bound = BoundWorkerTerminationPublicationV1 {
        core: &shutdown,
        slot: &slot,
        emergency_source: NoEmergencyV1,
        evidence: Some(ManuallyDrop::new(RejectedEvidenceV1 {
            retained: Arc::clone(&retained),
        })),
        fatal_owner: FatalOwnerIdentityV1(1),
        armed: true,
    };

    assert!(bound.publish().is_err());
    assert_eq!(
        shutdown.raw_state(),
        SHUTDOWN_RUNNING,
        "a rejecting exact slot must not update process-global fatal state"
    );
    assert!(
        shutdown.first_cause.load().is_none(),
        "an accepting global store must remain untouched when the exact slot rejects"
    );
    assert_eq!(
        Arc::strong_count(&retained),
        2,
        "fallible publication extracted and dropped cleanup ownership",
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|panic-terminal-guard-v1|drop"]
fn panic_terminal_guard_publishes_fixed_state_without_allocation() {
    let state = AtomicU8::new(OUTCOME_CLEANUP_CLAIMED);
    let guard: PanicTerminalGuardV1<'_, AtomicU8> = PanicTerminalGuardV1 {
        state: &state,
        armed: true,
    };

    let ((), allocations) = count_allocations(|| drop(guard));
    assert_eq!(allocations, 0, "panic-terminal guard Drop allocated");
    assert_eq!(state.load(Ordering::Acquire), OUTCOME_TERMINAL_READY);
}

#[test]
#[doc = "pkthere-allocation-evidence|worker-termination-transaction-v1|drop"]
fn worker_termination_abandonment_retains_cleanup_without_allocation() {
    let retained = Arc::new(());
    let slot = ThreadOutcomePublicationV1 {
        state: AtomicU8::new(OUTCOME_CLEANUP_CLAIMED),
        outcome: (),
        _outcome: std::marker::PhantomData::<fn(u8, WorkerOutcomeRole)>,
    };
    let transaction: WorkerTerminationTransactionV1<'_, AtomicU8, (), u8> =
        WorkerTerminationTransactionV1 {
            core: &slot,
            fatal: None,
            cleanup: Some(ManuallyDrop::new(
                WorkerTerminationCleanupV1::retention_probe(Arc::clone(&retained)),
            )),
            armed: true,
        };

    let ((), allocations) = count_allocations(|| drop(transaction));
    assert_eq!(allocations, 0, "worker termination Drop allocated");
    assert_eq!(state_load(&slot.state), OUTCOME_TERMINAL_READY);
    assert_eq!(Arc::strong_count(&retained), 2, "exact cleanup was dropped");
}

fn state_load(state: &AtomicU8) -> u8 {
    state.load(Ordering::Acquire)
}
