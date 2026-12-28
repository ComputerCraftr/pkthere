use super::{
    EmergencyFailureSource, FatalOwnerIdentityV1, OutcomePublicationV1, OutcomeStore,
    SHUTDOWN_FATAL_PUBLISHED, SHUTDOWN_KIND_MASK, SHUTDOWN_RUNNING, SHUTDOWN_VALUE_SHIFT,
    ShutdownPublicationV1, ThreadOutcomePublicationV1, WorkerOutcomeRole,
    WorkerStartedGenerationSourceV1, WorkerTerminalOutcomeV1, WorkerTerminationCleanupV1,
};
use crate::atomic_core::{
    AtomicBoolAuthority, AtomicU8Authority, AtomicU64Authority, AtomicU64Value, LoomAtomicBool,
};
use crate::runtime_domains::shutdown_publication::BoundWorkerTerminationPublicationV1;
use crate::runtime_domains::shutdown_publication::ModeledWorkerRunTerminalEvidenceV1;
use crate::runtime_domains::shutdown_publication::fatal_cause_seal::Sealed as FatalCauseSealed;
use crate::runtime_domains::shutdown_publication::outcome_store_seal::Sealed as OutcomeStoreSealed;
use crate::runtime_domains::shutdown_publication::worker_started_generation_seal::Sealed as WorkerStartedGenerationSealed;
#[cfg(unix)]
use crate::runtime_support::signals::ObservedShutdownSignalV1;
use loom::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;
use std::mem::ManuallyDrop;

const WORKER_OWNER: u64 = 3_u64 << SHUTDOWN_VALUE_SHIFT;
// Loom's generator-backed threads default to a 4 KiB stack. The generic
// resource-owning termination transaction is intentionally deeper than that;
// this is scheduler capacity, not a production protocol bound.
const LOOM_TERMINATION_STACK_BYTES: usize = 64 * 1024;

struct ModeledFatalCause(u8);

impl FatalCauseSealed for ModeledFatalCause {}

impl super::FatalCausalEvidenceV1<u8> for ModeledFatalCause {
    fn into_terminal_outcome(self) -> u8 {
        self.0
    }
}

impl WorkerTerminalOutcomeV1 for u8 {
    fn is_failure(self) -> bool {
        self != 0
    }

    fn completed() -> Self {
        0
    }

    fn unexpected_exit() -> Self {
        52
    }

    fn authority_emergency() -> Self {
        51
    }
}

#[cfg(all(test, loom))]
fn spawn_termination_actor<T: Send + 'static>(
    actor: impl FnOnce() -> T + Send + 'static,
) -> thread::JoinHandle<T> {
    thread::Builder::new()
        .stack_size(LOOM_TERMINATION_STACK_BYTES)
        .spawn(actor)
        .expect("termination actor thread")
}

struct LoomU8(AtomicU8);

impl AtomicU8Authority for LoomU8 {
    fn load_acquire(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u8) {
        self.0.store(value, Ordering::Release);
    }

    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

struct LoomU64(AtomicU64);

impl AtomicU64Authority for LoomU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicU64Value for LoomU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }
}

struct LoomEmergency(AtomicU64);

impl EmergencyFailureSource for LoomEmergency {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

struct LoomOutcomeStore(Mutex<Option<u8>>);

impl OutcomeStoreSealed for LoomOutcomeStore {}

impl OutcomeStore<u8> for LoomOutcomeStore {
    fn install(
        &self,
        publication: OutcomePublicationV1<u8>,
    ) -> Result<(), OutcomePublicationV1<u8>> {
        let outcome = publication.into_outcome();
        let mut stored = self
            .0
            .lock()
            .map_err(|_| OutcomePublicationV1::new(outcome))?;
        if stored.is_some() {
            return Err(OutcomePublicationV1::new(outcome));
        }
        *stored = Some(outcome);
        Ok(())
    }

    fn load(&self) -> Option<u8> {
        super::copied_outcome_from_lock(self.0.lock())
    }
}

struct RejectingLoomOutcomeStore;

impl OutcomeStoreSealed for RejectingLoomOutcomeStore {}

impl OutcomeStore<u8> for RejectingLoomOutcomeStore {
    fn install(
        &self,
        publication: OutcomePublicationV1<u8>,
    ) -> Result<(), OutcomePublicationV1<u8>> {
        Err(publication)
    }

    fn load(&self) -> Option<u8> {
        None
    }
}

type LoomShutdown = ShutdownPublicationV1<LoomU64, LoomOutcomeStore, u8>;
type LoomWorkerOutcome =
    ThreadOutcomePublicationV1<LoomU8, LoomOutcomeStore, u8, WorkerOutcomeRole>;

#[must_use]
struct LoomStartedWorkerV1<'state, Emergency> {
    shutdown: &'state LoomShutdown,
    outcome: &'state LoomWorkerOutcome,
    emergency: Emergency,
    fatal_owner: FatalOwnerIdentityV1,
}

impl<Emergency> WorkerStartedGenerationSealed for LoomStartedWorkerV1<'_, Emergency> {}

impl<'state, Emergency: Copy>
    WorkerStartedGenerationSourceV1<
        'state,
        'state,
        LoomU64,
        LoomOutcomeStore,
        u8,
        LoomU8,
        LoomOutcomeStore,
        Emergency,
    > for LoomStartedWorkerV1<'state, Emergency>
{
    fn publication_core(&self) -> &'state LoomShutdown {
        self.shutdown
    }

    fn outcome_slot(&self) -> &'state LoomWorkerOutcome {
        self.outcome
    }

    fn emergency_source(&self) -> Emergency {
        self.emergency
    }

    fn fatal_owner(&self) -> FatalOwnerIdentityV1 {
        self.fatal_owner
    }
}

fn started_worker<'state, Emergency>(
    shutdown: &'state LoomShutdown,
    outcome: &'state LoomWorkerOutcome,
    emergency: Emergency,
) -> LoomStartedWorkerV1<'state, Emergency> {
    LoomStartedWorkerV1 {
        shutdown,
        outcome,
        emergency,
        fatal_owner: FatalOwnerIdentityV1(WORKER_OWNER),
    }
}

fn shutdown() -> LoomShutdown {
    ShutdownPublicationV1::new(
        LoomU64(AtomicU64::new(SHUTDOWN_RUNNING)),
        LoomU64(AtomicU64::new(0)),
        LoomOutcomeStore(Mutex::new(None)),
    )
}

fn worker_outcome() -> LoomWorkerOutcome {
    ThreadOutcomePublicationV1::new_worker(
        LoomU8(AtomicU8::new(0)),
        LoomOutcomeStore(Mutex::new(None)),
    )
}

fn model_rejecting_worker_slot(weakened_global_first: bool) {
    loom::model(move || {
        let shutdown = shutdown();
        let slot = ThreadOutcomePublicationV1::new_worker(
            LoomU8(AtomicU8::new(0)),
            RejectingLoomOutcomeStore,
        );
        let bound = BoundWorkerTerminationPublicationV1 {
            core: &shutdown,
            slot: &slot,
            emergency_source: LoomEmergency(AtomicU64::new(0)),
            evidence: Some(ManuallyDrop::new(ModeledWorkerRunTerminalEvidenceV1::new(
                7,
                WorkerTerminationCleanupV1::none(),
            ))),
            fatal_owner: FatalOwnerIdentityV1(WORKER_OWNER),
            armed: true,
        };

        let result = if weakened_global_first {
            bound.publish_global_first_for_negative_control()
        } else {
            bound.publish()
        };
        assert!(result.is_err());
        assert_eq!(
            shutdown.raw_state(),
            SHUTDOWN_RUNNING,
            "rejecting worker slot poisoned accepting global fatal publication"
        );
        assert_eq!(shutdown.first_cause(), None);
        assert!(slot.load().is_none());
    });
}

#[test]
#[doc = "pkthere-evidence|worker-slot-before-global-fatal|WORKER-RESOURCE-RETURN-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::rejecting_worker_slot_cannot_poison_accepting_global_fatal_publication"]
fn rejecting_worker_slot_cannot_poison_accepting_global_fatal_publication() {
    model_rejecting_worker_slot(false);
}

#[test]
#[should_panic(expected = "rejecting worker slot poisoned accepting global fatal publication")]
#[doc = "pkthere-evidence|worker-slot-before-global-fatal-weakened|WORKER-RESOURCE-RETURN-001|negative-control|loom|runtime_domains::shutdown_publication::loom_tests::weakened_global_first_worker_publication_poisoned_shutdown_before_slot_acceptance"]
fn weakened_global_first_worker_publication_poisoned_shutdown_before_slot_acceptance() {
    model_rejecting_worker_slot(true);
}

#[cfg(unix)]
#[test]
#[doc = "pkthere-evidence|signal-shutdown-fatal-precedence|SHUTDOWN-PUBLICATION-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::received_signal_cannot_replace_concurrent_fatal_cause"]
fn received_signal_cannot_replace_concurrent_fatal_cause() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let signal_core = Arc::clone(&shutdown);
        let signal = thread::spawn(move || {
            signal_core.request_signal(ObservedShutdownSignalV1::observed_for_model(libc::SIGTERM))
        });
        let fatal_core = Arc::clone(&shutdown);
        let fatal = thread::spawn(move || {
            fatal_core
                .supervisor_fatal_publisher()
                .publish(ModeledFatalCause(61))
        });
        signal.join().unwrap();
        let publication = fatal.join().unwrap();
        assert!(publication.primary_won);
        assert!(!publication.secondary_recorded);
        let final_state = shutdown.begin_supervision().unwrap().complete();
        assert_eq!(final_state & SHUTDOWN_KIND_MASK, SHUTDOWN_FATAL_PUBLISHED);
        assert_eq!(shutdown.first_cause(), Some(61));
        assert_eq!(shutdown.fatal_owner_value(), Some(2));
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-cause-publication|SHUTDOWN-PUBLICATION-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_shutdown_core_never_exposes_fatal_without_its_cause"]
fn production_shutdown_core_never_exposes_fatal_without_its_cause() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let writer_shutdown = Arc::clone(&shutdown);
        let writer = thread::spawn(move || {
            writer_shutdown
                .runtime_fatal_publisher()
                .publish(ModeledFatalCause(41))
        });
        let reader_shutdown = Arc::clone(&shutdown);
        let reader = thread::spawn(move || {
            if reader_shutdown.fatal_owner_value().is_some() {
                assert_eq!(reader_shutdown.first_cause(), Some(41));
            }
        });
        let publication = writer.join().expect("writer");
        reader.join().expect("reader");
        assert!(publication.primary_won);
        assert!(!publication.secondary_recorded);
        assert_eq!(shutdown.first_cause(), Some(41));
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-primary-election|SHUTDOWN-PUBLICATION-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_shutdown_core_gives_simultaneous_workers_one_primary_owner"]
fn production_shutdown_core_gives_simultaneous_workers_one_primary_owner() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let left_shutdown = Arc::clone(&shutdown);
        let left = thread::spawn(move || {
            left_shutdown
                .modeled_fatal_publisher::<3>()
                .publish(ModeledFatalCause(11))
        });
        let right_shutdown = Arc::clone(&shutdown);
        let right = thread::spawn(move || {
            right_shutdown
                .modeled_fatal_publisher::<4>()
                .publish(ModeledFatalCause(22))
        });
        let left = left.join().expect("left");
        let right = right.join().expect("right");
        assert_ne!(left.primary_won, right.primary_won);
        assert!(left.secondary_recorded ^ right.secondary_recorded);
        assert_eq!(shutdown.secondary_failure_count(), 1);
        match shutdown.first_cause() {
            Some(11) => assert_eq!(shutdown.fatal_owner_value(), Some(3)),
            Some(22) => assert_eq!(shutdown.fatal_owner_value(), Some(4)),
            other => panic!("unexpected first cause: {other:?}"),
        }
    });
}

#[test]
#[should_panic(expected = "weakened shutdown publication exposed fatal state before cause")]
#[doc = "pkthere-evidence|shutdown-cause-split-weakened|SHUTDOWN-PUBLICATION-001|negative-control|loom|runtime_domains::shutdown_publication::loom_tests::weakened_shutdown_state_before_cause_exposes_unsealed_fatal"]
fn weakened_shutdown_state_before_cause_exposes_unsealed_fatal() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let writer_shutdown = Arc::clone(&shutdown);
        let writer = thread::spawn(move || {
            let encoded = (3_u64 << SHUTDOWN_VALUE_SHIFT) | SHUTDOWN_FATAL_PUBLISHED;
            writer_shutdown
                .state
                .compare_acqrel(SHUTDOWN_RUNNING, encoded)
                .expect("weakened fatal state election");
            thread::yield_now();
            assert!(
                writer_shutdown
                    .first_cause
                    .install(OutcomePublicationV1::new(41))
                    .is_ok(),
                "weakened cause publication"
            );
        });
        let reader_shutdown = Arc::clone(&shutdown);
        let reader = thread::spawn(move || {
            if reader_shutdown.fatal_owner_value().is_some() {
                assert_eq!(
                    reader_shutdown.first_cause(),
                    Some(41),
                    "weakened shutdown publication exposed fatal state before cause"
                );
            }
        });
        writer.join().unwrap();
        reader.join().unwrap();
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-cleanup-terminal|SUPERVISOR-CLEANUP-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_shutdown_core_requires_cleanup_before_terminal_publication"]
fn production_shutdown_core_requires_cleanup_before_terminal_publication() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let outcome = Arc::new(worker_outcome());
        let cleanup_complete = Arc::new(LoomAtomicBool::new(false));
        let writer_shutdown = Arc::clone(&shutdown);
        let writer_outcome = Arc::clone(&outcome);
        let writer_cleanup = Arc::clone(&cleanup_complete);
        let writer = spawn_termination_actor(move || {
            let transaction = started_worker(
                &writer_shutdown,
                &writer_outcome,
                &LoomEmergency(AtomicU64::new(0)),
            )
            .bind_worker_termination(ModeledWorkerRunTerminalEvidenceV1::new(
                41,
                WorkerTerminationCleanupV1::recording(writer_cleanup),
            ))
            .publish()
            .expect("worker termination transaction");
            assert!(transaction.complete());
        });
        let reader_outcome = Arc::clone(&outcome);
        let reader_cleanup = Arc::clone(&cleanup_complete);
        let reader = thread::spawn(move || {
            if reader_outcome.load_terminal().is_some() {
                assert!(reader_cleanup.load_acquire());
            }
        });
        writer.join().expect("writer");
        reader.join().expect("reader");
        assert_eq!(outcome.load_terminal(), Some(41));
        assert!(cleanup_complete.load_acquire());
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-cleanup-owner|SUPERVISOR-CLEANUP-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_shutdown_core_has_one_cleanup_owner"]
fn production_shutdown_core_has_one_cleanup_owner() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let outcome = Arc::new(worker_outcome());
        let cleanup_owners = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for selected in [17_u8, 27_u8] {
            let worker_shutdown = Arc::clone(&shutdown);
            let worker_outcome = Arc::clone(&outcome);
            let worker_owners = Arc::clone(&cleanup_owners);
            workers.push(spawn_termination_actor(move || {
                match started_worker(
                    &worker_shutdown,
                    &worker_outcome,
                    &LoomEmergency(AtomicU64::new(0)),
                )
                .bind_worker_termination(ModeledWorkerRunTerminalEvidenceV1::new(
                    selected,
                    WorkerTerminationCleanupV1::none(),
                ))
                .publish()
                {
                    Ok(transaction) => {
                        worker_owners.fetch_add(1, Ordering::AcqRel);
                        assert!(transaction.complete());
                        true
                    }
                    Err(_) => false,
                }
            }));
        }
        let first = workers.remove(0).join().expect("first cleanup claimant");
        let second = workers.remove(0).join().expect("second cleanup claimant");
        assert_eq!(cleanup_owners.load(Ordering::Acquire), 1);
        assert_ne!(first, second);
        assert!(matches!(outcome.load_terminal(), Some(17 | 27)));
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-completion-final-state|SUPERVISOR-CLEANUP-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_shutdown_core_reloads_fatal_after_supervisor_completion"]
fn production_shutdown_core_reloads_fatal_after_supervisor_completion() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        assert!(shutdown.request_graceful());
        let completion = shutdown
            .begin_supervision()
            .expect("graceful shutdown completion transaction");
        let writer_shutdown = Arc::clone(&shutdown);
        let publication = thread::spawn(move || {
            writer_shutdown
                .supervisor_fatal_publisher()
                .publish(ModeledFatalCause(61))
        })
        .join()
        .expect("supervisor fatal publisher");
        let final_state = completion.complete();
        assert!(publication.primary_won);
        assert_eq!(final_state & SHUTDOWN_KIND_MASK, SHUTDOWN_FATAL_PUBLISHED);
        assert_eq!(shutdown.first_cause(), Some(61));
        assert_eq!(shutdown.fatal_owner_value(), Some(2));
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-cleanup-panic-secondary|SHUTDOWN-PUBLICATION-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_worker_cleanup_abandonment_publishes_terminal_state"]
fn production_worker_cleanup_abandonment_publishes_terminal_state() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let outcome = Arc::new(worker_outcome());
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_outcome = Arc::clone(&outcome);
        spawn_termination_actor(move || {
            let transaction = started_worker(
                &worker_shutdown,
                &worker_outcome,
                &LoomEmergency(AtomicU64::new(0)),
            )
            .bind_worker_termination(ModeledWorkerRunTerminalEvidenceV1::new(
                71,
                WorkerTerminationCleanupV1::none(),
            ))
            .publish()
            .expect("worker termination transaction");
            drop(transaction);
        })
        .join()
        .expect("cleanup abandonment actor");
        assert!(outcome.load_terminal().is_some());
        let secondary = shutdown
            .supervisor_fatal_publisher()
            .publish(ModeledFatalCause(74));
        assert!(!secondary.primary_won);
        assert!(secondary.secondary_recorded);
        assert_eq!(shutdown.first_cause(), Some(71));
        assert_eq!(shutdown.secondary_failure_count(), 1);
        assert_eq!(outcome.load_terminal(), Some(71));
    });
}

#[test]
#[doc = "pkthere-evidence|shutdown-cleanup-abandonment-retains-owner|SUPERVISOR-CLEANUP-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_worker_cleanup_abandonment_retains_the_physical_cleanup_owner"]
fn production_worker_cleanup_abandonment_retains_the_physical_cleanup_owner() {
    loom::model(|| {
        let shutdown = Arc::new(shutdown());
        let outcome = Arc::new(worker_outcome());
        let physical_cleanup_owner = std::sync::Arc::new(());
        let retained_owner_count = std::sync::Arc::strong_count(&physical_cleanup_owner) + 1;
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_outcome = Arc::clone(&outcome);
        let worker_cleanup_owner = std::sync::Arc::clone(&physical_cleanup_owner);
        spawn_termination_actor(move || {
            let transaction = started_worker(
                &worker_shutdown,
                &worker_outcome,
                &LoomEmergency(AtomicU64::new(0)),
            )
            .bind_worker_termination(ModeledWorkerRunTerminalEvidenceV1::new(
                71,
                WorkerTerminationCleanupV1::retention_probe(worker_cleanup_owner),
            ))
            .publish()
            .expect("worker termination transaction");
            drop(transaction);
        })
        .join()
        .expect("cleanup-retention abandonment actor");
        assert_eq!(
            std::sync::Arc::strong_count(&physical_cleanup_owner),
            retained_owner_count,
            "armed production Drop must retain the exact physical cleanup owner"
        );
        assert_eq!(outcome.load_terminal(), Some(71));
    });
}

#[test]
#[should_panic(expected = "weakened worker cleanup Drop released its physical owner")]
#[doc = "pkthere-evidence|shutdown-cleanup-abandonment-retention-weakened|SUPERVISOR-CLEANUP-001|negative-control|loom|runtime_domains::shutdown_publication::loom_tests::weakened_worker_cleanup_drop_releases_its_physical_owner"]
fn weakened_worker_cleanup_drop_releases_its_physical_owner() {
    struct WeakenedCleanupTransactionV1 {
        _cleanup: WorkerTerminationCleanupV1,
    }

    loom::model(|| {
        let physical_cleanup_owner = std::sync::Arc::new(());
        let weakened = WeakenedCleanupTransactionV1 {
            _cleanup: WorkerTerminationCleanupV1::retention_probe(std::sync::Arc::clone(
                &physical_cleanup_owner,
            )),
        };
        let retained_owner_count = std::sync::Arc::strong_count(&physical_cleanup_owner);
        drop(weakened);
        assert_eq!(
            std::sync::Arc::strong_count(&physical_cleanup_owner),
            retained_owner_count,
            "weakened worker cleanup Drop released its physical owner"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|worker-termination-emergency-precedence|SUPERVISOR-CLEANUP-001|production-core|loom|runtime_domains::shutdown_publication::loom_tests::production_worker_termination_preserves_pre_return_emergency_cause"]
fn production_worker_termination_preserves_pre_return_emergency_cause() {
    loom::model(|| {
        const EMERGENCY_CODE: u64 = 0x51;
        const EMERGENCY_OUTCOME: u8 = 51;
        let shutdown = Arc::new(shutdown());
        let outcome = Arc::new(worker_outcome());
        let emergency = Arc::new(LoomEmergency(AtomicU64::new(0)));
        let returned = Arc::new(LoomAtomicBool::new(false));
        let writer_emergency = Arc::clone(&emergency);
        let writer_returned = Arc::clone(&returned);
        let writer = thread::spawn(move || {
            writer_emergency.0.store(EMERGENCY_CODE, Ordering::Release);
            writer_returned.store_release(true);
        });
        let reader_shutdown = Arc::clone(&shutdown);
        let reader_outcome = Arc::clone(&outcome);
        let reader_emergency = Arc::clone(&emergency);
        let reader_returned = Arc::clone(&returned);
        let reader = spawn_termination_actor(move || {
            while !reader_returned.load_acquire() {
                thread::yield_now();
            }
            let publication =
                started_worker(&reader_shutdown, &reader_outcome, reader_emergency.as_ref())
                    .bind_worker_termination(ModeledWorkerRunTerminalEvidenceV1::new(
                        0,
                        WorkerTerminationCleanupV1::none(),
                    ))
                    .publish()
                    .expect("worker terminal publication");
            assert!(publication.fatal().is_some_and(|fatal| fatal.primary_won));
            assert!(publication.complete());
        });
        writer.join().expect("emergency publisher");
        reader.join().expect("worker return classifier");
        assert_eq!(outcome.load_terminal(), Some(EMERGENCY_OUTCOME));
        assert_eq!(shutdown.first_cause(), Some(EMERGENCY_OUTCOME));
    });
}

#[test]
#[should_panic(expected = "weakened split terminal publication exposed unfinished cleanup")]
#[doc = "pkthere-evidence|shutdown-terminal-split-weakened|SUPERVISOR-CLEANUP-001|negative-control|loom|runtime_domains::shutdown_publication::loom_tests::weakened_raw_outcome_publication_can_precede_its_cleanup"]
fn weakened_raw_outcome_publication_can_precede_its_cleanup() {
    loom::model(|| {
        let terminal = Arc::new(AtomicU8::new(0));
        let cleanup = Arc::new(LoomAtomicBool::new(false));
        let writer_terminal = Arc::clone(&terminal);
        let writer_cleanup = Arc::clone(&cleanup);
        let writer = thread::spawn(move || {
            // Exact weakened behavior removed from production: the caller can
            // publish its raw outcome before the independently supplied
            // cleanup result has completed.
            writer_terminal.store(1, Ordering::Release);
            thread::yield_now();
            writer_cleanup.store_release(true);
        });
        let reader = thread::spawn(move || {
            if terminal.load(Ordering::Acquire) == 1 && !cleanup.load_acquire() {
                panic!("weakened split terminal publication exposed unfinished cleanup");
            }
        });
        writer.join().expect("weakened writer");
        reader.join().expect("weakened reader");
    });
}
