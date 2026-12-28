use crate::authority::synchronization::{
    AuthorityMutex, ControlPlaneCellV1, ModeledAuthorityContextV1,
};
use crate::authority::{AuthorityId, AuthorityInstance, AuthorityTryLockError, tags};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use loom::sync::Arc;

const MODELED_AUTHORITY_MUTEX_STACK_BYTES: usize = 4 * 1024 * 1024;

fn spawn_mutex_actor<T: Send + 'static>(
    actor: impl FnOnce() -> T + Send + 'static,
) -> loom::thread::JoinHandle<T> {
    match loom::thread::Builder::new()
        .stack_size(MODELED_AUTHORITY_MUTEX_STACK_BYTES)
        .spawn(actor)
    {
        Ok(actor) => actor,
        Err(_) => {
            fatal_invariant_or_shutdown_static("modeled authority-mutex actor could not start")
        }
    }
}

pub(super) fn modeled_tracked_value_for_write<T>(
    value: &mut Option<std::mem::ManuallyDrop<loom::cell::MutPtr<T>>>,
) -> &mut T {
    let Some(value) = value.as_ref() else {
        fatal_invariant_or_shutdown_static(
            "control-plane cell guard lost its tracked value ownership",
        );
    };
    // SAFETY: callers retain the tracked pointer in a non-cloneable guard for
    // the complete unique CAS-ownership interval.
    let tracked: &loom::cell::MutPtr<T> = value;
    unsafe { tracked.deref() }
}

fn instance() -> AuthorityInstance {
    AuthorityInstance {
        id: AuthorityId::Maintenance,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 1,
    }
}

fn control_plane_instance() -> AuthorityInstance {
    AuthorityInstance {
        id: AuthorityId::SessionPoolTxV1,
        flow: 7,
        direction: 0,
        kind: 0,
        session: 1,
    }
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-contention|CONTROL-PLANE-OWNER-001|production-core|loom|authority::mutex_loom::production_control_plane_cell_owner_excludes_real_contender"]
fn production_control_plane_cell_owner_excludes_real_contender() {
    loom::model(|| {
        let cell = Arc::new(ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
            0,
            control_plane_instance(),
        ));
        let (held_tx, held_rx) = loom::sync::mpsc::channel();
        let (checked_tx, checked_rx) = loom::sync::mpsc::channel();
        let owner_cell = Arc::clone(&cell);
        let owner = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let mut guard = owner_cell
                .try_lock_modeled(&context)
                .expect("control owner claims the real CAS-backed cell");
            *guard = 19;
            held_tx.send(()).expect("announce held cell");
            checked_rx.recv().expect("contender checked cell");
            guard.terminal_release();
        });
        let contender = spawn_mutex_actor(move || {
            held_rx.recv().expect("owner announced cell");
            let context = ModeledAuthorityContextV1::new();
            assert!(matches!(
                cell.try_lock_modeled(&context),
                Err(AuthorityTryLockError::WouldBlock)
            ));
            assert!(context.is_empty());
            checked_tx.send(()).expect("release owner");
        });
        owner.join().expect("owner actor");
        contender.join().expect("contender actor");
    });
}

#[test]
#[should_panic(expected = "weakened owner release exposed its partial mutation to a contender")]
#[doc = "pkthere-evidence|control-plane-cell-owner-release-weakened|CONTROL-PLANE-OWNER-001|negative-control|loom|authority::mutex_loom::weakened_control_plane_cell_owner_releases_before_terminalization"]
fn weakened_control_plane_cell_owner_releases_before_terminalization() {
    loom::model(|| {
        let cell = Arc::new(ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
            0,
            control_plane_instance(),
        ));
        let (released_tx, released_rx) = loom::sync::mpsc::channel();
        let owner_cell = Arc::clone(&cell);
        let owner = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let mut guard = owner_cell
                .try_lock_modeled(&context)
                .expect("owner claims cell");
            *guard = 19;
            guard.weakened_release_abandoned_claim();
            released_tx.send(()).expect("announce weakened release");
        });
        let contender = spawn_mutex_actor(move || {
            released_rx.recv().expect("owner released cell");
            let context = ModeledAuthorityContextV1::new();
            let guard = cell.try_lock_modeled(&context).expect("contender admitted");
            assert_eq!(
                *guard, 0,
                "weakened owner release exposed its partial mutation to a contender"
            );
            guard.terminal_release();
        });
        owner.join().expect("owner actor");
        contender.join().expect("contender actor");
    });
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-publication|CONTROL-PLANE-OWNER-001|production-core|loom|authority::mutex_loom::production_control_plane_cell_release_publishes_mutation_to_successor"]
fn production_control_plane_cell_release_publishes_mutation_to_successor() {
    loom::model(|| {
        let cell = Arc::new(ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
            0,
            control_plane_instance(),
        ));
        let producer_cell = Arc::clone(&cell);
        let producer = loom::thread::spawn(move || {
            let context = ModeledAuthorityContextV1::new();
            let mut guard = producer_cell
                .try_lock_modeled(&context)
                .expect("producer claims cell");
            *guard = 23;
            guard.terminal_release();
        });
        producer.join().expect("producer actor");
        let context = ModeledAuthorityContextV1::new();
        let guard = cell
            .try_lock_modeled(&context)
            .expect("successor claims released cell");
        assert_eq!(*guard, 23);
        guard.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-unwind-poison-loom|CONTROL-PLANE-CELL-UNWIND-POISON-001|production-core|loom|authority::mutex_loom::production_control_plane_cell_unwind_poison_excludes_successor"]
fn production_control_plane_cell_unwind_poison_excludes_successor() {
    loom::model(|| {
        let cell = Arc::new(ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(
            0,
            control_plane_instance(),
        ));
        let panic_cell = Arc::clone(&cell);
        let panic_actor = loom::thread::spawn(move || {
            let context = ModeledAuthorityContextV1::new();
            let mut guard = panic_cell
                .try_lock_modeled(&context)
                .expect("panic actor claims cell");
            *guard = 23;
            guard.poison_for_modeled_unwind();
        });
        panic_actor.join().expect("modeled unwind terminal actor");
        let successor = ModeledAuthorityContextV1::new();
        assert!(matches!(
            cell.try_lock_modeled(&successor),
            Err(AuthorityTryLockError::Authority(
                super::AuthorityError::Poisoned(AuthorityId::SessionPoolTxV1)
            ))
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-armed-drop-loom|CONTROL-PLANE-CELL-UNWIND-POISON-001|production-core|loom|authority::mutex_loom::production_control_plane_cell_armed_drop_excludes_successor"]
fn production_control_plane_cell_armed_drop_excludes_successor() {
    loom::model(|| {
        let cell =
            ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(0, control_plane_instance());
        let owner_context = ModeledAuthorityContextV1::new();
        let mut guard = cell
            .try_lock_modeled(&owner_context)
            .expect("owner claims modeled cell");
        *guard = 31;
        drop(guard);
        let successor = ModeledAuthorityContextV1::new();
        assert!(matches!(
            cell.try_lock_modeled(&successor),
            Err(AuthorityTryLockError::Authority(
                super::AuthorityError::Poisoned(AuthorityId::SessionPoolTxV1)
            ))
        ));
    });
}

#[test]
#[should_panic(expected = "weakened Free transition exposed partially mutated cell")]
#[doc = "pkthere-evidence|control-plane-cell-abandonment-free-weakened|CONTROL-PLANE-CELL-UNWIND-POISON-001|negative-control|loom|authority::mutex_loom::weakened_control_plane_cell_abandonment_returns_partial_value_to_successor"]
fn weakened_control_plane_cell_abandonment_returns_partial_value_to_successor() {
    loom::model(|| {
        let cell =
            ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(0, control_plane_instance());
        let abandoned = ModeledAuthorityContextV1::new();
        let mut guard = cell
            .try_lock_modeled(&abandoned)
            .expect("weakened owner claims modeled cell");
        *guard = 37;
        guard.weakened_release_abandoned_claim();

        let successor = ModeledAuthorityContextV1::new();
        let guard = cell
            .try_lock_modeled(&successor)
            .expect("weakened Free transition admits successor");
        assert_eq!(
            *guard, 0,
            "weakened Free transition exposed partially mutated cell"
        );
        guard.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|control-plane-cell-reentrancy|CONTROL-PLANE-OWNER-001|production-core|loom|authority::mutex_loom::production_control_plane_cell_reentrancy_is_an_authority_violation"]
fn production_control_plane_cell_reentrancy_is_an_authority_violation() {
    loom::model(|| {
        let cell =
            ControlPlaneCellV1::<tags::SessionPoolTxV1, u64>::new(0, control_plane_instance());
        let context = ModeledAuthorityContextV1::new();
        let guard = cell
            .try_lock_modeled(&context)
            .expect("first claim succeeds");
        assert!(matches!(
            cell.try_lock_modeled(&context),
            Err(AuthorityTryLockError::Authority(
                super::AuthorityError::AcquisitionConflict {
                    held,
                    requested,
                    ..
                }
            )) if held == control_plane_instance() && requested == control_plane_instance()
        ));
        guard.terminal_release();
        assert!(context.is_empty());
    });
}

#[test]
#[doc = "pkthere-evidence|authority-mutex-contention|AUTHORITY-MUTEX-LOOM-001|production-core|loom|authority::mutex_loom::production_authority_mutex_owner_excludes_real_try_lock_contender"]
fn production_authority_mutex_owner_excludes_real_try_lock_contender() {
    loom::model(|| {
        let mutex = Arc::new(AuthorityMutex::<tags::Maintenance, u64>::new(0, instance()));
        let (held_tx, held_rx) = loom::sync::mpsc::channel();
        let (checked_tx, checked_rx) = loom::sync::mpsc::channel();
        let owner_mutex = Arc::clone(&mutex);
        let owner = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let guard = owner_mutex
                .lock_modeled(&context)
                .expect("modeled owner acquires real authority mutex");
            held_tx.send(()).expect("announce held mutex");
            checked_rx.recv().expect("contender checked mutex");
            guard.terminal_release();
        });
        let contender = spawn_mutex_actor(move || {
            held_rx.recv().expect("owner announced mutex");
            let context = ModeledAuthorityContextV1::new();
            assert!(matches!(
                mutex.try_lock_modeled(&context),
                Err(AuthorityTryLockError::WouldBlock)
            ));
            checked_tx.send(()).expect("release owner");
        });
        owner.join().expect("owner actor");
        contender.join().expect("contender actor");
    });
}

#[test]
#[doc = "pkthere-evidence|authority-mutex-blocking|AUTHORITY-MUTEX-LOOM-001|production-core|loom|authority::mutex_loom::production_authority_mutex_blocking_contender_acquires_after_release"]
fn production_authority_mutex_blocking_contender_acquires_after_release() {
    loom::model(|| {
        let mutex = Arc::new(AuthorityMutex::<tags::Maintenance, u64>::new(0, instance()));
        let owner_mutex = Arc::clone(&mutex);
        let owner = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let guard = owner_mutex
                .lock_modeled(&context)
                .expect("owner acquires mutex");
            loom::thread::yield_now();
            guard.terminal_release();
        });
        let contender = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let guard = mutex
                .lock_modeled(&context)
                .expect("permitted blocking contender acquires after release");
            assert_eq!(*guard, 0);
            guard.terminal_release();
            mutex
                .try_lock_modeled(&context)
                .expect("released mutex is immediately try-lockable")
                .terminal_release();
        });
        owner.join().expect("owner actor");
        contender.join().expect("contender actor");
    });
}

#[test]
#[doc = "pkthere-evidence|authority-mutex-reentrancy|AUTHORITY-MUTEX-LOOM-001|production-core|loom|authority::mutex_loom::modeled_authority_context_rejects_reentrancy_before_mutex_access"]
fn modeled_authority_context_rejects_reentrancy_before_mutex_access() {
    loom::model(|| {
        spawn_mutex_actor(|| {
            let mutex = AuthorityMutex::<tags::Maintenance, u64>::new(0, instance());
            let context = ModeledAuthorityContextV1::new();
            let guard = mutex
                .lock_modeled(&context)
                .expect("first modeled ownership uses the production wrapper");
            assert!(matches!(
                mutex.try_lock_modeled(&context),
                Err(AuthorityTryLockError::Authority(
                    super::AuthorityError::AcquisitionConflict {
                        held,
                        requested,
                        ..
                    }
                )) if held == instance() && requested == instance()
            ));
            guard.terminal_release();
            assert!(context.is_empty());
        })
        .join()
        .expect("reentrancy actor");
    });
}

#[test]
#[doc = "pkthere-evidence|authority-mutex-cancellation|AUTHORITY-MUTEX-LOOM-001|production-core|loom|authority::mutex_loom::production_authority_mutex_cancelled_contender_leaves_owner_intact"]
fn production_authority_mutex_cancelled_contender_leaves_owner_intact() {
    loom::model(|| {
        let mutex = Arc::new(AuthorityMutex::<tags::Maintenance, u64>::new(0, instance()));
        let owner_mutex = Arc::clone(&mutex);
        let owner = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            let mut guard = owner_mutex
                .lock_modeled(&context)
                .expect("owner acquires mutex");
            *guard = 17;
            loom::thread::yield_now();
            guard.terminal_release();
        });
        let contender = spawn_mutex_actor(move || {
            let context = ModeledAuthorityContextV1::new();
            match mutex.try_lock_modeled(&context) {
                Ok(guard) => guard.terminal_release(),
                Err(AuthorityTryLockError::WouldBlock) => {}
                Err(error) => panic!("unexpected contender result: {error:?}"),
            }
            assert!(context.is_empty());
        });
        owner.join().expect("owner actor");
        contender.join().expect("contender actor");
    });
}

#[test]
#[doc = "pkthere-evidence|authority-mutex-owner-abandonment|AUTHORITY-MUTEX-LOOM-001|production-core|loom|authority::mutex_loom::production_authority_mutex_owner_abandonment_retains_lock_and_excludes_successor"]
fn production_authority_mutex_owner_abandonment_retains_lock_and_excludes_successor() {
    loom::model(|| {
        let mutex = Arc::new(AuthorityMutex::<tags::Maintenance, u64>::new(0, instance()));
        let context = Arc::new(ModeledAuthorityContextV1::new());
        let actor_mutex = Arc::clone(&mutex);
        let actor_context = Arc::clone(&context);
        let actor = spawn_mutex_actor(move || {
            let mut guard = actor_mutex
                .lock_modeled(&actor_context)
                .expect("departing owner acquires the production mutex wrapper");
            *guard = 29;
        });
        actor.join().expect("owner exits with an armed guard");
        assert!(
            context.was_abandoned(),
            "armed destruction publishes fixed abandonment evidence"
        );
        spawn_mutex_actor(move || {
            let successor_context = ModeledAuthorityContextV1::new();
            assert!(matches!(
                mutex.try_lock_modeled(&successor_context),
                Err(AuthorityTryLockError::WouldBlock)
            ));
            assert!(successor_context.is_empty());
        })
        .join()
        .expect("abandoned-owner successor actor");
    });
}

#[test]
#[should_panic(expected = "weakened authority context released before the mutex guard")]
#[doc = "pkthere-evidence|authority-mutex-early-semantic-release-weakened|AUTHORITY-MUTEX-LOOM-001|negative-control|loom|authority::mutex_loom::weakened_authority_context_release_precedes_actual_mutex_guard"]
fn weakened_authority_context_release_precedes_actual_mutex_guard() {
    loom::model(|| {
        spawn_mutex_actor(|| {
            let mutex = AuthorityMutex::<tags::Maintenance, u64>::new(0, instance());
            let context = ModeledAuthorityContextV1::new();
            let guard = mutex
                .lock_modeled(&context)
                .expect("weakened owner acquires the exact production wrapper");
            context.release(instance());
            assert!(
                !context.is_empty(),
                "weakened authority context released before the mutex guard"
            );
            guard.terminal_release();
        })
        .join()
        .expect("weakened authority actor");
    });
}
