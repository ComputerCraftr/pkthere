use super::{AuthorityId, AuthorityInstance, AuthorityMutex, tags};
use crate::authority::runtime_wait::MAX_AUDITED_THREADS;
use crate::authority::runtime_wait::MutexAuditState;
use crate::authority::runtime_wait::RuntimeWaitSnapshot;
use crate::authority::runtime_wait::begin_mutex_wait;
use crate::authority::runtime_wait::finalize_current_thread;
use crate::authority::runtime_wait::finish_mutex_wait;
use crate::authority::runtime_wait::mark_mutex_acquired;
use crate::authority::runtime_wait::mark_mutex_released;
use crate::authority::runtime_wait::runtime_wait_cycles;
use crate::test_timing::RUNTIME_READINESS_WAIT;
use std::sync::{Arc, mpsc};
use std::time::Instant;

#[test]
fn blocking_mutex_attempt_is_visible_before_native_acquisition_completes() {
    let instance = AuthorityInstance {
        id: AuthorityId::Diagnostic,
        flow: 41,
        direction: 0,
        kind: 0,
        session: 7,
    };
    let mutex = Arc::new(AuthorityMutex::<tags::Diagnostic, _>::new((), instance));
    let (holder_ready_tx, holder_ready_rx) = mpsc::sync_channel(0);
    let (release_holder_tx, release_holder_rx) = mpsc::sync_channel(0);
    let holder_mutex = Arc::clone(&mutex);
    let holder = std::thread::spawn(move || {
        let guard = holder_mutex.lock().expect("holder authority");
        holder_ready_tx.send(()).expect("publish holder ownership");
        release_holder_rx.recv().expect("release holder");
        guard.terminal_release();
        finalize_current_thread();
    });
    holder_ready_rx.recv().expect("holder acquired mutex");
    let waiter_mutex = Arc::clone(&mutex);
    let waiter = std::thread::spawn(move || {
        waiter_mutex
            .lock()
            .expect("waiter eventually acquires")
            .terminal_release();
        finalize_current_thread();
    });

    let observed = wait_for_resource(instance);
    assert_eq!(
        observed.wait_kind,
        super::runtime_wait::RuntimeWaitKind::Mutex
    );
    assert_ne!(observed.thread, 0);
    assert_ne!(observed.owner_or_producer, 0);
    assert_ne!(observed.thread, observed.owner_or_producer);

    release_holder_tx
        .send(())
        .expect("release holder authority");
    holder.join().expect("join holder");
    waiter.join().expect("join waiter");
    assert!(
        super::runtime_wait_snapshots()
            .into_iter()
            .all(|wait| wait.resource != instance),
        "completed acquisition retained a ghost wait edge"
    );
}

#[test]
fn runtime_wait_graph_negative_control_detects_an_exact_mutex_cycle() {
    let first_state = MutexAuditState::new();
    let second_state = MutexAuditState::new();
    let first = instance(900);
    let second = instance(901);
    std::thread::scope(|scope| {
        let start_wait = Arc::new(std::sync::Barrier::new(3));
        let release = Arc::new(std::sync::Barrier::new(3));
        let (ready_tx, ready_rx) = mpsc::sync_channel(2);
        let first_start = Arc::clone(&start_wait);
        let first_release = Arc::clone(&release);
        let first_ready = ready_tx.clone();
        let first_owner_state = &first_state;
        let first_wait_state = &second_state;
        scope.spawn(move || {
            mark_mutex_acquired(first_owner_state, first);
            first_start.wait();
            begin_mutex_wait(first_wait_state, second, line!());
            first_ready.send(()).expect("publish first synthetic wait");
            first_release.wait();
            finish_mutex_wait();
            mark_mutex_released(first_owner_state, first);
            finalize_current_thread();
        });
        let second_start = Arc::clone(&start_wait);
        let second_release = Arc::clone(&release);
        let second_owner_state = &second_state;
        let second_wait_state = &first_state;
        scope.spawn(move || {
            mark_mutex_acquired(second_owner_state, second);
            second_start.wait();
            begin_mutex_wait(second_wait_state, first, line!());
            ready_tx.send(()).expect("publish second synthetic wait");
            second_release.wait();
            finish_mutex_wait();
            mark_mutex_released(second_owner_state, second);
            finalize_current_thread();
        });
        start_wait.wait();
        ready_rx.recv().expect("first synthetic wait visible");
        ready_rx.recv().expect("second synthetic wait visible");
        let cycles = runtime_wait_cycles();
        assert_eq!(cycles.len(), 1, "expected one exact wait cycle: {cycles:?}");
        assert_eq!(
            cycles[0].len(),
            4,
            "cycle must contain threads and resources"
        );
        release.wait();
    });
    let snapshots = super::runtime_wait_snapshots();
    let mut remaining = Vec::new();
    for wait in snapshots {
        if wait.resource == first || wait.resource == second {
            remaining.push(wait);
        }
    }
    let remaining_count = remaining.len();
    assert_eq!(
        remaining_count, 0,
        "synthetic cycle retained exact wait edges: {remaining:?}"
    );
}

#[test]
fn completed_threads_release_runtime_wait_registration_capacity() {
    for _ in 0..=MAX_AUDITED_THREADS {
        assert!(
            std::thread::spawn(|| {
                let initialized = super::runtime_wait::initialize_current_thread();
                super::runtime_wait::finalize_current_thread();
                initialized
            })
            .join()
            .expect("join short-lived audited thread"),
            "a completed thread permanently consumed runtime wait capacity"
        );
    }
}

fn instance(flow: u64) -> AuthorityInstance {
    AuthorityInstance {
        id: AuthorityId::Diagnostic,
        flow,
        direction: 0,
        kind: 0,
        session: 0,
    }
}

fn wait_for_resource(resource: AuthorityInstance) -> RuntimeWaitSnapshot {
    let deadline = Instant::now() + RUNTIME_READINESS_WAIT;
    loop {
        if let Some(wait) = super::runtime_wait_snapshots()
            .into_iter()
            .find(|wait| wait.resource == resource)
        {
            return wait;
        }
        assert!(Instant::now() < deadline, "wait edge was never published");
        std::thread::yield_now();
    }
}
