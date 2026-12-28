use super::{
    ALL_WORKERS_READY, AllWorkersReadyV1, ControlPlaneBootstrapTokenV1, ControlPlaneReadyV1,
    RUNTIME_FAILED, RUNTIME_SERVING, ReadyWorkerToken, ReadyWorkerV1, RuntimeConstructedV1,
    RuntimeReadinessError, WorkerAuditIdentity, WorkerBootstrapTokenV1,
};
use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReturnedWorkerResourcesV1;
use crate::atomic_core::AtomicU8Authority;
use crate::authority::AuditDirection;
use crate::runtime_support::{
    PanicTerminalGuardV1, RuntimeFailure, ShutdownControllerV1, ThreadOutcome, ThreadRole,
    ThreadTerminalEvidenceV1, WorkerCleanup,
};
use crate::test_timing::RUNTIME_READINESS_WAIT;
use crate::worker_support::test_support::TestInitializedWorkerResources;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

fn identity(worker: usize, direction: AuditDirection) -> WorkerAuditIdentity {
    WorkerAuditIdentity { worker, direction }
}

fn initialized(identity: WorkerAuditIdentity) -> TestInitializedWorkerResources {
    TestInitializedWorkerResources::new(identity)
}

fn constructed() -> RuntimeConstructedV1 {
    RuntimeConstructedV1::new(1, Instant::now() + RUNTIME_READINESS_WAIT).expect("readiness")
}

#[test]
fn failed_bootstrap_is_published_before_its_readiness_is_invalidated() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let identity = identity(0, AuditDirection::ClientToUpstream);
    let token = startup
        .take_worker(identity)
        .expect("exact bootstrap owner");
    let shutdown = ShutdownControllerV1::new(3).expect("shutdown");
    let mut resources = ReturnedWorkerResourcesV1::none();
    resources.retain_failed_startup(Some(token));
    assert_ne!(readiness.core.lifecycle.load_acquire(), RUNTIME_FAILED);
    let execution = PanicTerminalGuardV1::new(&shutdown, 1, ThreadRole::ClientWorker).begin();
    let terminal = ThreadTerminalEvidenceV1 {
        outcome: ThreadOutcome::Failed(RuntimeFailure::fatal_static(
            "exact worker startup failure",
        )),
        cleanup: WorkerCleanup::none(),
        execution,
        returned_resources: resources,
    };
    let resources = terminal.complete_for_supervisor();
    assert!(
        matches!(shutdown.primary_fatal_outcome(), Some(ThreadOutcome::Failed(failure)) if failure.message.as_str() == "exact worker startup failure")
    );
    assert_eq!(readiness.core.lifecycle.load_acquire(), RUNTIME_FAILED);
    resources.retire_on_supervisor();
}

fn activate_control_plane(
    startup: &mut RuntimeConstructedV1,
    shutdown: &ShutdownControllerV1,
) -> super::ControlPlaneReadyV1 {
    startup
        .take_control_plane()
        .expect("control-plane token")
        .activate(shutdown)
        .expect("control-plane readiness")
}

#[test]
fn constructed_spawned_ready_and_serving_are_consuming_phases() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token: WorkerBootstrapTokenV1 = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    thread::scope(|scope| {
        let client_shutdown = Arc::clone(&shutdown);
        let client_thread = scope.spawn(move || {
            client_token
                .activate(initialized(client), &client_shutdown)
                .map_err(|(error, _)| error)
        });
        let upstream_shutdown = Arc::clone(&shutdown);
        let upstream_thread = scope.spawn(move || {
            upstream_token
                .activate(initialized(upstream), &upstream_shutdown)
                .map_err(|(error, _)| error)
        });
        let all_ready = startup
            .workers_spawned()
            .expect("workers spawned")
            .wait(&shutdown)
            .expect("workers ready");
        assert_eq!(readiness.core.lifecycle_state(), ALL_WORKERS_READY);
        let serving = all_ready.serve(&shutdown).expect("runtime serving");
        assert_eq!(readiness.core.lifecycle_state(), RUNTIME_SERVING);
        assert_eq!(serving.expected_workers(), 2);
        let client_ready = client_thread
            .join()
            .expect("client join")
            .expect("client ready");
        let upstream_ready = upstream_thread
            .join()
            .expect("upstream join")
            .expect("upstream ready");
        drop((
            client_ready.into_resources(),
            upstream_ready.into_resources(),
            serving,
        ));
        control_plane.finish();
    });
}

#[test]
fn missing_worker_cannot_enter_the_spawned_phase() {
    let mut startup = constructed();
    let client = identity(0, AuditDirection::ClientToUpstream);
    let _client = startup.take_worker(client).expect("client token");
    assert!(matches!(
        startup.workers_spawned(),
        Err(RuntimeReadinessError::MissingWorker(WorkerAuditIdentity {
            worker: 0,
            direction: AuditDirection::UpstreamToClient,
        }))
    ));
}

#[test]
fn missing_control_plane_cannot_enter_the_spawned_phase() {
    let mut startup = constructed();
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let _client = startup.take_worker(client).expect("client token");
    let _upstream = startup.take_worker(upstream).expect("upstream token");
    assert!(matches!(
        startup.workers_spawned(),
        Err(RuntimeReadinessError::MissingControlPlane)
    ));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-readiness-workerbootstraptoken-drop|drop"]
fn abandoned_worker_bootstrap_is_terminal_without_drop_cleanup() {
    let mut startup = constructed();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token: WorkerBootstrapTokenV1 = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let ((), allocations) = count_allocations(|| drop(client_token));
    assert_eq!(allocations, 0, "worker bootstrap Drop allocated");
    assert!(matches!(
        spawned.wait(&shutdown),
        Err(RuntimeReadinessError::InvalidLifecycle)
    ));
    drop((upstream_token, control_plane));
}

#[test]
fn startup_timeout_is_distinct_from_an_unspawned_worker() {
    let mut startup = RuntimeConstructedV1::new(1, Instant::now()).expect("readiness");
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let _client_ready = client_token
        .activate(initialized(client), &shutdown)
        .map_err(|(error, _)| error)
        .expect("client ready");
    assert!(matches!(
        spawned.wait(&shutdown),
        Err(RuntimeReadinessError::StartupTimeout(WorkerAuditIdentity {
            worker: 0,
            direction: AuditDirection::UpstreamToClient,
        }))
    ));
    drop((upstream_token, control_plane));
}

#[test]
fn duplicate_and_wrong_identity_publication_are_rejected() {
    let mut startup = constructed();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let _spawned = startup.workers_spawned().expect("workers spawned");
    let wrong_identity = client_token.activate(initialized(upstream), &shutdown);
    let error = match wrong_identity {
        Ok(_) => panic!("wrong resource identity must fail"),
        Err((error, _)) => error,
    };
    assert!(format!("{error:?}").contains("identity mismatch"));
    drop((upstream_token, control_plane));

    let mut duplicate = constructed();
    let duplicate_control_plane = activate_control_plane(&mut duplicate, &shutdown);
    let duplicate_client = duplicate.take_worker(client).expect("client token");
    let duplicate_upstream = duplicate.take_worker(upstream).expect("upstream token");
    let readiness = Arc::clone(
        duplicate_client
            .readiness
            .as_ref()
            .expect("worker bootstrap owns readiness"),
    );
    let _spawned = duplicate.workers_spawned().expect("workers spawned");
    readiness
        .core
        .publish_worker_ready(0, client)
        .expect("first direct core publication");
    assert!(matches!(
        readiness.core.publish_worker_ready(0, client),
        Err(RuntimeReadinessError::DuplicateReady(_))
    ));
    drop((
        duplicate_client,
        duplicate_upstream,
        duplicate_control_plane,
    ));
}

#[test]
fn shutdown_during_startup_fails_the_lifecycle() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = startup
        .take_worker(identity(0, AuditDirection::ClientToUpstream))
        .expect("client token");
    let upstream = startup
        .take_worker(identity(0, AuditDirection::UpstreamToClient))
        .expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    shutdown.request_graceful();
    assert!(matches!(
        spawned.wait(&shutdown),
        Err(RuntimeReadinessError::ShutdownDuringStartup)
    ));
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    drop((client, upstream, control_plane));
}

#[test]
fn ready_worker_loss_prevents_serving() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let client_ready = client_token
        .activate(initialized(client), &shutdown)
        .map_err(|(error, _)| error)
        .expect("client ready");
    let upstream_ready = upstream_token
        .activate(initialized(upstream), &shutdown)
        .map_err(|(error, _)| error)
        .expect("upstream ready");
    let all_ready = spawned.wait(&shutdown).expect("workers ready");
    drop(client_ready);
    assert!(matches!(
        all_ready.serve(&shutdown),
        Err(RuntimeReadinessError::InvalidLifecycle)
    ));
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    drop((upstream_ready, control_plane));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-readiness-readyworkertoken-drop|drop"]
fn abandoned_ready_worker_retains_arbitrary_resources_without_drop_cleanup() {
    let mut startup = constructed();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let _spawned = startup.workers_spawned().expect("workers spawned");
    let drops = Arc::new(AtomicUsize::new(0));
    let ready = client_token
        .activate(
            TestInitializedWorkerResources::with_drop_counter(client, Arc::clone(&drops)),
            &shutdown,
        )
        .map_err(|(error, _)| error)
        .expect("client ready");
    let ReadyWorkerV1 {
        _lifetime: ready,
        resources: _retained_resources,
    } = ready;
    let ready: ReadyWorkerToken = ready;

    let ((), allocations) = count_allocations(|| drop(ready));
    assert_eq!(allocations, 0, "readiness abandonment must not allocate");
    assert_eq!(
        drops.load(Ordering::Relaxed),
        0,
        "armed readiness abandonment must not run arbitrary resource destructors"
    );
    drop((upstream_token, control_plane));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-readiness-controlplanebootstraptoken-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-readiness-controlplaneready-drop|drop"]
fn control_plane_readiness_abandonment_allocates_nothing_and_fails_closed() {
    let mut bootstrap_startup = constructed();
    let bootstrap_readiness = Arc::clone(&bootstrap_startup.readiness);
    let bootstrap: ControlPlaneBootstrapTokenV1 = bootstrap_startup
        .take_control_plane()
        .expect("control-plane bootstrap");
    let ((), bootstrap_allocations) = count_allocations(|| drop(bootstrap));
    assert_eq!(bootstrap_allocations, 0, "control bootstrap Drop allocated");
    assert_eq!(
        bootstrap_readiness.core.lifecycle_state(),
        RUNTIME_FAILED,
        "control bootstrap abandonment did not fail the readiness core"
    );

    let mut ready_startup = constructed();
    let ready_readiness = Arc::clone(&ready_startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let ready: ControlPlaneReadyV1 = activate_control_plane(&mut ready_startup, &shutdown);
    let ((), ready_allocations) = count_allocations(|| drop(ready));
    assert_eq!(ready_allocations, 0, "control ready Drop allocated");
    assert_eq!(
        ready_readiness.core.lifecycle_state(),
        RUNTIME_FAILED,
        "control readiness abandonment did not fail the readiness core"
    );
}

#[test]
fn control_plane_prestart_cancellation_publishes_explicit_failure() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let bootstrap = startup
        .take_control_plane()
        .expect("control-plane bootstrap");

    bootstrap.cancel_before_start();

    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-runtime-support-readiness-allworkersready-drop|drop"]
fn all_workers_ready_abandonment_allocates_nothing_and_excludes_serving() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let client_ready = client_token
        .activate(initialized(client), &shutdown)
        .map_err(|(error, _)| error)
        .expect("client ready");
    let upstream_ready = upstream_token
        .activate(initialized(upstream), &shutdown)
        .map_err(|(error, _)| error)
        .expect("upstream ready");
    let all_ready: AllWorkersReadyV1 = spawned.wait(&shutdown).expect("all workers ready");
    let ((), allocations) = count_allocations(|| drop(all_ready));
    assert_eq!(allocations, 0, "all-workers-ready Drop allocated");
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    drop((client_ready, upstream_ready, control_plane));
}

#[test]
fn activation_unwind_retains_resources_and_publishes_fixed_failure() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown controller");
    let client = identity(0, AuditDirection::ClientToUpstream);
    let client_token = startup.take_worker(client).expect("client token");
    let drops = Arc::new(AtomicUsize::new(0));
    let resources =
        TestInitializedWorkerResources::panicking_readiness_identity(client, Arc::clone(&drops));

    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(client_token.activate(resources, &shutdown));
    }));
    assert!(
        unwind.is_err(),
        "activation panic must reach the thread boundary"
    );
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    assert_eq!(
        drops.load(Ordering::Relaxed),
        0,
        "activation unwind must retain arbitrary resources"
    );
}

#[test]
#[doc = "pkthere-miri|Runtime readiness activation retains resources on unwind and its consuming normal terminal releases the exact worker resource once"]
fn normal_ready_worker_extraction_releases_resources_exactly_once() {
    let mut startup = constructed();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let drops = Arc::new(AtomicUsize::new(0));
    let ready = client_token
        .activate(
            TestInitializedWorkerResources::with_drop_counter(client, Arc::clone(&drops)),
            &shutdown,
        )
        .map_err(|(error, _)| error)
        .expect("client ready");
    let upstream_ready = upstream_token
        .activate(initialized(upstream), &shutdown)
        .map_err(|(error, _)| error)
        .expect("upstream ready");

    let resources = ready.into_resources();
    let upstream_resources = upstream_ready.into_resources();
    assert_eq!(drops.load(Ordering::Relaxed), 0);
    drop(resources);
    drop(upstream_resources);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    control_plane.finish();
    drop(spawned);
}

#[test]
fn abandoning_all_workers_ready_before_serving_fails_startup() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let client_ready = client_token
        .activate(initialized(client), &shutdown)
        .map_err(|(error, _)| error)
        .expect("client ready");
    let upstream_ready = upstream_token
        .activate(initialized(upstream), &shutdown)
        .map_err(|(error, _)| error)
        .expect("upstream ready");
    let all_ready = spawned.wait(&shutdown).expect("workers ready");
    drop(all_ready);
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    drop((client_ready, upstream_ready, control_plane));
}

#[test]
fn shutdown_after_all_workers_ready_prevents_serving() {
    let mut startup = constructed();
    let readiness = Arc::clone(&startup.readiness);
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    let control_plane = activate_control_plane(&mut startup, &shutdown);
    let client = identity(0, AuditDirection::ClientToUpstream);
    let upstream = identity(0, AuditDirection::UpstreamToClient);
    let client_token = startup.take_worker(client).expect("client token");
    let upstream_token = startup.take_worker(upstream).expect("upstream token");
    let spawned = startup.workers_spawned().expect("workers spawned");
    let client_ready = client_token
        .activate(initialized(client), &shutdown)
        .map_err(|(error, _)| error)
        .expect("client ready");
    let upstream_ready = upstream_token
        .activate(initialized(upstream), &shutdown)
        .map_err(|(error, _)| error)
        .expect("upstream ready");
    let all_ready = spawned.wait(&shutdown).expect("workers ready");
    shutdown.request_graceful();
    assert!(matches!(
        all_ready.serve(&shutdown),
        Err(RuntimeReadinessError::ShutdownDuringStartup)
    ));
    assert_eq!(readiness.core.lifecycle_state(), RUNTIME_FAILED);
    drop((client_ready, upstream_ready, control_plane));
}
