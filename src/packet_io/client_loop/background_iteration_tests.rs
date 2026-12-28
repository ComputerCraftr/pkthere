//! Shared ingress/control driver around the actual complete worker iteration.
//! Scheduling time is controlled; packet, publication and finality evidence is
//! produced only by the normal runtime operations.
use super::background_driver::BackgroundDriverV1;
use super::startup::ClientStartupResourcesV1;
use super::test_support::retained_test_execution_context;
use super::{ClientLoopState, LoopAction, sync_custody_mut, sync_schedule_mut};
#[cfg(not(loom))]
use crate::allocation_test_support::count_allocations;
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::MonotonicClockV1;
use crate::authority::{
    AuditDirection, WorkerAuditIdentity, WorkerAuditInvariant, WorkerAuditRegistry,
    audit_failed_for_test, first_audit_violation_code_for_test, record_worker_ready,
};
use crate::control_plane::{
    PublicationFixtureV1, deferred_upstream_control_lanes_v1, recovery_payload_lanes_v1,
    reply_payload_lanes_v1, rx_control_lanes_v1, stale_association_transition_lanes_v1,
    sync_payload_lanes_from_workspace_v1, tx_pool_control_lanes_v1, tx_rollover_lanes_v1,
};
#[cfg(not(loom))]
use crate::deferred_observability::{DiagnosticLevelV1, DiagnosticReasonV1, publish_worker_reason};
use crate::deferred_observability::{DiagnosticRuntimeV1, install_worker_diagnostics_v1};
use crate::net::packet_transaction::dispatch::SyncCustodyBootstrapV1;
use crate::net::packet_transaction::pacing::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
use crate::net::packet_transaction::{
    ClientWorkerResourcesV1, CompleteClientWorkerV1, IcmpPacketStageV1,
};
use crate::runtime_support::{
    ShutdownControllerV1, ThreadOutcome, terminalize_client_worker_stats_for_test,
};
use crate::stats::Stats;
use crate::worker_support::with_forced_realtime_poll_failure;
use std::mem::ManuallyDrop;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn iteration(worker: &mut CompleteClientWorkerV1<'_>) {
    #[cfg(not(loom))]
    let (result, allocations) = count_allocations(|| worker.run_iteration());
    #[cfg(loom)]
    let result = worker.run_iteration();
    assert!(matches!(result, Ok(LoopAction::Continue)));
    #[cfg(not(loom))]
    assert_eq!(allocations, 0, "actual background iteration allocated");
    let state = &worker.resources.as_deref().unwrap().state;
    assert!(state.active_serving.is_none());
    assert!(state.sync_terminal.is_none());
}

fn pending(worker: &CompleteClientWorkerV1<'_>) -> bool {
    super::sync_payload_ref(&worker.resources.as_deref().unwrap().state.sync_payload)
        .has_pending_payload()
}

fn pending_matches(worker: &CompleteClientWorkerV1<'_>, expected: &[u8]) -> bool {
    super::sync_payload_ref(&worker.resources.as_deref().unwrap().state.sync_payload)
        .pending_matches_bytes_for_test(expected)
}

#[cfg(not(loom))]
fn retain_topology_until_first_preparation_probe(
    flow: Arc<crate::flow_state::FlowRuntimeStateV1>,
    closed: std::sync::mpsc::Sender<()>,
    unavailable: std::sync::Arc<std::sync::atomic::AtomicBool>,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let mut transaction = flow.reserve_client_flow();
    let topology = transaction
        .reserve_topology()
        .expect("actual topology writer closes admission");
    closed.send(()).expect("report closed topology");
    while !unavailable.load(std::sync::atomic::Ordering::Acquire) {
        std::thread::yield_now();
    }
    topology
        .return_unapplied()
        .expect("return exact topology writer");
    transaction
        .cancel_unpublished()
        .expect("terminalize exact flow transaction");
    released.store(true, std::sync::atomic::Ordering::Release);
}

#[cfg(loom)]
fn retain_topology_until_first_preparation_probe(
    flow: Arc<crate::flow_state::FlowRuntimeStateV1>,
    closed: loom::sync::mpsc::Sender<()>,
    unavailable: loom::sync::Arc<loom::sync::atomic::AtomicBool>,
    released: loom::sync::Arc<loom::sync::atomic::AtomicBool>,
) {
    let mut transaction = flow.reserve_client_flow();
    let topology = transaction
        .reserve_topology()
        .expect("actual topology writer closes admission");
    closed.send(()).expect("report closed topology");
    while !unavailable.load(std::sync::atomic::Ordering::Acquire) {
        loom::thread::yield_now();
    }
    topology
        .return_unapplied()
        .expect("return exact topology writer");
    transaction
        .cancel_unpublished()
        .expect("terminalize exact flow transaction");
    released.store(true, std::sync::atomic::Ordering::Release);
}

fn prepared_background_liveness(
    exclude_prepared_background: bool,
    force_topology_race: bool,
    verify_failed_prestage_background: bool,
    suppress_failed_prestage_background: bool,
    failure_injection: FailureInjectionV1,
) -> bool {
    let mut diagnostics = DiagnosticRuntimeV1::bootstrap(1).unwrap();
    let mut diagnostic_consumer = diagnostics.take_consumer().unwrap();
    let installed = install_worker_diagnostics_v1(diagnostics.take_worker(0).unwrap()).unwrap();
    let mut runtime = PublicationFixtureV1::synchronized();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ready = runtime.activate_client(client.local_addr().unwrap());
    runtime.prepare_synchronized_background();
    let sequences_before = runtime.remaining_active_sequences();
    let destination = runtime.listener_address();
    let participant = runtime.take_client_worker();
    let anchor = runtime.upstream_anchor();
    let flow = Arc::clone(runtime.flow());
    let cfg = runtime.configuration();
    let wake = runtime.control_wake();
    let mut sync = sync_payload_lanes_from_workspace_v1(
        RuntimeWorkspaceCapacityV1::for_test(1),
        Duration::from_millis(cfg.buffered_datagram_freshness_ms),
        std::slice::from_ref(&flow),
    )
    .unwrap();
    let reset = sync.take_control_plane().unwrap();
    let driver = BackgroundDriverV1::new(client, destination, reset);
    let mut controls = tx_pool_control_lanes_v1(1, wake).unwrap();
    let mut deferred = deferred_upstream_control_lanes_v1(1, wake).unwrap();
    let mut recovery = recovery_payload_lanes_v1(1, wake).unwrap();
    let mut replies = reply_payload_lanes_v1(1, wake).unwrap();
    let mut stale = stale_association_transition_lanes_v1(1, wake).unwrap();
    let mut rollovers = tx_rollover_lanes_v1(1, wake).unwrap();
    let mut rx = rx_control_lanes_v1(1, wake).unwrap();
    let stats = Stats::new(usize::MAX, false).unwrap();
    let mut recorder = stats.try_recorder(usize::MAX).unwrap();
    let stop = ShutdownControllerV1::new(2).expect("bounded test stop core and worker outcome");
    let origin = Instant::now() + Duration::from_secs(1);
    let mut context =
        retained_test_execution_context(origin, cfg, &flow, &mut recorder, &anchor, &stop);
    context.client_flow_transitions = Some(ready);
    context.stale_association_transitions = Some(stale.take_worker(0).unwrap());
    context.deferred_upstream_control = Some(deferred.take_worker(0).unwrap());
    context.tx_rollover = Some(rollovers.take_worker(0).unwrap());
    context.rx_control = Some(rx.take_worker(0).unwrap());
    context.sync_payload = Some(sync.take_worker(0).unwrap());
    context.tx_pool_control = Some(
        controls
            .take_worker(0)
            .unwrap()
            .bind_flow_owner(Arc::clone(&flow)),
    );
    context.recovery_payload = Some(recovery.take_client_worker(0).unwrap());
    context.reply_payload = Some(replies.take_worker(0).unwrap());
    context.sync_custody_storage = Some(SyncCustodyBootstrapV1::for_test());
    let control_endpoint = controls.take_control_plane().unwrap();
    let deferred_control = deferred.take_control_plane().unwrap();
    let recovery_control = recovery.take_control_plane().unwrap();
    let reply_control = replies.take_control_plane().unwrap();
    let stale_control = stale.take_control_plane().unwrap();
    let rollover_control = rollovers.take_control_plane().unwrap();
    let mut state = ClientLoopState::new(
        &mut context,
        ClientStartupResourcesV1::from_acknowledged_participant_for_test(participant),
    )
    .unwrap();
    let period = Duration::from_nanos(1_000_000_000 / u64::from(cfg.icmp_sync_pps));
    *sync_schedule_mut(&mut state.sync_payload) = Some(
        IcmpRealtimeScheduleV1::new(
            cfg.icmp_sync_pps,
            0,
            1,
            // Actual operation samples may precede the controlled scheduling
            // instant. A nonzero epoch keeps that truthful mapping in range.
            UtcPhaseAnchorV1::modeled(1_000_000_000_000, origin),
            origin,
        )
        .unwrap(),
    );
    state
        .clock
        .advance_for_model(origin + period - Duration::from_micros(250));
    let mut worker = CompleteClientWorkerV1 {
        resources: Some(ManuallyDrop::new(ClientWorkerResourcesV1 {
            context,
            state,
        })),
    };
    #[cfg(loom)]
    let (closed_tx, closed_rx) = loom::sync::mpsc::channel();
    #[cfg(not(loom))]
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    #[cfg(loom)]
    let unavailable = loom::sync::Arc::new(loom::sync::atomic::AtomicBool::new(false));
    #[cfg(not(loom))]
    let unavailable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(loom)]
    let released = loom::sync::Arc::new(loom::sync::atomic::AtomicBool::new(false));
    #[cfg(not(loom))]
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if force_topology_race {
        sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
            .timing_wait()
            .expect("assigned slot has timing capture")
            .bind_topology_unavailable_rendezvous_for_test(unavailable.clone(), released.clone());
        if suppress_failed_prestage_background {
            sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
                .idle_mut()
                .suppress_failed_prestage_background_for_test();
        }
    }
    let topology_writer = force_topology_race.then(|| {
        let flow = Arc::clone(&flow);
        let unavailable = unavailable.clone();
        let released = released.clone();
        #[cfg(loom)]
        let writer = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                retain_topology_until_first_preparation_probe(
                    flow,
                    closed_tx,
                    unavailable,
                    released,
                );
            })
            .unwrap();
        #[cfg(not(loom))]
        let writer = std::thread::spawn(move || {
            retain_topology_until_first_preparation_probe(flow, closed_tx, unavailable, released);
        });
        writer
    });
    if force_topology_race {
        closed_rx.recv().expect("topology writer closed admission");
    }
    let registry = WorkerAuditRegistry::new(1).unwrap();
    let identity = WorkerAuditIdentity {
        worker: 0,
        direction: AuditDirection::ClientToUpstream,
    };
    let audit = registry.register(0, identity).unwrap().begin().unwrap();
    record_worker_ready(identity);
    #[cfg(not(loom))]
    publish_worker_reason(
        DiagnosticLevelV1::Error,
        DiagnosticReasonV1::SyncBuffer,
        [0xc1e4_0001, 0, 0, 0],
    )
    .discard_observational();
    iteration(&mut worker);
    let prepared_in_racing_iteration =
        sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
            .prepared_mut()
            .is_some();
    let mut failed_prestage_background_serviced = !verify_failed_prestage_background;
    if !prepared_in_racing_iteration && force_topology_race {
        if verify_failed_prestage_background {
            driver.send(b"failed-prestage-ingress");
            iteration(&mut worker);
            let yielded_without_reentering_the_slot =
                sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
                    .prepared_mut()
                    .is_none();
            for _ in 0..4 {
                if pending_matches(&worker, b"failed-prestage-ingress") {
                    break;
                }
                iteration(&mut worker);
            }
            failed_prestage_background_serviced = yielded_without_reentering_the_slot
                && pending_matches(&worker, b"failed-prestage-ingress");
        }
        for _ in 0..2 {
            if sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
                .prepared_mut()
                .is_some()
            {
                break;
            }
            iteration(&mut worker);
        }
    }
    assert!(
        sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
            .prepared_mut()
            .is_some(),
        "production loop did not prepare its own slot for fixture cleanup"
    );
    driver.send(b"pre-reset");
    for _ in 0..4 {
        iteration(&mut worker);
        if pending_matches(&worker, b"pre-reset") {
            break;
        }
    }
    let ingress_before_reset = pending_matches(&worker, b"pre-reset");
    worker
        .resources
        .as_deref_mut()
        .unwrap()
        .state
        .exclude_prepared_background_for_test = exclude_prepared_background;
    driver.reset();
    iteration(&mut worker);
    let reset_serviced = !pending(&worker);
    driver.send(b"post-reset");
    for _ in 0..4 {
        iteration(&mut worker);
        if pending_matches(&worker, b"post-reset") {
            break;
        }
    }
    let ingress_after_reset = pending_matches(&worker, b"post-reset");
    assert!(
        sync_custody_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
            .prepared_mut()
            .is_some(),
        "background work replaced the retained slot owner"
    );
    assert_eq!(
        runtime.remaining_active_sequences(),
        sequences_before - 1,
        "actual preparation reserved exactly once across background iterations"
    );
    let scheduler_failure_propagated;
    if failure_injection != FailureInjectionV1::None {
        assert!(
            pending_matches(&worker, b"post-reset"),
            "fatal scheduler poll must preserve the pending packet until explicit shutdown finality"
        );
        super::sync_slot::cancel_retained_for_transition(
            &mut worker.resources.as_deref_mut().unwrap().state,
        )
        .expect("scheduler-failure fixture cancels its retained preparation normally");
        match failure_injection {
            FailureInjectionV1::SchedulePoll => {}
            FailureInjectionV1::ReceiveStage => {
                worker
                    .resources
                    .as_deref_mut()
                    .unwrap()
                    .state
                    .forced_packet_stage_failure = Some(IcmpPacketStageV1::Receive);
            }
            FailureInjectionV1::TopologyRead => {
                worker
                    .resources
                    .as_deref_mut()
                    .unwrap()
                    .state
                    .force_sync_topology_read_failure = true;
            }
            FailureInjectionV1::None => unreachable!("failure branch requires an injection"),
        }
        if failure_injection == FailureInjectionV1::TopologyRead {
            let resources = worker.resources.as_deref_mut().unwrap();
            let mut prestage_ready = false;
            for _ in 0..4_096 {
                let now = resources.state.clock.sample();
                let schedule = sync_schedule_mut(&mut resources.state.sync_payload)
                    .as_mut()
                    .expect("normal cancellation returned the next exact schedule");
                if schedule
                    .slot_ready_for_prestage(now)
                    .expect("topology fault fixture retained its next slot")
                {
                    prestage_ready = true;
                    break;
                }
                let wait = schedule
                    .wait_before_guard(now)
                    .expect("topology fault fixture retained its wait authority")
                    .max(Duration::from_micros(1));
                resources.state.clock.advance_for_model(now + wait);
            }
            assert!(
                prestage_ready,
                "topology fault fixture did not reach its actual preparation interval"
            );
        } else {
            worker
                .resources
                .as_deref_mut()
                .unwrap()
                .state
                .clock
                .advance_for_model(origin + period);
        }
        if failure_injection == FailureInjectionV1::SchedulePoll {
            let schedule =
                sync_schedule_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload)
                    .take()
                    .expect("normal cancellation returned the exact schedule");
            *sync_schedule_mut(&mut worker.resources.as_deref_mut().unwrap().state.sync_payload) =
                Some(with_forced_realtime_poll_failure(schedule));
        }
        #[cfg(not(loom))]
        let allocations = {
            let (terminal, serving_allocations) = count_allocations(|| {
                super::startup::terminalize_initialized_client_for_test(worker)
            });
            let ((), terminal_allocations) = count_allocations(|| {
                terminalize_client_worker_stats_for_test(
                    &stop,
                    audit,
                    terminal.seal_stats(recorder),
                );
            });
            serving_allocations + terminal_allocations
        };
        #[cfg(loom)]
        {
            let terminal = super::startup::terminalize_initialized_client_for_test(worker);
            terminalize_client_worker_stats_for_test(&stop, audit, terminal.seal_stats(recorder));
        }
        let expected_message = match failure_injection {
            FailureInjectionV1::SchedulePoll => "synchronized slot poll failed",
            FailureInjectionV1::ReceiveStage => "forced packet-stage schedule poll failure",
            FailureInjectionV1::TopologyRead => "synchronized runway topology read failed",
            FailureInjectionV1::None => unreachable!("failure branch requires an injection"),
        };
        let outcome = stop
            .terminal_outcome_for_test(1)
            .expect("failed worker published its exact terminal outcome");
        let ThreadOutcome::Failed(error) = outcome else {
            panic!("scheduler failure published the wrong terminal outcome: {outcome:?}");
        };
        assert_eq!(
            error.message.as_str(),
            expected_message,
            "scheduler failure lost its exact causal operation"
        );
        scheduler_failure_propagated = true;
        #[cfg(not(loom))]
        assert_eq!(
            allocations, 0,
            "fatal client serving terminal allocated while returning its owners"
        );
    } else {
        scheduler_failure_propagated = true;
        #[cfg(not(loom))]
        let (result, allocations) = count_allocations(|| worker.into_shutdown().terminalize());
        #[cfg(loom)]
        let result = worker.into_shutdown().terminalize();
        result.unwrap();
        #[cfg(not(loom))]
        assert_eq!(allocations, 0);
        audit.seal_completed_for_test().unwrap();
    }
    // Read the shared lane before explicit diagnostic-producer finality. If
    // the complete worker deferred flushing to its outer loop or shutdown,
    // this exact staged marker is still worker-local and the assertion below
    // fails.
    #[cfg(not(loom))]
    let flushed_before_wait = diagnostic_consumer
        .drain_record_values_for_test()
        .into_iter()
        .any(|record| record.values[1] == 0xc1e4_0001);
    #[cfg(loom)]
    let flushed_before_wait = true;
    if let Some(writer) = topology_writer {
        writer.join().expect("topology race writer terminal");
    }
    assert_eq!(
        runtime.remaining_active_sequences(),
        sequences_before - 1,
        "normal cancellation cannot recycle or reserve another wire sequence"
    );
    let records = registry.records().unwrap();
    if failure_injection != FailureInjectionV1::None {
        assert_eq!(
            records[0]
                .validate()
                .expect_err("failed worker must not validate as successful")
                .invariant,
            WorkerAuditInvariant::WorkerTerminal
        );
    } else {
        records[0].validate().unwrap();
    }
    let expected_receives = if verify_failed_prestage_background {
        3
    } else {
        2
    };
    let exact_receives = records[0].receive_stage_count() == expected_receives;
    assert_eq!(records[0].send_stage_count(), 0);
    driver.finish().finish_for_shutdown();
    control_endpoint.terminal_release().unwrap();
    recovery_control.terminal_release().unwrap();
    reply_control.terminal_release().unwrap();
    deferred_control.terminal_release();
    stale_control.terminal_release().unwrap();
    rollover_control.terminal_release().unwrap();
    rx.take_control_plane().unwrap().terminal_release().unwrap();
    anchor.retire_control_plane();
    runtime.finish();
    installed.finish().unwrap().seal();
    diagnostics.take_stats_output().unwrap().terminal_release();
    diagnostics.take_supervisor().unwrap().finish();
    diagnostics.seal_unclaimed().unwrap();
    let _observed = diagnostic_consumer.drain_timing_records_for_test();
    diagnostic_consumer.finish_for_test();
    assert!(
        !audit_failed_for_test(),
        "actual worker fixture audit violation: {:#x}",
        first_audit_violation_code_for_test()
    );
    if failure_injection != FailureInjectionV1::None {
        assert!(
            prepared_in_racing_iteration || force_topology_race,
            "fatal fixture never reached persistent preparation"
        );
        assert!(flushed_before_wait, "fatal fixture lost staged diagnostics");
        assert!(ingress_before_reset, "fatal fixture lost pre-reset ingress");
        assert!(reset_serviced, "fatal fixture did not service reset");
        assert!(ingress_after_reset, "fatal fixture lost post-reset ingress");
        assert!(
            failed_prestage_background_serviced,
            "fatal fixture lost failed-prestage background service"
        );
        assert!(
            scheduler_failure_propagated,
            "fatal fixture did not publish its causal failure"
        );
        assert!(exact_receives, "fatal fixture receive cardinality changed");
    }
    (prepared_in_racing_iteration || force_topology_race)
        && flushed_before_wait
        && ingress_before_reset
        && reset_serviced
        && ingress_after_reset
        && failed_prestage_background_serviced
        && scheduler_failure_propagated
        && exact_receives
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailureInjectionV1 {
    None,
    SchedulePoll,
    ReceiveStage,
    TopologyRead,
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-prepared-background-progress-v1"]
fn actual_complete_worker_services_reset_and_kernel_ingress_while_prepared() {
    assert!(
        prepared_background_liveness(false, false, false, false, FailureInjectionV1::None),
        "actual loop excluded reset/ingress or deferred its diagnostic flush until after waiting"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-transient-topology-prestage-retry-v1"]
fn actual_worker_retries_preparation_after_transient_topology_publication() {
    assert!(
        prepared_background_liveness(false, true, false, false, FailureInjectionV1::None),
        "actual topology retry lost retained worker progress"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-failed-prestage-background-progress-v1"]
fn actual_worker_yields_background_after_failed_prestage_probe() {
    assert!(
        prepared_background_liveness(false, true, true, false, FailureInjectionV1::None),
        "failed preparation probe excluded ready ingress from the next safe iteration"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-client-scheduler-failure-finality-v1"]
fn complete_worker_propagates_scheduler_failure_after_packet_finality() {
    assert!(
        prepared_background_liveness(false, false, false, false, FailureInjectionV1::SchedulePoll),
        "complete worker converted a fatal scheduler result into normal completion"
    );
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-client-receive-scheduler-failure-finality-v1"]
fn complete_worker_propagates_receive_stage_scheduler_failure_once() {
    assert!(prepared_background_liveness(
        false,
        false,
        false,
        false,
        FailureInjectionV1::ReceiveStage,
    ));
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|native-client-fatal-topology-read-finality-v1"]
fn complete_worker_propagates_fatal_topology_read_failure() {
    assert!(prepared_background_liveness(
        false,
        false,
        false,
        false,
        FailureInjectionV1::TopologyRead,
    ));
}

#[test]
#[cfg(not(loom))]
#[should_panic(expected = "failed preparation probe excluded ready ingress")]
#[doc = "pkthere-allocation-supplement|native-failed-prestage-background-progress-control-v1"]
fn weakened_failed_prestage_arbitration_reenters_slot_before_ready_ingress() {
    assert!(
        prepared_background_liveness(false, true, true, true, FailureInjectionV1::None),
        "failed preparation probe excluded ready ingress from the next safe iteration"
    );
}

#[test]
#[cfg(not(loom))]
#[should_panic(expected = "actual loop excluded reset or ingress while prepared")]
#[doc = "pkthere-allocation-supplement|native-prepared-background-exclusion-control-v1"]
fn weakened_actual_loop_preparation_exclusion_starves_reset_and_kernel_ingress() {
    assert!(
        prepared_background_liveness(true, false, false, false, FailureInjectionV1::None),
        "actual loop excluded reset or ingress while prepared"
    );
}

#[cfg(loom)]
fn model_transient_topology_retry() {
    let mut model = loom::model::Builder::new();
    model.max_branches = 4_000;
    model.check(move || {
        let progress = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                prepared_background_liveness(false, true, false, false, FailureInjectionV1::None)
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            progress,
            "actual topology retry lost retained worker progress"
        );
    });
}

#[cfg(loom)]
fn model_failed_prestage_background(suppress_failed_prestage_background: bool) {
    let mut model = loom::model::Builder::new();
    model.max_branches = 4_000;
    model.check(move || {
        let progress = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                prepared_background_liveness(
                    false,
                    true,
                    true,
                    suppress_failed_prestage_background,
                    FailureInjectionV1::None,
                )
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            progress,
            "failed preparation probe excluded ready ingress from the next safe iteration"
        );
    });
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|actual-worker-failed-prestage-background-progress|ICMP-TIMING-CERTIFICATION-001|production-core|loom|net::packet_transaction::client_loop::background_iteration_tests::actual_worker_yields_background_after_failed_prestage_probe"]
fn actual_worker_yields_background_after_failed_prestage_probe() {
    model_failed_prestage_background(false);
}

#[cfg(loom)]
#[test]
#[should_panic(expected = "failed preparation probe excluded ready ingress")]
#[doc = "pkthere-evidence|actual-worker-failed-prestage-background-progress-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom|net::packet_transaction::client_loop::background_iteration_tests::weakened_failed_prestage_arbitration_reenters_slot_before_ready_ingress"]
fn weakened_failed_prestage_arbitration_reenters_slot_before_ready_ingress() {
    model_failed_prestage_background(true);
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|actual-worker-transient-topology-prestage-retry|ICMP-TIMING-CERTIFICATION-001|production-core|loom|net::packet_transaction::client_loop::background_iteration_tests::actual_worker_retries_preparation_after_transient_topology_publication"]
fn actual_worker_retries_preparation_after_transient_topology_publication() {
    model_transient_topology_retry();
}

#[cfg(loom)]
fn model_background_liveness(exclude_prepared_background: bool) {
    // Actual manager startup, both worker installations, the complete serving
    // loop and normal endpoint retirement exceed the default 1,000 branches.
    // The default stops in shutdown's DeferredSpscConsumer::close, not a retry
    // loop. Keep all operations and actor schedules in this finite scenario.
    let mut model = loom::model::Builder::new();
    model.max_branches = 2_000;
    model.check(move || {
        let progress = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                prepared_background_liveness(
                    exclude_prepared_background,
                    false,
                    false,
                    false,
                    FailureInjectionV1::None,
                )
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            progress,
            "actual loop excluded reset or ingress while prepared"
        );
    });
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|actual-worker-retained-background-progress|ICMP-TIMING-CERTIFICATION-001|production-core|loom|net::packet_transaction::client_loop::background_iteration_tests::actual_complete_worker_services_reset_and_kernel_ingress_while_prepared"]
fn actual_complete_worker_services_reset_and_kernel_ingress_while_prepared() {
    model_background_liveness(false);
}

#[cfg(loom)]
#[test]
#[should_panic(expected = "actual loop excluded reset or ingress while prepared")]
#[doc = "pkthere-evidence|actual-worker-retained-background-exclusion-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom|net::packet_transaction::client_loop::background_iteration_tests::weakened_actual_loop_preparation_exclusion_starves_reset_and_kernel_ingress"]
fn weakened_actual_loop_preparation_exclusion_starves_reset_and_kernel_ingress() {
    model_background_liveness(true);
}
