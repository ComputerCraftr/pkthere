use super::{
    MAX_RUNTIME_WORKSPACE_BYTES_V1, RuntimeWorkspacePlanV1, SyncCustodyWorkspaceDimensionV1,
};
use crate::allocation_test_support::{
    count_allocation_bytes, count_allocations, count_deallocations,
};
use crate::app_runtime::bootstrap::create_flow_states;
use crate::cli::WorkerFlowMode;
use crate::cli::default_icmp_ready_session_target;
use crate::control_plane::{IcmpSequenceControlOwnersV1, sequence_control_inventory_bytes_v1};
use crate::control_plane::{
    maintenance_deadline_invalidations_from_workspace_v1, pending_control_wake_v1,
};
use crate::flow_claim::FlowClaimTableV1;
use crate::flow_claim::workspace_dimensions_v1;
use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
use crate::flow_state::actual_session_workspace_capacities_for_test;
use crate::flow_state::session_workspace_dimensions_v1;
use crate::net::icmp_sequence::IcmpReplayWindowPlanV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceObservationV1;
use crate::net::managed_socket::ReceiveBuffer;
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::runtime_support::readiness_workspace_bytes_v1;
use crate::runtime_support::shutdown_workspace_bytes_v1;
use crate::worker_support::SyncCustodyBootstrapV1;
use crate::worker_support::WorkerSendPublicationControlV1;
use crate::worker_support::sync_custody_workspace_bytes_v1;
use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn worker_publication_backing_is_issued_once_from_the_checked_plan() {
    let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
        3,
        WorkerFlowMode::SingleFlow,
        MAX_RECEIVE_CAPTURE * 6,
        false,
        default_icmp_ready_session_target(),
        0,
    )
    .expect("resolve exact worker publication inventory");
    let forwarding_threads = plan.forwarding_threads;
    assert_eq!(
        plan.bytes.worker_publication_controls,
        forwarding_threads * std::mem::size_of::<Option<WorkerSendPublicationControlV1>>()
    );
    let dimension = plan
        .issue_worker_publication_dimension()
        .expect("issue worker publication backing once");
    assert!(plan.issue_worker_publication_dimension().is_err());
    let controls = dimension
        .allocate_empty()
        .expect("allocate exact worker publication backing");
    assert_eq!(controls.len(), forwarding_threads);
    assert!(controls.iter().all(Option::is_none));
}

#[test]
fn invalid_whole_runtime_budget_cannot_issue_non_icmp_allocation_authority() {
    for extra in [1, MAX_RUNTIME_WORKSPACE_BYTES_V1] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SharedFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        plan.bytes.checked_total += extra;
        assert!(plan.issue_receive_dimension().is_err());
        assert!(plan.issue_diagnostic_dimension().is_err());
        assert!(plan.issue_readiness_dimension().is_err());
        assert!(plan.issue_supervisor_inventory().is_err());
        assert_eq!(plan.unissued_receive_forwarders, plan.forwarding_threads);
        assert!(plan.unissued_diagnostics);
        assert!(plan.unissued_readiness);
        assert!(plan.unissued_supervisor_inventory);
    }
}

#[test]
#[cfg(all(not(loom), not(miri)))]
#[doc = "pkthere-allocation-evidence|allocation-drop-app-runtime-bootstrap-preparedsequenceinventory-drop|drop"]
fn flow_bootstrap_mints_one_arena_pair_per_physical_flow_before_logical_publication() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        for workers in [1, 3] {
            let mut workspace = RuntimeWorkspacePlanV1::resolve_dimensions(
                workers,
                mode,
                MAX_RECEIVE_CAPTURE * workers * 2,
                false,
                default_icmp_ready_session_target(),
                0,
            )
            .unwrap();
            let (wake, wake_consumer) = pending_control_wake_v1();
            let (invalidations, updates) = maintenance_deadline_invalidations_from_workspace_v1(
                workspace.worker_pair_capacity(),
                &wake,
            )
            .unwrap();
            let (flows, prepared) = create_flow_states(
                &mut workspace,
                Duration::from_secs(1),
                &wake,
                &invalidations,
            )
            .unwrap();
            let (duplicate, allocated) = count_allocation_bytes(|| {
                create_flow_states(
                    &mut workspace,
                    Duration::from_secs(1),
                    &wake,
                    &invalidations,
                )
            });
            assert!(
                duplicate.is_err(),
                "one runtime plan must not allocate a second physical arena inventory"
            );
            assert_eq!(allocated, 0, "rejected inventory must not allocate storage");
            assert_eq!(flows.len(), workers);
            assert_eq!(prepared.pairs().len(), workers);
            assert_eq!(prepared.owners().len(), workspace.sequence_arena_count);
            for (index, [client, upstream]) in prepared.pairs().iter().copied().enumerate() {
                assert_eq!(
                    prepared.owners()[client].flow_owner(),
                    flows[index].ownership_id()
                );
                assert_eq!(
                    prepared.owners()[upstream].flow_owner(),
                    flows[index].ownership_id()
                );
                assert_ne!(client, upstream);
                if mode == WorkerFlowMode::SharedFlow {
                    assert!(Arc::ptr_eq(&flows[0], &flows[index]));
                    assert_eq!([client, upstream], [0, 1]);
                } else {
                    assert_eq!([client, upstream], [index * 2, index * 2 + 1]);
                    if index > 0 {
                        assert!(!Arc::ptr_eq(&flows[0], &flows[index]));
                    }
                }
            }
            let observations = workspace
                .issue_sequence_observations()
                .unwrap()
                .collect(prepared.owners(), prepared.pairs())
                .unwrap();
            assert_eq!(observations.len(), workers * 2);
            drop(observations);
            let (((), allocations), deallocations) =
                count_deallocations(|| count_allocations(|| drop(prepared)));
            assert_eq!(allocations, 0, "populated inventory abandonment allocated");
            assert_eq!(
                deallocations, 0,
                "populated inventory abandonment retired storage"
            );
            drop(flows);
            drop(invalidations);
            drop(updates);
            drop(wake_consumer);
            wake.terminal_release();
        }
    }
}

#[test]
fn readiness_dimension_is_issued_once_and_included_in_whole_runtime_budget() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            3,
            mode,
            MAX_RECEIVE_CAPTURE * 6,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("whole-runtime readiness plan");
        let dimension = plan
            .issue_readiness_dimension()
            .expect("one readiness family");
        assert_eq!(dimension.into_worker_pairs(), plan.worker_pairs);
        assert!(plan.issue_readiness_dimension().is_err());
        let shutdown = plan
            .issue_shutdown_dimension()
            .expect("one shutdown family");
        assert_eq!(shutdown.into_capacity().get(), plan.supervised_slots);
        assert!(plan.issue_shutdown_dimension().is_err());
        assert!(
            plan.bytes.supervisor_state
                >= readiness_workspace_bytes_v1(3).expect("checked readiness bytes")
                    + shutdown_workspace_bytes_v1(plan.supervised_slots)
                        .expect("checked shutdown bytes")
        );
        plan.validate_internal()
            .expect("issued dimensions do not alter budget");
        plan.bytes.supervisor_state += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.validate_internal().is_err());
        assert!(
            plan.issue_shutdown_dimension()
                .expect_err("a tampered budget cannot issue constructor authority")
                .to_string()
                .contains("internal ownership inventory")
        );
    }
}

#[test]
fn changing_physical_flow_multiplicity_cannot_preserve_a_valid_workspace_plan() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            3,
            mode,
            MAX_RECEIVE_CAPTURE * 6,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        // Keep the old arena-count relation satisfied; topology itself must
        // reject the extra physical owners before any constructor can grow.
        plan.flow_count += 1;
        plan.sequence_arena_count = plan.flow_count * 2;
        assert!(plan.validate_internal().is_err());
        assert!(plan.issue_client_task().is_err());
    }
}

#[test]
fn persistent_custody_dimensions_are_per_worker_linear_and_budgeted() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            3,
            mode,
            MAX_RECEIVE_CAPTURE * 6,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("whole-runtime custody plan");
        let mut issued_bytes = 0;
        for _ in 0..plan.worker_pairs {
            let dimension = plan
                .issue_sync_custody_dimension()
                .expect("one allocation per client worker");
            let (storage, bytes) =
                count_allocation_bytes(|| SyncCustodyBootstrapV1::from_workspace(dimension));
            storage
                .expect("the exact dimension constructs reusable storage")
                .cancel_empty();
            assert_eq!(bytes, sync_custody_workspace_bytes_v1());
            issued_bytes += bytes;
        }
        assert!(plan.issue_sync_custody_dimension().is_err());
        assert_eq!(plan.bytes.prepared_send_storage, issued_bytes);
        plan.validate_internal().expect("issued plan remains valid");
        // Both the family arithmetic and the checked aggregate must agree.
        plan.bytes.prepared_send_storage += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.validate_internal().is_err());
    }
    assert!(
        SyncCustodyBootstrapV1::from_workspace(SyncCustodyWorkspaceDimensionV1 {
            bytes: sync_custody_workspace_bytes_v1() + 1,
        })
        .is_err(),
        "a constructor cannot merely accept and ignore its dimension"
    );
}

#[test]
fn logical_sequence_observations_never_grow_from_physical_arena_capacity() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            3,
            mode,
            MAX_RECEIVE_CAPTURE * 6,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("whole-runtime observation plan");
        let owners: Vec<_> = (0..plan.sequence_arena_count)
            .map(|_| IcmpSequenceArenaOwnerV1::new_prepared(1, 1))
            .collect();
        let pairs = match mode {
            WorkerFlowMode::SharedFlow => vec![[0, 1]; 3],
            WorkerFlowMode::SingleFlow => vec![[0, 1], [2, 3], [4, 5]],
        };
        let dimension = plan
            .issue_sequence_observations()
            .expect("one observation inventory");
        assert!(plan.issue_sequence_observations().is_err());
        let (observations, bytes) = count_allocation_bytes(|| dimension.collect(&owners, &pairs));
        let observations = observations.expect("exact logical mapping");
        assert_eq!(observations.len(), plan.forwarding_threads);
        assert_eq!(observations.capacity(), plan.forwarding_threads);
        let expected_bytes = plan.forwarding_threads * size_of::<IcmpSequenceObservationV1>();
        assert_eq!(bytes, expected_bytes, "no unplanned growth/reallocation");
        assert!(plan.bytes.stats_and_frontier >= expected_bytes);
        let (observation_pairs, remainder) = observations.as_chunks::<2>();
        assert!(
            remainder.is_empty(),
            "every worker has two directional observations"
        );
        for (pair, observations) in pairs.iter().zip(observation_pairs) {
            assert_eq!(
                observations[0].identity(),
                owners[pair[0]].observation().identity()
            );
            assert_eq!(
                observations[1].identity(),
                owners[pair[1]].observation().identity()
            );
        }
        for malformed in [&pairs[..2], &[[0, usize::MAX]; 3][..]] {
            let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
                3,
                mode,
                MAX_RECEIVE_CAPTURE * 6,
                false,
                default_icmp_ready_session_target(),
                0,
            )
            .expect("mismatched observation fixture");
            let dimension = plan
                .issue_sequence_observations()
                .expect("new exact dimension");
            let (result, bytes) = count_allocation_bytes(|| dimension.collect(&owners, malformed));
            assert!(result.is_err());
            assert_eq!(bytes, 0, "reject wrong shape before allocation");
        }
    }
}

#[test]
fn sequence_control_inventory_is_linear_and_accounts_actual_allocations() {
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            2,
            mode,
            MAX_RECEIVE_CAPTURE * 4,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("whole-runtime sequence plan");
        let owners = (0..plan.sequence_arena_count)
            .map(|_| IcmpSequenceArenaOwnerV1::new_prepared(1, 1))
            .collect();
        let pairs = match mode {
            WorkerFlowMode::SharedFlow => vec![[0, 1], [0, 1]],
            WorkerFlowMode::SingleFlow => vec![[0, 1], [2, 3]],
        };
        let expected =
            sequence_control_inventory_bytes_v1(plan.sequence_arena_count, plan.worker_pairs)
                .expect("checked actual entry widths");
        let dimension = plan
            .issue_sequence_control()
            .expect("one sequence inventory");
        assert!(
            plan.issue_sequence_control().is_err(),
            "dimension cannot be reissued"
        );
        let (inventory, allocated) = count_allocation_bytes(|| {
            IcmpSequenceControlOwnersV1::from_workspace(dimension, owners, pairs)
        });
        let _inventory = inventory.expect("exact shape accepted");
        assert_eq!(
            allocated + plan.worker_pairs * size_of::<[usize; 2]>(),
            expected
        );
        assert!(plan.bytes.lane_and_control >= expected);
    }
    assert!(sequence_control_inventory_bytes_v1(usize::MAX, 1).is_none());
    assert!(sequence_control_inventory_bytes_v1(1, usize::MAX).is_none());
    for (owner_count, pairs) in [(1, vec![[0, 1]]), (2, vec![])] {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SharedFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .expect("checked mismatch fixture");
        let owners = (0..owner_count)
            .map(|_| IcmpSequenceArenaOwnerV1::new_prepared(1, 1))
            .collect();
        let dimension = plan.issue_sequence_control().expect("one dimension");
        let (result, allocated) = count_allocation_bytes(|| {
            IcmpSequenceControlOwnersV1::from_workspace(dimension, owners, pairs)
        });
        assert!(result.is_err(), "wrong physical or logical shape must fail");
        assert_eq!(allocated, 0, "reject before allocating the inventory");
    }
}

#[test]
fn receive_dimensions_are_exhaustible_and_allocate_the_accounted_bytes() {
    let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
        1,
        WorkerFlowMode::SharedFlow,
        MAX_RECEIVE_CAPTURE * 2,
        false,
        default_icmp_ready_session_target(),
        0,
    )
    .expect("whole-runtime plan");
    let mut buffers = 0;
    let mut bytes = 0;
    for _ in 0..plan.forwarding_threads {
        let dimension = plan
            .issue_receive_dimension()
            .expect("unique forwarder dimension");
        for physical in dimension.into_buffers() {
            let (storage, allocated) = count_allocation_bytes(|| physical.allocate());
            assert_eq!(
                allocated,
                size_of_val::<ReceiveBuffer<{ MAX_RECEIVE_CAPTURE }>>(&storage)
            );
            bytes += size_of_val::<ReceiveBuffer<{ MAX_RECEIVE_CAPTURE }>>(&storage);
            buffers += 1;
        }
    }
    assert_eq!(buffers, plan.receive_buffer_count);
    assert_eq!(bytes, plan.receive_capture_bytes);
    assert!(
        plan.issue_receive_dimension().is_err(),
        "cannot allocate a second receiver from an exhausted plan"
    );
    plan.validate_internal()
        .expect("issuance preserves accounting");
    let stats = plan
        .issue_stats_dimension()
        .expect("unique stats dimension");
    let (producers, collector) = stats.into_topology();
    assert_eq!(producers, plan.forwarding_threads);
    assert_eq!(collector.into_layout().0, plan.forwarding_threads);
    assert!(plan.issue_stats_dimension().is_err());
    let diagnostic = plan
        .issue_diagnostic_dimension()
        .expect("unique diagnostic dimension");
    let (workers, details, timing_dimensions, correlation) = diagnostic.into_topology();
    let (origins, entries) = correlation.into_capacities();
    assert_eq!(
        origins,
        workers + super::DIAGNOSTIC_NON_FORWARDER_ORIGINS_V1
    );
    assert_eq!(entries, origins * super::COMPACT_QUEUE_CAPACITY);
    assert!(super::DiagnosticCorrelationDimensionV1::checked(usize::MAX).is_err());
    assert_eq!((workers, details), (plan.forwarding_threads, false));
    assert_eq!(timing_dimensions.count(), workers);
    assert!(plan.issue_diagnostic_dimension().is_err());
    let supervisor = plan
        .issue_supervisor_inventory()
        .expect("unique supervisor dimension");
    assert_eq!(
        supervisor.into_capacities(),
        (plan.supervised_slots, plan.forwarding_threads)
    );
    assert!(plan.issue_supervisor_inventory().is_err());
}

#[test]
fn synchronized_reply_horizon_is_bound_to_whole_runtime_replay_storage() {
    let replay = IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        Duration::from_secs(8),
    )
    .expect("configured reply horizon");
    let plan = RuntimeWorkspacePlanV1::resolve_dimensions_with_replay(
        1,
        WorkerFlowMode::SharedFlow,
        MAX_RECEIVE_CAPTURE * 2,
        false,
        default_icmp_ready_session_target(),
        0,
        replay,
    )
    .expect("bounded replay workspace");
    assert_eq!(plan.replay_plan, replay);
    assert_eq!(plan.replay_sequences, replay.represented_sequences());
    assert_eq!(
        plan.completion_retention_entries,
        replay.represented_sequences() + plan.completion_maximum_outstanding_sends
    );
    plan.validate_internal()
        .expect("replay storage is included in whole runtime budget");
}

#[test]
#[doc = "pkthere-evidence|runtime-workspace-default-max-overflow|RUNTIME-WORKSPACE-PLAN-001|production-core|native|app_runtime::workspace::tests::workspace_plan_checks_default_max_and_overflow_before_allocation"]
fn workspace_plan_checks_default_max_and_overflow_before_allocation() {
    let capture_pair = MAX_RECEIVE_CAPTURE * 2;
    let default = RuntimeWorkspacePlanV1::resolve_dimensions(
        1,
        WorkerFlowMode::SharedFlow,
        capture_pair,
        false,
        default_icmp_ready_session_target(),
        0,
    )
    .expect("default workspace");
    default.validate_internal().expect("default inventory");
    assert_eq!(default.forwarding_threads, 2);
    assert_eq!(default.flow_runtime_dimensions.reader_lanes(), 4);
    assert_eq!(
        default.flow_runtime_dimensions.ready_session_target(),
        default_icmp_ready_session_target()
    );
    assert_eq!(default.diagnostic_detail_bytes, 0);
    let session = session_workspace_dimensions_v1(default_icmp_ready_session_target());
    let actual_session =
        actual_session_workspace_capacities_for_test(default_icmp_ready_session_target());
    assert_eq!(actual_session, session);
    assert_eq!(
        session.control_send_count,
        crate::flow_state::MAX_CONCURRENT_SESSION_CANDIDATES + 1
    );
    assert_eq!(
        session.control_bitmap_words_per_send,
        (u16::MAX as usize + 1) / u64::BITS as usize
    );
    assert_eq!(
        session.tx_ready_count,
        crate::cli::default_icmp_ready_session_target()
    );
    assert_eq!(session.tx_draining_count, session.tx_ready_count);
    assert_eq!(
        session.deferred_peer_control_count,
        crate::flow_state::MAX_CONCURRENT_SESSION_CANDIDATES + 1
    );
    assert_eq!(
        session.rx_ready_count,
        crate::flow_state::MAX_RECEIVE_SESSION_CANDIDATES
    );
    assert_eq!(
        session.rx_draining_count,
        crate::flow_state::MAX_DRAINING_SESSIONS
    );
    assert_eq!(session.reset_challenge_count, session.reset_budget_count);
    assert_eq!(default.bytes.flow_state, session.fixed_reserved_bytes);
    assert_eq!(default.bytes.ready_session, session.compact_ready_bytes);
    assert_ne!(
        default.completion_retention_entries, default.replay_sequences,
        "completion history must also retain every outstanding reservation"
    );

    let expanded_ready_target = RuntimeWorkspacePlanV1::resolve_dimensions(
        1,
        WorkerFlowMode::SharedFlow,
        capture_pair,
        false,
        MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1,
        0,
    )
    .expect("expanded compact ready target");
    assert_eq!(
        expanded_ready_target.active_completion_window_capacity,
        default.active_completion_window_capacity,
        "compact ready generations must not allocate physical completion windows"
    );
    assert_eq!(
        expanded_ready_target.bytes.completion_storage,
        default.bytes.completion_storage
    );
    assert_eq!(
        expanded_ready_target.completion_retention_entries,
        default.completion_retention_entries
    );
    assert_eq!(
        expanded_ready_target.bytes.replay_storage,
        default.bytes.replay_storage
    );
    assert!(expanded_ready_target.bytes.ready_session > default.bytes.ready_session);

    let shared_four = RuntimeWorkspacePlanV1::resolve_dimensions(
        4,
        WorkerFlowMode::SharedFlow,
        capture_pair * 4,
        false,
        default_icmp_ready_session_target(),
        0,
    )
    .expect("four-worker shared-flow workspace");
    assert_eq!(shared_four.completion_maximum_outstanding_sends, 4);
    assert_eq!(
        shared_four
            .completion_retention_plan
            .maximum_outstanding_sends(),
        4
    );
    assert_eq!(
        shared_four
            .completion_retention_plan
            .retained_completions_per_owner(),
        shared_four.completion_retention_entries
    );

    let large_supported = RuntimeWorkspacePlanV1::resolve_dimensions(
        64,
        WorkerFlowMode::SingleFlow,
        capture_pair * 64,
        true,
        MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1,
        0,
    )
    .expect("large supported workspace");
    large_supported
        .validate_internal()
        .expect("large inventory");
    assert_eq!(large_supported.worker_pairs, 64);
    assert_eq!(large_supported.flow_runtime_dimensions.reader_lanes(), 4);
    let flow_claims = workspace_dimensions_v1();
    let actual_flow_claims = FlowClaimTableV1::new();
    assert_eq!(flow_claims.ownership_count, crate::cli::MAX_WORKER_PAIRS);
    assert_eq!(flow_claims.claim_count, crate::cli::MAX_WORKER_PAIRS);
    assert_eq!(
        actual_flow_claims.workspace_capacities_for_test(),
        (flow_claims.ownership_count, flow_claims.claim_count)
    );
    assert_eq!(
        large_supported.bytes.flow_state,
        session.fixed_reserved_bytes * 64 + flow_claims.reserved_bytes
    );
    assert!(large_supported.bytes.checked_total > default.bytes.checked_total);

    assert!(
        RuntimeWorkspacePlanV1::resolve_dimensions(
            crate::cli::MAX_WORKER_PAIRS,
            WorkerFlowMode::SingleFlow,
            capture_pair * crate::cli::MAX_WORKER_PAIRS,
            true,
            crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1,
            0,
        )
        .is_err(),
        "whole-runtime thread, completion, replay, lane, and buffer storage must fail the 512 MiB budget"
    );

    assert!(
        RuntimeWorkspacePlanV1::resolve_dimensions(
            usize::MAX,
            WorkerFlowMode::SingleFlow,
            usize::MAX,
            true,
            usize::MAX,
            usize::MAX,
        )
        .is_err()
    );
}
