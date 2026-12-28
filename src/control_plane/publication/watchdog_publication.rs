//! Exact watchdog clear output retains its visibility owner through generation creation.
#[cfg(test)]
use super::WorkerSendPublicationCoordinatorV1;
use super::{
    FlowRuntimeStateV1, PendingWorkerPublicationV1, RuntimeConfig, RuntimeFailure, SocketManager,
    WatchdogClearedResourcesV1, WatchdogIdleClearedV1,
};
use crate::deferred_observability::{
    DiagnosticCodeV1::FlowClearCommitted,
    DiagnosticDirectionV1,
    DiagnosticLevelV1::{Debug, Warning},
    DiagnosticReasonV1::Lifecycle,
    DiagnosticRecordV1, publish_worker_reason, publish_worker_record,
};
use crate::flow_state::StagedClientFlowPublicationV1;
use crate::worker_support::{log_handshake_reset, log_handshake_timeout};
use std::mem::ManuallyDrop;
use std::sync::Arc;

#[must_use = "pending watchdog publication must complete or retain custody"]
pub(in crate::control_plane::publication) struct PendingWatchdogPublicationV1 {
    flow: ManuallyDrop<Option<StagedClientFlowPublicationV1<'static>>>,
    flow_owner: ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
}

impl PendingWatchdogPublicationV1 {
    pub(in crate::control_plane::publication) fn complete(mut self) -> Result<(), RuntimeFailure> {
        let flow = self.flow.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog publication lost exact flow",
            )
        });
        flow.complete_after_worker_ack().map_err(|error| {
            RuntimeFailure::fatal(format_args!(
                "watchdog clear visibility publication failed: {error}"
            ))
        })?;
        let owner = self.flow_owner.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog publication lost exact deadline owner",
            )
        });
        owner.invalidate_maintenance_schedule();
        drop(owner);
        Ok(())
    }
}

fn observe_clear(
    resources: &mut WatchdogClearedResourcesV1,
    cfg: &RuntimeConfig,
    sock_mgrs: &[SocketManager],
    manager_indices: &[usize],
) {
    let handshake_timed_out = resources.expired_handshake.is_some();
    let cleared = &mut resources.cleared;
    let expired_handshake = resources.expired_handshake.take();
    let idx = resources.flow_index;
    for update in &cleared.updates {
        if update
            .handles
            .route
            .listener
            .policy
            .listener_lifecycle
            .is_some_and(pkthere_socket_policy::v1::ListenerLockLifecycle::replaces_on_clear)
            && let Some(manager) = manager_indices.iter().find_map(|index| {
                let manager = &sock_mgrs[*index];
                (manager.socket_slot() == update.handles.route.listener.evidence_key.socket_slot)
                    .then_some(manager)
            })
        {
            manager.log_listener_replacement_evidence(&update.handles.route.listener);
        }
    }
    publish_worker_reason(
        Warning,
        Lifecycle,
        [
            if handshake_timed_out { 7 } else { 8 },
            if handshake_timed_out {
                cfg.icmp_handshake_timeout_secs
            } else {
                cfg.timeout_secs
            },
            idx as u64,
            0,
        ],
    )
    .discard_observational();
    if let Some(expired) = expired_handshake {
        log_handshake_timeout(cfg, idx, expired);
    }
    for update in &cleared.updates {
        if cfg.debug_logs.sockets {
            let mut record = DiagnosticRecordV1::worker(
                Debug,
                FlowClearCommitted,
                idx,
                DiagnosticDirectionV1::None,
            );
            record.values[0] = u64::from(update.handles.route.listener.evidence_key.socket_slot);
            publish_worker_record(record, None).discard_observational();
        }
    }
    let reset_payload = cleared.dropped_handshake;
    if handshake_timed_out {
        log_handshake_reset(cfg, idx, "handshake-timeout", None);
    } else if reset_payload.is_some() {
        log_handshake_reset(cfg, idx, "idle-timeout", reset_payload);
    }
}

impl WatchdogIdleClearedV1<'_> {
    pub(super) fn publish(
        mut self,
        cfg: &RuntimeConfig,
        sock_mgrs: &[SocketManager],
        manager_indices: &[usize],
    ) -> Result<PendingWorkerPublicationV1, RuntimeFailure> {
        let coordinator = self.coordinator.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog publication lost its bound coordinator",
            )
        });
        let resources = self.resources.as_mut().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog publication lost complete clear owner",
            )
        });
        observe_clear(resources, cfg, sock_mgrs, manager_indices);
        let result: Result<PendingWorkerPublicationV1, RuntimeFailure> = {
            match coordinator.prepare_peer_generation(
                std::mem::take(&mut resources.cleared.updates),
                resources.worker_sequences.take().unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "watchdog publication lost worker sequence capabilities",
                    )
                }),
            ) {
                Err(error) => Err(error),
                Ok(prepared) => {
                    let lifecycle = PendingWatchdogPublicationV1 {
                        flow: ManuallyDrop::new(resources.flow.take()),
                        flow_owner: ManuallyDrop::new(resources.flow_owner.take()),
                    };
                    match prepared
                        .bind_complete(super::super::PendingWorkerLifecycleV1::Watchdog(lifecycle))
                    {
                        Err(error) => Err(error),
                        Ok(bound) => match bound.activate() {
                            Err(error) => Err(error),
                            Ok(super::super::ActivatedWorkerPublicationGenerationV1::Peer {
                                workspace,
                                pending,
                            }) => {
                                workspace.retire_control_plane();
                                Ok(pending)
                            }
                            Ok(unexpected) => {
                                let _retained = ManuallyDrop::new(unexpected);
                                Err(RuntimeFailure::fatal_static(
                                    "watchdog clear produced a non-peer publication",
                                ))
                            }
                        },
                    }
                }
            }
        };
        if result.is_ok() {
            drop(self.resources.take());
        }
        result
    }
}

impl Drop for WatchdogIdleClearedV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-watchdog-idle-cleared|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            super::super::record_worker_activation_abandonment_v1(16);
        }
    }
}
impl Drop for PendingWatchdogPublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-pending-watchdog-publication|drop"]
    fn drop(&mut self) {
        if self.flow.is_some() || self.flow_owner.is_some() {
            super::super::record_worker_activation_abandonment_v1(17);
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::super::WatchdogClearedResourcesV1;
    use super::{
        FlowRuntimeStateV1, ManuallyDrop, PendingWatchdogPublicationV1, WatchdogIdleClearedV1,
        WorkerSendPublicationCoordinatorV1,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::cli::IcmpReplyIdRequest;
    use crate::control_plane::publication::ActivatedWorkerPublicationGenerationV1;
    use crate::control_plane::publication::BoundWorkerPublicationGenerationV1;
    use crate::control_plane::publication::pending_worker::weakened_test_support::complete_without_exact_retirement;
    use crate::control_plane::transitions::ControlClientFlowTransitionsV1;
    use crate::net::packet_transaction::admission_test_support::test_config;
    fn staged_watchdog_flow(
        flow: &std::sync::Arc<FlowRuntimeStateV1>,
    ) -> crate::flow_state::StagedClientFlowPublicationV1<'static> {
        let mut transaction = flow
            .try_reserve_client_flow_owned()
            .expect("reserve owned flow publication transaction");
        let topology = transaction
            .reserve_topology()
            .expect("reserve exact flow topology")
            .socket_transitions_applied()
            .expect("record socket transition")
            .manager_state_prepared()
            .expect("record manager preparation");
        let (committed, _) = topology.commit_reset().expect("commit reset visibility");
        committed
            .stage_for_worker_publication()
            .expect("stage reset visibility");
        transaction
            .into_staged_worker_publication()
            .expect("seal staged reset visibility")
    }

    fn stage_watchdog(flow: &std::sync::Arc<FlowRuntimeStateV1>) -> PendingWatchdogPublicationV1 {
        PendingWatchdogPublicationV1 {
            flow: ManuallyDrop::new(Some(staged_watchdog_flow(flow))),
            flow_owner: ManuallyDrop::new(Some(std::sync::Arc::clone(flow))),
        }
    }

    fn watchdog_with_sequence_capabilities<'coordinator>(
        flow: &std::sync::Arc<FlowRuntimeStateV1>,
        coordinator: &'coordinator mut WorkerSendPublicationCoordinatorV1,
    ) -> (
        WatchdogIdleClearedV1<'coordinator>,
        crate::net::icmp_sequence::IcmpSequenceArenaLivenessProbeV1,
        crate::net::icmp_sequence::IcmpSequenceArenaLivenessProbeV1,
    ) {
        let client =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow);
        let upstream =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow);
        let client_liveness = client.liveness_probe_for_test();
        let upstream_liveness = upstream.liveness_probe_for_test();
        let sequences = crate::control_plane::IcmpSequenceControlOwnersV1::new(
            vec![client, upstream],
            vec![[0, 1]],
            1,
        )
        .expect("watchdog sequence control owners");
        let workers = sequences
            .worker_capabilities()
            .expect("watchdog worker sequence capabilities");
        sequences.retire_control_plane();
        assert_eq!(client_liveness.arenas_are_live(), [true, true]);
        assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
        (
            WatchdogIdleClearedV1 {
                resources: ManuallyDrop::new(Some(WatchdogClearedResourcesV1 {
                    cleared: crate::net::sock_mgr::ClearedClientFlow {
                        updates: Vec::new(),
                        dropped_handshake: None,
                    },
                    expired_handshake: None,
                    flow: Some(staged_watchdog_flow(flow)),
                    flow_owner: Some(std::sync::Arc::clone(flow)),
                    flow_index: 0,
                    worker_sequences: Some(workers),
                })),
                coordinator: Some(coordinator),
            },
            client_liveness,
            upstream_liveness,
        )
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-pending-watchdog-publication|drop"]
    fn abandoned_pending_watchdog_retains_exact_flow_and_writer() {
        let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let owner: PendingWatchdogPublicationV1 = stage_watchdog(&flow);
        let refs = std::sync::Arc::strong_count(&flow);
        let (((), allocations), deallocations) =
            crate::allocation_test_support::count_deallocations(|| {
                count_allocations(|| drop(owner))
            });
        assert_eq!(allocations, 0);
        assert_eq!(deallocations, 0);
        assert_eq!(std::sync::Arc::strong_count(&flow), refs);
        assert!(flow.try_watchdog_topology_read().is_err());
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-watchdog-idle-cleared|drop"]
    fn abandoned_cleared_watchdog_retains_flow_and_sequence_capabilities() {
        let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
        let (owner, client, upstream) =
            watchdog_with_sequence_capabilities(&flow, &mut coordinator);
        let owner: WatchdogIdleClearedV1<'_> = owner;
        let refs = std::sync::Arc::strong_count(&flow);
        let (((), allocations), deallocations) =
            crate::allocation_test_support::count_deallocations(|| {
                count_allocations(|| drop(owner))
            });
        assert_eq!(allocations, 0);
        assert_eq!(deallocations, 0);
        assert_eq!(std::sync::Arc::strong_count(&flow), refs);
        assert_eq!(client.arenas_are_live(), [true, true]);
        assert_eq!(upstream.arenas_are_live(), [true, true]);
        assert!(flow.try_watchdog_topology_read().is_err());
    }

    fn begin_watchdog(
        coordinator: &mut WorkerSendPublicationCoordinatorV1,
        flow: &std::sync::Arc<FlowRuntimeStateV1>,
    ) -> crate::control_plane::PendingWorkerPublicationV1 {
        let lifecycle = stage_watchdog(flow);
        let prepared = coordinator
            .prepare_peer_generation(
                Vec::new(),
                crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1::new(Vec::new()),
            )
            .unwrap();
        let bound: super::super::super::BoundWorkerPublicationGenerationV1<'_> = prepared
            .bind_complete(super::super::super::PendingWorkerLifecycleV1::Watchdog(
                lifecycle,
            ))
            .unwrap();
        let ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending } =
            bound.activate().unwrap()
        else {
            panic!("expected actual peer activation");
        };
        workspace.retire_control_plane();
        pending
    }

    #[test]
    #[doc = "pkthere-evidence|watchdog-publication-retained-flow-completion|SEALED-EVIDENCE-NONFRAGMENTATION-001|production-core|native|control_plane::publication::watchdog::complete_publication::tests::completed_watchdog_uses_retained_flow_without_caller_authority"]
    #[doc = "pkthere-allocation-supplement|watchdog-publication-retained-flow-completion-v1"]
    fn completed_watchdog_uses_retained_flow_without_caller_authority() {
        let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
        let pending = begin_watchdog(&mut coordinator, &flow);
        assert!(flow.try_watchdog_topology_read().is_err());
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        let (result, allocations) = count_allocations(|| {
            coordinator.complete_pending_generation(pending, &mut transitions, None)
        });
        assert!(result.unwrap().is_none());
        assert_eq!(allocations, 0);
        flow.try_watchdog_topology_read().unwrap().release();
    }

    #[test]
    fn watchdog_publication_retires_sequence_capabilities_on_success_and_error() {
        for generation_already_started in [false, true] {
            let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
            let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
            if generation_already_started {
                coordinator
                    .mark_generation_started()
                    .expect("occupy watchdog publication generation");
            }
            let (watchdog, client_liveness, upstream_liveness) =
                watchdog_with_sequence_capabilities(&flow, &mut coordinator);

            let cfg = test_config(IcmpReplyIdRequest::Default);
            let result = watchdog.publish(&cfg, &[], &[]);
            assert_eq!(result.is_err(), generation_already_started);
            assert_eq!(client_liveness.arenas_are_live(), [false, false]);
            assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);

            if let Ok(pending) = result {
                let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
                coordinator
                    .complete_pending_generation(pending, &mut transitions, None)
                    .expect("complete watchdog publication");
                flow.try_watchdog_topology_read()
                    .expect("watchdog publication released flow topology")
                    .release();
            } else {
                let identity = coordinator
                    .active_generation
                    .expect("occupied publication generation");
                let retirement = coordinator
                    .complete_generation_retirement(identity)
                    .expect("retire occupied publication generation");
                assert_eq!(retirement.identity, identity);
            }
        }
    }

    fn foreign_retirement<const WEAKENED: bool>() {
        let first = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let second = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
        let pending = begin_watchdog(&mut coordinator, &first);
        let original = coordinator
            .complete_generation_retirement(pending.binding.identity)
            .unwrap();
        let next_pending = begin_watchdog(&mut coordinator, &second);
        let foreign = coordinator
            .complete_generation_retirement(next_pending.binding.identity)
            .unwrap();
        assert_ne!(original.identity, foreign.identity);
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        let (result, deallocations) = crate::allocation_test_support::count_deallocations(|| {
            if WEAKENED {
                complete_without_exact_retirement(pending, foreign, &mut transitions)
            } else {
                pending.complete_after_exact_retirement(foreign, &mut transitions, None)
            }
        });
        drop(next_pending);
        if WEAKENED {
            first
                .try_watchdog_topology_read()
                .expect("weakened core actually released original visibility")
                .release();
        }
        assert!(
            result.is_err(),
            "foreign retirement released watchdog visibility"
        );
        assert_eq!(
            deallocations, 0,
            "foreign retirement performed armed cleanup"
        );
        assert!(first.try_watchdog_topology_read().is_err());
    }

    #[test]
    #[doc = "pkthere-evidence|watchdog-publication-exact-retirement|LIFECYCLE-API-SURFACE-001|production-core|native|control_plane::publication::watchdog::complete_publication::tests::actual_next_generation_retirement_cannot_release_prior_watchdog_visibility"]
    fn actual_next_generation_retirement_cannot_release_prior_watchdog_visibility() {
        foreign_retirement::<false>();
    }

    #[test]
    #[doc = "pkthere-evidence|watchdog-publication-retirement-weakened|LIFECYCLE-API-SURFACE-001|negative-control|native|control_plane::publication::watchdog::complete_publication::tests::weakened_identity_check_releases_watchdog_on_foreign_retirement"]
    #[should_panic(expected = "foreign retirement released watchdog visibility")]
    fn weakened_identity_check_releases_watchdog_on_foreign_retirement() {
        foreign_retirement::<true>();
    }
    #[test]
    #[cfg(all(not(loom), not(miri)))]
    #[doc = "pkthere-allocation-evidence|allocation-hot-control-plane-publication-boundworkerpublicationgeneration-activate|invoke"]
    fn bound_generation_activation_allocates_nothing_after_resource_preparation() {
        let flow = std::sync::Arc::new(FlowRuntimeStateV1::new());
        let lifecycle = stage_watchdog(&flow);
        let client =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let upstream =
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
        let sequences = crate::control_plane::IcmpSequenceControlOwnersV1::new(
            vec![client, upstream],
            vec![[0, 1]],
            1,
        )
        .expect("allocation fixture sequence owners");
        let workers = sequences
            .worker_capabilities()
            .expect("allocation fixture worker capabilities");
        sequences.retire_control_plane();
        let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
        let prepared = coordinator
            .prepare_peer_generation(Vec::with_capacity(4), workers)
            .expect("prepare exact worker generation");
        let bound: BoundWorkerPublicationGenerationV1<'_> = prepared
            .bind_complete(super::super::super::PendingWorkerLifecycleV1::Watchdog(
                lifecycle,
            ))
            .expect("bind staged clear visibility");
        let (activated, allocations) = count_allocations(|| bound.activate());
        assert_eq!(allocations, 0, "bound generation activation allocated");
        let ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending } =
            activated.expect("activate bound exact generation")
        else {
            panic!("peer preparation produced another activation kind");
        };
        workspace.retire_control_plane();
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        coordinator
            .complete_pending_generation(pending, &mut transitions, None)
            .expect("complete empty worker generation");
    }
}
