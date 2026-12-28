#[cfg(not(test))]
use crate::authority::group_publication_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::net::sock_mgr::ManagerError;
use crate::net::sock_mgr::ManagerError::Poisoned;
use crate::net::sock_mgr::ManagerError::TransactionFailed;
use crate::net::sock_mgr::ManagerFailureCode::FlowSessionCommit;
use crate::net::sock_mgr::PublishedClientFlowGroupV1;
use crate::net::sock_mgr::PublishedUpdate;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::net::sock_mgr::client_flow_establishment::SocketGroupEstablishmentV1;
use crate::net::sock_mgr::error::ManagerFailureMessage;
use crate::net::sock_mgr::manager::ListenerClearPublicationInputsV1;
use crate::net::sock_mgr::manager_client_flow::ClearedGroupPublicationOutputV1;
use crate::net::sock_mgr::manager_client_flow::SocketGroupClearV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
pub(super) fn arm_publication<Resource>(
    resource: Resource,
) -> (Option<ManuallyDrop<Resource>>, bool) {
    (Some(ManuallyDrop::new(resource)), false)
}

#[must_use = "socket-group establishment must publish or roll back every physical owner"]
pub(super) struct SocketGroupEstablishmentTransactionV1<'workspace, 'manager, 'reservation, 'flow> {
    resource:
        Option<ManuallyDrop<SocketGroupEstablishmentV1<'workspace, 'manager, 'reservation, 'flow>>>,
    terminal: bool,
}

impl<'workspace, 'manager, 'reservation, 'flow>
    SocketGroupEstablishmentTransactionV1<'workspace, 'manager, 'reservation, 'flow>
{
    pub(super) fn new(
        resource: SocketGroupEstablishmentV1<'workspace, 'manager, 'reservation, 'flow>,
    ) -> Self {
        let (resource, terminal) = arm_publication(resource);
        Self { resource, terminal }
    }

    fn execute(
        mut self,
    ) -> Result<super::PublishedClientFlowGroupV1<'workspace, 'manager>, super::ManagerError> {
        let resource = self
            .resource
            .as_deref_mut()
            .ok_or_else(publication_owner_lost)?;
        for index in 0..resource.prepared.ordered.len() {
            let manager_index = resource.prepared.ordered[index];
            let listener_state = &resource.prepared.listener_states[index];
            let upstream_state = &resource.prepared.upstream_states[index];
            let published_metadata = resource.prepared.published_listener_metadata[index];
            let prepared_state_matches = {
                let manager = &resource.prepared.managers[manager_index];
                manager.client_listen.metadata == listener_state.metadata
                    && manager
                        .client_listen
                        .sock
                        .same_descriptor(&listener_state.sock)
                    && manager.upstream_state.metadata == upstream_state.metadata
                    && manager
                        .upstream_state
                        .sock
                        .same_descriptor(&upstream_state.sock)
            };
            if !prepared_state_matches {
                return Err(Poisoned {
                    authority: "client-flow prepared manager state",
                });
            }
            resource.prepared.managers[manager_index]
                .client_listen
                .metadata = published_metadata;
        }
        let manager_count = resource.prepared.ordered.len();
        for index in 0..manager_count {
            if resource.prepared.published.len() == resource.prepared.published.capacity() {
                return Err(Poisoned {
                    authority: "preallocated established publication capacity",
                });
            }
            let manager_index = resource.prepared.ordered[index];
            let capacity = resource.prepared.capacities[index].take().ok_or(Poisoned {
                authority: "prechecked version ownership",
            })?;
            let manager = &mut resource.prepared.managers[manager_index];
            let version = manager.publish_prechecked(capacity)?;
            let bundle = WorkerSocketBundleV1::from_parts(
                manager.client_listen.metadata,
                manager.client_listen.sock.clone(),
                manager.upstream_state.metadata,
                manager.upstream_state.sock.clone(),
                version,
            );
            let (listener_receiver, upstream_receiver) =
                manager.take_worker_receiver_publications();
            resource.prepared.published.push(PublishedUpdate::new(
                bundle,
                listener_receiver,
                upstream_receiver,
            ));
        }
        for index in (0..resource.prepared.topology.len()).rev() {
            if let Some(applied) = resource.prepared.applied_topology[index].take() {
                applied.commit().map_err(|_| {
                    ManagerError::io(
                        "publish applied listener topology",
                        std::io::ErrorKind::Other.into(),
                    )
                })?;
            } else {
                resource.prepared.topology[index]
                    .take()
                    .ok_or(Poisoned {
                        authority: "listener topology ownership",
                    })?
                    .commit()
                    .map_err(|_| {
                        ManagerError::io(
                            "publish listener topology reservation",
                            std::io::ErrorKind::Other.into(),
                        )
                    })?;
            }
        }
        if resource.prepared.topology.iter().any(Option::is_some) {
            return Err(Poisoned {
                authority: "establishment topology remained staged at manager commit",
            });
        }
        let claim_transaction = resource.claim_transaction.take().ok_or(Poisoned {
            authority: "bound manager claim transaction",
        })?;
        let (visibility, claim_publication) = resource
            .visibility
            .take()
            .ok_or(Poisoned {
                authority: "client-flow visibility reservation",
            })?
            .commit_established(
                resource.prepared.update.flow,
                claim_transaction.into_publication_permit(),
            )
            .map_err(|_| TransactionFailed {
                operation: "establish shared client flow",
                cause: ManagerFailureMessage::new(FlowSessionCommit),
                journal: std::mem::take(&mut resource.prepared.workspace.journal),
            })?;
        visibility.stage_for_worker_publication().map_err(|_| {
            ManagerError::io(
                "stage client-flow visibility",
                std::io::ErrorKind::Other.into(),
            )
        })?;
        claim_publication.finish();
        let resource =
            ManuallyDrop::into_inner(self.resource.take().ok_or_else(publication_owner_lost)?);
        let output = PublishedClientFlowGroupV1::new(resource.prepared);
        self.terminal = true;
        Ok(output)
    }
}

impl Drop for SocketGroupEstablishmentTransactionV1<'_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|socket-group-establishment-transaction-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(1));
        }
    }
}

#[must_use = "socket-group clearing must retire or restore every physical owner"]
pub(super) struct SocketGroupClearTransactionV1<'borrow, 'manager, 'reservation, 'flow> {
    pub(super) resource:
        Option<ManuallyDrop<SocketGroupClearV1<'borrow, 'manager, 'reservation, 'flow>>>,
    pub(super) terminal: bool,
}

impl<'borrow, 'manager, 'reservation, 'flow>
    SocketGroupClearTransactionV1<'borrow, 'manager, 'reservation, 'flow>
{
    fn execute(mut self) -> Result<ClearedGroupPublicationOutputV1, super::ManagerError> {
        let resource = self
            .resource
            .as_deref_mut()
            .ok_or_else(publication_owner_lost)?;
        if resource.listener_clear.is_none() {
            return Err(Poisoned {
                authority: "complete prepared clear publication ownership",
            });
        }
        let listener_clear = resource.listener_clear.take().ok_or(Poisoned {
            authority: "prepared listener clear transaction",
        })?;
        let (published_listener_clear, dropped_handshake) = listener_clear
            .bind_publication(ListenerClearPublicationInputsV1 {
                managers: resource.managers,
                ordered: resource.ordered,
                metadata_changed: resource.metadata_changed,
                capacities: resource.capacities,
                updates: resource.updates,
                next_changed_manager: &mut resource.next_changed_manager,
            })
            .publish()?;
        resource.dropped_handshake = Some(dropped_handshake);
        let dropped_handshake = resource.dropped_handshake.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "clear publication lost its session-reset terminal evidence",
            )
        });
        let resource =
            ManuallyDrop::into_inner(self.resource.take().ok_or_else(publication_owner_lost)?);
        drop(resource);
        let retirement = published_listener_clear.into_retirement();
        let output = ClearedGroupPublicationOutputV1 {
            dropped_handshake,
            retirement,
        };
        self.terminal = true;
        Ok(output)
    }
}

impl Drop for SocketGroupClearTransactionV1<'_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|socket-group-clear-transaction-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(2));
        }
    }
}

fn publication_owner_lost() -> super::ManagerError {
    Poisoned {
        authority: "grouped client-flow publication owner",
    }
}

pub(super) fn publish_established_group<'workspace, 'manager, 'reservation, 'flow>(
    resource: SocketGroupEstablishmentV1<'workspace, 'manager, 'reservation, 'flow>,
) -> Result<super::PublishedClientFlowGroupV1<'workspace, 'manager>, super::ManagerError> {
    SocketGroupEstablishmentTransactionV1::new(resource).execute()
}

pub(super) fn publish_cleared_group(
    resource: SocketGroupClearV1,
) -> Result<ClearedGroupPublicationOutputV1, super::ManagerError> {
    let (resource, terminal) = arm_publication(resource);
    SocketGroupClearTransactionV1 { resource, terminal }.execute()
}

pub(super) fn fail_group_publication() -> super::ManagerError {
    publish_process_fatal_static(
        "grouped client-flow publication failed after its irreversible point",
    );
    Poisoned {
        authority: "grouped client-flow publication",
    }
}

use std::mem::ManuallyDrop;
#[cfg(all(test, not(loom), not(miri)))]
mod group_publication_allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::{ClientFlowKey, SocketLegFlow};
    use crate::flow_state::PreparedClientFlowTopology;
    use crate::flow_state::{ClientFlowTransactionV1, FlowReaderLane, FlowRuntimeStateV1};
    use crate::net::sock_mgr::client_flow_establishment::SocketGroupEstablishmentV1;
    use crate::net::sock_mgr::group_publication::{
        SocketGroupClearTransactionV1, SocketGroupEstablishmentTransactionV1, arm_publication,
    };
    use crate::net::sock_mgr::manager::PreparedListenerClear;
    use crate::net::sock_mgr::manager_client_flow::SocketGroupClearV1;
    use crate::net::sock_mgr::tests::make_mgr_with_slot;
    use crate::net::sock_mgr::{ClientFlowUpdate, ClientFlowWorkspaceV1, PreparedClientFlowGroup};
    use std::net::{Ipv4Addr, SocketAddr};

    fn prepared_visibility<'transaction, 'state>(
        transaction: &'transaction mut ClientFlowTransactionV1<'state>,
    ) -> PreparedClientFlowTopology<'transaction, 'state> {
        transaction
            .reserve_topology()
            .expect("reserve exact topology")
            .socket_transitions_applied()
            .expect("record socket transition")
            .manager_state_prepared()
            .expect("record manager preparation")
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|socket-group-establishment-transaction-v1|drop"]
    fn establishment_abandonment_retains_flow_authority_without_allocation() {
        let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
        let mut flow_transaction = state.reserve_client_flow();
        let visibility = prepared_visibility(&mut flow_transaction);
        let mut workspace = ClientFlowWorkspaceV1::new(1).expect("allocate client-flow workspace");
        let mut managers = [make_mgr_with_slot(0)];
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_210));
        let update = ClientFlowUpdate {
            flow: ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client)),
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot: managers[0].socket_slot(),
            client,
        };
        let prepared = PreparedClientFlowGroup::begin(&mut workspace, &mut managers, update);
        let transaction: SocketGroupEstablishmentTransactionV1<'_, '_, '_, '_> =
            SocketGroupEstablishmentTransactionV1::new(SocketGroupEstablishmentV1 {
                prepared,
                visibility: Some(visibility),
                claim_transaction: None,
            });

        let ((), allocations) = count_allocations(|| drop(transaction));
        assert_eq!(allocations, 0, "establishment Drop allocated");
        assert!(
            state.try_topology_read(FlowReaderLane::new(0)).is_err(),
            "establishment abandonment released its exact flow authority"
        );
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|socket-group-clear-transaction-v1|drop"]
    fn clear_abandonment_retains_flow_authority_without_allocation() {
        let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
        let mut flow_transaction = state.reserve_client_flow();
        let visibility = flow_transaction
            .reserve_topology()
            .expect("reserve exact clear topology");
        let listener_clear = PreparedListenerClear::retained_for_allocation_test()
            .bind_flow_visibility(visibility)
            .expect("bind exact listener and flow publication owners");
        let mut managers = [make_mgr_with_slot(0)];
        let ordered = [0_usize];
        let metadata_changed = [false];
        let mut capacities = [None];
        let mut updates = Vec::with_capacity(1);
        let (resource, terminal) = arm_publication(SocketGroupClearV1 {
            managers: &mut managers,
            ordered: &ordered,
            metadata_changed: &metadata_changed,
            capacities: &mut capacities,
            listener_clear: Some(listener_clear),
            updates: &mut updates,
            dropped_handshake: None,
            next_changed_manager: 0,
        });
        let transaction: SocketGroupClearTransactionV1<'_, '_, '_, '_> =
            SocketGroupClearTransactionV1 { resource, terminal };

        let ((), allocations) = count_allocations(|| drop(transaction));
        assert_eq!(allocations, 0, "clear Drop allocated");
        assert!(
            state.try_topology_read(FlowReaderLane::new(0)).is_err(),
            "clear abandonment released its exact flow authority"
        );
    }
}
#[cfg(all(test, not(miri)))]
mod publication_allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::cli::MAX_WORKER_PAIRS;
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::{ClientFlowKey, SocketLegFlow};
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::SequenceResetDirectionV1;
    use crate::net::managed_socket::AssociationOperation;
    use crate::net::managed_socket::reset_topology_reservation_abandonments_v1;
    use crate::net::sock_mgr::tests::{
        PreparedSequencePairResetPublicationV1, establish_test_client_flow, make_mgr_with_slot,
    };
    use crate::net::sock_mgr::{
        ClientFlowUpdate, ClientFlowWorkspaceV1, PreparedReresolveGroupV1,
        SequencePairResetPublicationV1, SocketManager,
    };
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

    fn reset_publication(
        reset: &mut PreparedSequencePairResetPublicationV1,
    ) -> SequencePairResetPublicationV1<'_> {
        SequencePairResetPublicationV1::new(
            SequenceResetDirectionV1::new(
                &reset.client_tx_arena,
                &reset.client_rx_arena,
                &mut reset.client_tx,
                &mut reset.client_rx,
            ),
            None,
            SequenceResetDirectionV1::new(
                &reset.upstream_tx_arena,
                &reset.upstream_rx_arena,
                &mut reset.upstream_tx,
                &mut reset.upstream_rx,
            ),
        )
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-publication-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::preallocated_client_flow_publication_allocates_nothing_after_gate_closure"]
    #[doc = "pkthere-allocation-supplement|client-flow-publication-gate-v1"]
    fn preallocated_client_flow_publication_allocates_nothing_after_gate_closure() {
        let mut manager = make_mgr_with_slot(0);
        let flow_state = FlowRuntimeStateV1::new();
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_003));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        let socket_slot = manager.socket_slot();
        let mut workspace = ClientFlowWorkspaceV1::new(1).expect("preallocate workspace");
        let mut reset = PreparedSequencePairResetPublicationV1::new(&flow_state);

        let ((updates, staged), allocations) = count_allocations(|| {
            let prepared = SocketManager::prepare_client_flow_group(
                &mut workspace,
                std::slice::from_mut(&mut manager),
                std::iter::once(0),
                ClientFlowUpdate {
                    flow,
                    listener_flow: SocketLegFlow::empty(),
                    admitting_listener_slot: socket_slot,
                    client,
                },
            )
            .unwrap_or_else(|_| panic!("preallocated client-flow preparation failed"));
            let mut transaction = flow_state.reserve_client_flow();
            let publication = SocketManager::establish_client_flow_group(
                prepared,
                &mut transaction,
                None,
                reset_publication(&mut reset),
            )
            .unwrap_or_else(|_| panic!("preallocated client-flow publication failed"));
            let updates = publication
                .into_all_publications()
                .unwrap_or_else(|_| panic!("publication did not return its complete bundle"));
            let staged = transaction
                .into_staged_worker_publication()
                .unwrap_or_else(|_| panic!("publication did not stage flow visibility"));
            (updates, staged)
        });

        assert_eq!(
            allocations, 0,
            "manager publication allocated after gate closure"
        );
        assert_eq!(updates.len(), 1);
        staged
            .complete_after_worker_ack()
            .expect("complete ACK-gated flow visibility");
        drop(updates);
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-preparation-failure-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::preallocated_client_flow_preparation_rejections_allocate_nothing"]
    #[doc = "pkthere-allocation-supplement|client-flow-preparation-rejections-v1"]
    fn preallocated_client_flow_preparation_rejections_allocate_nothing() {
        struct OverlongExactIteratorV1 {
            next: usize,
        }

        impl Iterator for OverlongExactIteratorV1 {
            type Item = usize;

            fn next(&mut self) -> Option<Self::Item> {
                let value = self.next;
                self.next += 1;
                (value < 2).then_some(value)
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                (1, Some(1))
            }
        }

        impl ExactSizeIterator for OverlongExactIteratorV1 {}

        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_009));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        let update = |admitting_listener_slot| ClientFlowUpdate {
            flow,
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot,
            client,
        };

        let mut one_manager = [make_mgr_with_slot(0)];
        let mut one_workspace = ClientFlowWorkspaceV1::new(1).expect("one-slot workspace");
        let ((), empty_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut one_workspace,
                &mut one_manager,
                std::iter::empty(),
                update(0),
            ) {
                Ok(_) => panic!("empty client-flow preparation unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(empty_allocations, 0);

        let ((), missing_listener_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut one_workspace,
                &mut one_manager,
                std::iter::once(0),
                update(99),
            ) {
                Ok(_) => panic!("missing listener preparation unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(missing_listener_allocations, 0);

        let mut duplicate_managers = [make_mgr_with_slot(0), make_mgr_with_slot(0)];
        let mut duplicate_workspace = ClientFlowWorkspaceV1::new(2).expect("two-slot workspace");
        let ((), duplicate_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut duplicate_workspace,
                &mut duplicate_managers,
                [0, 1].into_iter(),
                update(0),
            ) {
                Ok(_) => panic!("duplicate socket preparation unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(duplicate_allocations, 0);

        let mut capacity_managers = [make_mgr_with_slot(0), make_mgr_with_slot(1)];
        let mut undersized_workspace = ClientFlowWorkspaceV1::new(1).expect("undersized workspace");
        let ((), capacity_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut undersized_workspace,
                &mut capacity_managers,
                [0, 1].into_iter(),
                update(0),
            ) {
                Ok(_) => panic!("undersized workspace preparation unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(capacity_allocations, 0);

        // Even an internal iterator that violates ExactSizeIterator's contract
        // cannot make preparation grow beyond the plan dimension.
        let mut overlong_managers = [make_mgr_with_slot(0), make_mgr_with_slot(1)];
        let mut bounded_workspace = ClientFlowWorkspaceV1::new(1).expect("bounded workspace");
        let ((), overlong_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut bounded_workspace,
                &mut overlong_managers,
                OverlongExactIteratorV1 { next: 0 },
                update(0),
            ) {
                Ok(_) => panic!("overlong exact iterator unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(overlong_allocations, 0);
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-preparation-capacity-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::client_flow_preparation_max_near_full_and_cleanup_allocate_nothing"]
    #[doc = "pkthere-allocation-supplement|client-flow-preparation-capacity-v1"]
    fn client_flow_preparation_max_near_full_and_cleanup_allocate_nothing() {
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_010));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        let update = |admitting_listener_slot| ClientFlowUpdate {
            flow,
            listener_flow: SocketLegFlow::empty(),
            admitting_listener_slot,
            client,
        };

        let mut near_full_managers = [make_mgr_with_slot(0)];
        let mut near_full_workspace =
            ClientFlowWorkspaceV1::new(2).expect("two-slot near-full workspace");
        let near_full_allocations = {
            let (prepared, allocations) = count_allocations(|| {
                SocketManager::prepare_client_flow_group(
                    &mut near_full_workspace,
                    &mut near_full_managers,
                    std::iter::once(0),
                    update(0),
                )
                .unwrap_or_else(|_| panic!("near-full preparation failed"))
            });
            let _prepared = prepared;
            allocations
        };
        assert_eq!(near_full_allocations, 0, "near-full preparation allocated");
        let ((), near_full_cleanup_allocations) =
            count_allocations(|| near_full_workspace.clear_values());
        assert_eq!(
            near_full_cleanup_allocations, 0,
            "explicit near-full owner finalization allocated"
        );

        let mut max_managers = [make_mgr_with_slot(0), make_mgr_with_slot(1)];
        let mut max_workspace = ClientFlowWorkspaceV1::new(2).expect("two-slot maximum workspace");
        let max_allocations = {
            let (prepared, allocations) = count_allocations(|| {
                SocketManager::prepare_client_flow_group(
                    &mut max_workspace,
                    &mut max_managers,
                    [0, 1].into_iter(),
                    update(0),
                )
                .unwrap_or_else(|_| panic!("maximum-capacity preparation failed"))
            });
            let _prepared = prepared;
            allocations
        };
        assert_eq!(max_allocations, 0, "maximum-capacity preparation allocated");
        let ((), max_cleanup_allocations) = count_allocations(|| max_workspace.clear_values());
        assert_eq!(
            max_cleanup_allocations, 0,
            "explicit maximum-capacity owner finalization allocated"
        );

        let mut oversized_managers = [
            make_mgr_with_slot(0),
            make_mgr_with_slot(1),
            make_mgr_with_slot(2),
        ];
        let mut undersized_workspace =
            ClientFlowWorkspaceV1::new(2).expect("two-slot undersized workspace");
        let ((), failure_allocations) = count_allocations(|| {
            let error = match SocketManager::prepare_client_flow_group(
                &mut undersized_workspace,
                &mut oversized_managers,
                [0, 1, 2].into_iter(),
                update(0),
            ) {
                Ok(_) => panic!("oversized preparation unexpectedly succeeded"),
                Err(error) => error,
            };
            drop(error);
        });
        assert_eq!(
            failure_allocations, 0,
            "capacity error construction or drop allocated"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-preparation-configured-maximum-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::client_flow_preparation_at_configured_manager_maximum_allocates_nothing"]
    #[doc = "pkthere-allocation-supplement|client-flow-preparation-manager-maximum-v1"]
    fn client_flow_preparation_at_configured_manager_maximum_allocates_nothing() {
        let manager_count = MAX_WORKER_PAIRS;
        let mut managers = (0..manager_count)
            .map(|index| {
                make_mgr_with_slot(
                    u32::try_from(index).unwrap_or_else(|_| panic!("manager slot exceeds u32")),
                )
            })
            .collect::<Vec<_>>();
        let mut workspace =
            ClientFlowWorkspaceV1::new(manager_count).expect("maximum manager workspace");
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_011));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));

        let allocations = {
            let (prepared, allocations) = count_allocations(|| {
                SocketManager::prepare_client_flow_group(
                    &mut workspace,
                    &mut managers,
                    0..manager_count,
                    ClientFlowUpdate {
                        flow,
                        listener_flow: SocketLegFlow::empty(),
                        admitting_listener_slot: 0,
                        client,
                    },
                )
                .unwrap_or_else(|_| panic!("configured-maximum preparation failed"))
            });
            let _prepared = prepared;
            allocations
        };
        assert_eq!(
            allocations, 0,
            "configured-maximum manager preparation reallocated"
        );
        let ((), cleanup_allocations) = count_allocations(|| workspace.clear_values());
        assert_eq!(cleanup_allocations, 0);

        workspace.retire_control_plane();
        for manager in managers {
            assert!(manager.retire_control_plane().is_ok());
        }
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-clear-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::preflighted_client_flow_clear_allocates_nothing_after_gate_closure"]
    #[doc = "pkthere-allocation-supplement|client-flow-clear-gate-v1"]
    fn preflighted_client_flow_clear_allocates_nothing_after_gate_closure() {
        reset_topology_reservation_abandonments_v1();
        let mut manager = make_mgr_with_slot(0);
        let flow_state = FlowRuntimeStateV1::new();
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_004));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        establish_test_client_flow(
            &mut manager,
            &flow_state,
            flow,
            SocketLegFlow::empty(),
            client,
        )
        .expect("establish flow before clear");

        let preflight = SocketManager::preflight_client_flow_clear(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
        )
        .expect("preallocate clear transaction");
        let mut reset = PreparedSequencePairResetPublicationV1::new(&flow_state);
        let (mut transaction, reserve_allocations) =
            count_allocations(|| flow_state.reserve_client_flow());
        let (cleared, clear_allocations) = count_allocations(|| {
            SocketManager::clear_client_flow_group_with_preflight(
                std::slice::from_mut(&mut manager),
                preflight,
                &mut transaction,
                reset_publication(&mut reset),
            )
            .unwrap_or_else(|_| panic!("preflighted clear failed"))
        });
        let (staged, staging_allocations) = count_allocations(|| {
            transaction
                .into_staged_worker_publication()
                .unwrap_or_else(|_| panic!("clear did not stage flow visibility"))
        });

        assert_eq!(reserve_allocations, 0, "flow-gate closure allocated");
        assert_eq!(
            clear_allocations, 0,
            "client-flow clear allocated after gate closure"
        );
        assert_eq!(staging_allocations, 0, "flow publication staging allocated");
        assert_eq!(cleared.updates.len(), 1);
        staged
            .complete_after_worker_ack()
            .expect("complete clear visibility after worker ACK");
        assert_eq!(
            crate::net::managed_socket::topology_reservation_abandonments_v1(),
            0,
            "successful client-flow clear ordinary-dropped an armed topology reservation"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|client-flow-clear-preflight-cancellation-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::client_flow_clear_preflight_cancellation_retires_prepared_replacements_without_allocation"]
    #[doc = "pkthere-allocation-supplement|client-flow-clear-preflight-cancellation-v1"]
    fn client_flow_clear_preflight_cancellation_retires_prepared_replacements_without_allocation() {
        let mut manager = make_mgr_with_slot(0);
        let preflight = SocketManager::preflight_client_flow_clear(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
        )
        .expect("preallocate clear transaction");

        let (result, allocations) = count_allocations(|| preflight.retire_unpublished());

        assert!(result.is_ok());
        assert_eq!(allocations, 0, "preflight cancellation allocated");
        assert!(manager.retire_control_plane().is_ok());
    }

    #[test]
    #[doc = "pkthere-evidence|reresolve-replacement-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::preflighted_listener_replacement_allocates_nothing_after_gate_closure"]
    #[doc = "pkthere-allocation-supplement|listener-replacement-gate-v1"]
    fn preflighted_listener_replacement_allocates_nothing_after_gate_closure() {
        let mut manager = make_mgr_with_slot(0);
        let preflight = SocketManager::preflight_reresolve_group_with_addresses(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
            false,
            true,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            None,
        )
        .expect("preallocate listener replacement");
        let (prepared, prepare_allocations) = count_allocations(|| {
            SocketManager::begin_reresolve_group_with_preflight(
                std::slice::from_mut(&mut manager),
                preflight,
            )
        });
        let (result, publish_allocations) =
            count_allocations(|| prepared.and_then(PreparedReresolveGroupV1::publish));
        assert_eq!(
            prepare_allocations, 0,
            "listener replacement preparation allocated after gate closure"
        );
        assert_eq!(
            publish_allocations, 0,
            "listener replacement publication allocated after gate closure"
        );
        assert_eq!(result.expect("publish listener replacement").len(), 1);
    }

    #[test]
    #[doc = "pkthere-evidence|reresolve-preflight-contention-retirement-native|MANAGER-ACK-FINALITY-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::listener_topology_contention_retires_the_prepared_replacement_before_retry"]
    #[doc = "pkthere-allocation-supplement|listener-topology-contention-retirement-v1"]
    fn listener_topology_contention_retires_the_prepared_replacement_before_retry() {
        let mut manager = make_mgr_with_slot(0);
        let preflight = SocketManager::preflight_reresolve_group_with_addresses(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
            false,
            true,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            None,
        )
        .expect("preallocate listener replacement");
        let contention = manager
            .client_listen
            .sock
            .reserve_topology(AssociationOperation::Replace)
            .expect("hold current listener topology across manager begin");

        let (result, allocations) = count_allocations(|| {
            SocketManager::begin_reresolve_group_with_preflight(
                std::slice::from_mut(&mut manager),
                preflight,
            )
        });
        assert!(
            result.is_err_and(|error| {
                error.class() == crate::runtime_support::FailureClass::RetryableContention
            }),
            "topology holder must produce retryable manager contention"
        );
        assert_eq!(allocations, 0, "contention retirement allocated");
        contention
            .rollback()
            .expect("release exact listener topology contender");

        let retry = SocketManager::preflight_reresolve_group_with_addresses(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
            false,
            true,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            None,
        )
        .expect("preallocate retry listener replacement");
        SocketManager::begin_reresolve_group_with_preflight(
            std::slice::from_mut(&mut manager),
            retry,
        )
        .and_then(PreparedReresolveGroupV1::publish)
        .expect("retry publishes after contention owner releases");
    }

    #[test]
    #[doc = "pkthere-evidence|upstream-replacement-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::group_publication::publication_allocation_tests::preflighted_upstream_replacement_allocates_nothing_after_gate_closure"]
    #[doc = "pkthere-allocation-supplement|upstream-replacement-gate-v1"]
    fn preflighted_upstream_replacement_allocates_nothing_after_gate_closure() {
        let receiver =
            UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind IPv6 upstream target");
        let target = receiver.local_addr().expect("inspect IPv6 upstream target");
        let mut manager = make_mgr_with_slot(0);
        let preflight = SocketManager::preflight_reresolve_group_with_addresses(
            std::slice::from_mut(&mut manager),
            std::iter::once(0),
            true,
            false,
            None,
            Some(target),
        )
        .expect("preallocate upstream replacement");
        let (prepared, prepare_allocations) = count_allocations(|| {
            SocketManager::begin_reresolve_group_with_preflight(
                std::slice::from_mut(&mut manager),
                preflight,
            )
        });
        let (result, publish_allocations) =
            count_allocations(|| prepared.and_then(PreparedReresolveGroupV1::publish));
        assert_eq!(
            prepare_allocations, 0,
            "upstream replacement preparation allocated after gate closure"
        );
        assert_eq!(
            publish_allocations, 0,
            "upstream replacement publication allocated after gate closure"
        );
        assert_eq!(result.expect("publish upstream replacement").len(), 1);
    }
}
