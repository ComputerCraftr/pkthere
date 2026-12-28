use super::{ManagerError, ManagerFailureCode, PublishedUpdate};
use crate::flow_claim::FlowClaimManagerTransactionV1;
use crate::flow_claim::FlowClaimV1;
use crate::flow_state::ClientFlowTopologyTransactionV1;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::PreparedClientFlowTopology;
use crate::net::managed_socket::AppliedTopologyReservationV1;
use crate::net::managed_socket::AssociationOperation;
use crate::net::managed_socket::ManagedSocketError;
use crate::net::managed_socket::TopologyReservationV1;
use crate::net::sock_mgr::RecoveryOutcome::Failed;
use crate::net::sock_mgr::RecoveryOutcome::NotRequired;
use crate::net::sock_mgr::RecoveryOutcome::Replaced;
use crate::net::sock_mgr::RecoveryOutcome::Restored;
use crate::net::sock_mgr::error::ManagerFailureMessage;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::ListenerReplacement;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::UntouchedTopologyRollback;
use crate::net::sock_mgr::error::TransactionJournalEntry;
use crate::net::sock_mgr::group_publication::{fail_group_publication, publish_established_group};
use crate::net::sock_mgr::manager::transaction_failure;
use crate::net::sock_mgr::manager_types::{
    ClientFlowSocketTransitionPhase, PreparedClientFlowGroup, PublishedClientFlowGroupV1,
    SequencePairResetPublicationV1, SocketManager,
};
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::ReceiverRole;
use crate::net::sock_mgr::state::ClientListenState;
use crate::net::sock_mgr::version::VersionCapacityGuard;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use pkthere_socket_policy::v1::ListenerLockLifecycle;
use std::io;

struct PreparedClientFlowTransition<'workspace, 'manager, 'reservation, 'flow> {
    prepared: PreparedClientFlowGroup<'workspace, 'manager>,
    visibility: Option<ClientFlowTopologyTransactionV1<'reservation, 'flow>>,
}

/// Exact failure owner for a partially acquired listener-topology group.
/// Socket reservations terminalize in reverse acquisition order while the
/// prepared flow snapshot remains bound to this same failure transaction.
#[must_use = "failed client-flow topology acquisition must terminalize every owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct FailedClientFlowTopologyAcquisitionV1<'borrow, Visibility> {
    visibility: Visibility,
    topology: &'borrow mut Vec<Option<TopologyReservationV1>>,
    source: ManagedSocketError,
}

impl<Visibility> FailedClientFlowTopologyAcquisitionV1<'_, Visibility> {
    fn terminalize(self) -> ManagerError {
        let mut rollback_failure = None;
        while let Some(reservation) = self.topology.pop().flatten() {
            if let Err(error) = reservation.rollback()
                && rollback_failure.is_none()
            {
                rollback_failure = Some(error);
            }
        }
        // Dropping this prepared token leaves its writer retained in the
        // borrowed flow transaction. Its presence here proves that retention
        // cannot happen before every socket owner has terminalized.
        let _visibility = self.visibility;
        match rollback_failure {
            Some(_) => ManagerError::Poisoned {
                authority: "shared listener topology reservation prefix rollback",
            },
            None if self.source.is_retryable_topology_contention() => {
                ManagerError::contention("reserve shared listener topology")
            }
            None => ManagerError::Poisoned {
                authority: "shared listener topology reservation acquisition",
            },
        }
    }
}

#[must_use = "the bound establishment core must consume every exact authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundClientFlowEstablishmentV1<'workspace, 'manager, 'reservation, 'flow, 'reset>
{
    prepared: PreparedClientFlowGroup<'workspace, 'manager>,
    flow_transaction: &'reservation mut ClientFlowTransactionV1<'flow>,
    protocol_reset: SequencePairResetPublicationV1<'reset>,
    claim_transaction: FlowClaimManagerTransactionV1,
}

#[must_use]
enum ClosedClientFlowEstablishmentTerminalV1<'workspace, 'manager> {
    Published(PublishedClientFlowGroupV1<'workspace, 'manager>),
    Rejected {
        error: ManagerError,
        claim_transaction: FlowClaimManagerTransactionV1,
    },
    Fatal(ManagerError),
}

impl<'workspace, 'manager> ClosedClientFlowEstablishmentTerminalV1<'workspace, 'manager> {
    fn published(publication: PublishedClientFlowGroupV1<'workspace, 'manager>) -> Self {
        Self::Published(publication)
    }

    fn rejected(error: ManagerError, claim_transaction: FlowClaimManagerTransactionV1) -> Self {
        Self::Rejected {
            error,
            claim_transaction,
        }
    }

    fn fatal(error: ManagerError) -> Self {
        Self::Fatal(error)
    }

    pub(crate) fn finish(
        self,
    ) -> Result<PublishedClientFlowGroupV1<'workspace, 'manager>, ManagerError> {
        match self {
            Self::Published(publication) => Ok(publication),
            Self::Rejected {
                error,
                claim_transaction,
            } => {
                claim_transaction.terminalize_establishment_rejection();
                Err(error)
            }
            Self::Fatal(error) => Err(error),
        }
    }
}

impl<'workspace, 'manager, 'reservation, 'flow, 'reset>
    BoundClientFlowEstablishmentV1<'workspace, 'manager, 'reservation, 'flow, 'reset>
{
    pub(crate) fn bind(
        prepared: PreparedClientFlowGroup<'workspace, 'manager>,
        flow_transaction: &'reservation mut ClientFlowTransactionV1<'flow>,
        protocol_reset: SequencePairResetPublicationV1<'reset>,
        claim_transaction: FlowClaimManagerTransactionV1,
    ) -> Self {
        Self {
            prepared,
            flow_transaction,
            protocol_reset,
            claim_transaction,
        }
    }

    pub(crate) fn execute(
        self,
    ) -> Result<PublishedClientFlowGroupV1<'workspace, 'manager>, ManagerError> {
        let Self {
            prepared,
            flow_transaction,
            protocol_reset,
            claim_transaction,
        } = self;
        execute_bound_client_flow_establishment(
            prepared,
            flow_transaction,
            protocol_reset,
            claim_transaction,
        )
        .finish()
    }
}

#[must_use]
struct FailedClientFlowRecoveryV1<'borrow> {
    managers: &'borrow mut [SocketManager],
    ordered: &'borrow [usize],
    listener_states: &'borrow [ClientListenState],
    recovery_states: &'borrow mut Vec<ClientListenState>,
    replacements: &'borrow mut Vec<bool>,
    retired_states: &'borrow mut Vec<ClientListenState>,
    receiver_retirements: &'borrow mut Vec<ReceiverPublicationRetirementV1>,
    topology: &'borrow mut [Option<TopologyReservationV1>],
    applied_topology: &'borrow mut [Option<AppliedTopologyReservationV1>],
    capacities: &'borrow mut [Option<VersionCapacityGuard>],
    transition_statuses: &'borrow [ClientFlowSocketTransitionPhase],
    journal: &'borrow mut Vec<TransactionJournalEntry>,
    failed_index: usize,
    cause: ManagerFailureMessage,
}

impl FailedClientFlowRecoveryV1<'_> {
    fn execute(self) -> Result<Vec<PublishedUpdate>, ManagerError> {
        for state in self.recovery_states.drain(..) {
            state.terminal_release();
        }
        self.recovery_states.extend_from_slice(self.listener_states);
        self.replacements.clear();
        self.replacements.resize(self.ordered.len(), false);
        for state in self.retired_states.drain(..) {
            state.terminal_release();
        }
        for retirement in self.receiver_retirements.drain(..) {
            retirement.retire_control_plane().map_err(|source| {
                ManagerError::io("retire prior recovered listener receiver", source)
            })?;
        }
        let mut cause = self.cause;
        for index in (0..self.ordered.len()).rev() {
            let state = &mut self.recovery_states[index];
            let recovery = if let Some(reservation) = self.applied_topology[index].take() {
                reservation.terminate_after_group_failure()
            } else if let Some(reservation) = self.topology[index].take() {
                reservation.rollback()
            } else {
                continue;
            };
            if recovery.is_ok() {
                self.journal[index].recovery = if index > self.failed_index
                    || self.transition_statuses[index] == ClientFlowSocketTransitionPhase::Reserved
                {
                    NotRequired
                } else {
                    Restored
                };
                continue;
            }
            if index > self.failed_index {
                cause.record_recovery_failure(UntouchedTopologyRollback);
            }
            let manager = &mut self.managers[self.ordered[index]];
            if manager
                .replace_listener_after_transition_failure(state)
                .is_ok()
            {
                self.journal[index].recovery = Replaced;
                self.journal[index].forced_replacement = true;
                self.replacements[index] = true;
            } else {
                self.journal[index].recovery = Failed;
                cause.record_recovery_failure(ListenerReplacement);
            }
        }
        for index in 0..self.ordered.len() {
            if !self.replacements[index] {
                continue;
            }
            let manager = &mut self.managers[self.ordered[index]];
            self.receiver_retirements
                .push(manager.publish_receiver_socket(
                    ReceiverRole::Listener,
                    &self.recovery_states[index].sock,
                )?);
            self.retired_states.push(std::mem::replace(
                &mut manager.client_listen,
                self.recovery_states[index].clone(),
            ));
            let capacity = self.capacities[index].take().ok_or_else(|| {
                transaction_failure(
                    "recover shared client flow",
                    ManagerFailureCode::VersionCapacityMissing,
                    std::mem::take(self.journal),
                )
            })?;
            self.journal[index].recovery_version = Some(manager.publish_prechecked(capacity)?);
        }
        for state in self.retired_states.drain(..) {
            state.terminal_release();
        }
        for retirement in self.receiver_retirements.drain(..) {
            retirement
                .retire_control_plane()
                .map_err(|source| ManagerError::io("retire recovered listener receiver", source))?;
        }
        for state in self.recovery_states.drain(..) {
            state.terminal_release();
        }
        self.replacements.clear();
        Err(ManagerError::TransactionFailed {
            operation: "establish shared client flow",
            cause,
            journal: std::mem::take(self.journal),
        })
    }
}

#[must_use]
pub(super) struct SocketGroupEstablishmentV1<'workspace, 'manager, 'reservation, 'flow> {
    pub(super) prepared: PreparedClientFlowGroup<'workspace, 'manager>,
    pub(super) visibility: Option<PreparedClientFlowTopology<'reservation, 'flow>>,
    pub(super) claim_transaction: Option<FlowClaimManagerTransactionV1>,
}

impl<'workspace, 'manager, 'reservation, 'flow>
    PreparedClientFlowTransition<'workspace, 'manager, 'reservation, 'flow>
{
    fn drained_flow_transaction(&self) -> &ClientFlowTransactionV1<'_> {
        self.visibility
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "prepared client-flow transition lost its drained flow authority",
                )
            })
            .drained_flow_transaction()
    }

    fn abort_protocol_reset_failure(&mut self) -> Result<Vec<PublishedUpdate>, ManagerError> {
        let managers = &mut *self.prepared.managers;
        let workspace = &mut *self.prepared.workspace;
        let failed_index = workspace.ordered.len().saturating_sub(1);
        FailedClientFlowRecoveryV1 {
            managers,
            ordered: &workspace.ordered,
            listener_states: &workspace.listener_states,
            recovery_states: &mut workspace.recovery_listener_states,
            replacements: &mut workspace.recovery_replacements,
            retired_states: &mut workspace.recovery_retired_states,
            receiver_retirements: &mut workspace.recovery_receiver_retirements,
            topology: &mut workspace.topology,
            applied_topology: &mut workspace.applied_topology,
            capacities: &mut workspace.capacities,
            transition_statuses: &workspace.transition_statuses,
            journal: &mut workspace.journal,
            failed_index,
            cause: ManagerFailureMessage::new(ManagerFailureCode::ProtocolReset),
        }
        .execute()
    }

    fn publish_closed_client_flow_establishment(
        mut self,
        claim_transaction: FlowClaimManagerTransactionV1,
    ) -> Result<PublishedClientFlowGroupV1<'workspace, 'manager>, ManagerError> {
        let prepared = &mut self.prepared;
        let workspace = &mut *prepared.workspace;
        let socket_applied = self
            .visibility
            .take()
            .ok_or(ManagerError::Poisoned {
                authority: "client-flow visibility reservation",
            })?
            .socket_transitions_applied()
            .map_err(|_| ManagerError::TransactionFailed {
                operation: "establish shared client flow",
                cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyAdvance),
                journal: std::mem::take(&mut workspace.journal),
            })?;
        let manager_prepared = socket_applied.manager_state_prepared().map_err(|_| {
            ManagerError::TransactionFailed {
                operation: "establish shared client flow",
                cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyAdvance),
                journal: std::mem::take(&mut workspace.journal),
            }
        })?;
        publish_established_group(SocketGroupEstablishmentV1 {
            prepared: self.prepared,
            visibility: Some(manager_prepared),
            claim_transaction: Some(claim_transaction),
        })
        .map_err(|_| fail_group_publication())
    }
}

fn begin_closed_client_flow_establishment<'workspace, 'manager, 'reservation, 'flow>(
    prepared: PreparedClientFlowGroup<'workspace, 'manager>,
    flow_transaction: &'reservation mut ClientFlowTransactionV1<'flow>,
) -> Result<PreparedClientFlowTransition<'workspace, 'manager, 'reservation, 'flow>, ManagerError> {
    if flow_transaction.is_locked()? {
        return Err(ManagerError::io(
            "establish shared client flow",
            io::Error::other("client flow is already locked"),
        ));
    }

    let update = prepared.update;
    let managers = &mut *prepared.managers;
    let workspace = &mut *prepared.workspace;
    let ordered = &workspace.ordered;
    for index in ordered.iter() {
        managers[*index].precheck_receiver_publication(ReceiverRole::Listener)?;
    }
    let prepared_visibility = flow_transaction
        .prepare_topology_reservation()
        .map_err(|_| ManagerError::TransactionFailed {
            operation: "establish shared client flow",
            cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyReservation),
            journal: Vec::new(),
        })?;

    if ordered
        .iter()
        .zip(&workspace.versions)
        .any(|(index, version)| managers[*index].version.current() != *version)
    {
        return Err(ManagerError::io(
            "establish shared client flow",
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "socket manager changed before client-flow transaction reservation",
            ),
        ));
    }
    let listener_lifecycle = workspace.listener_states[0].policy.listener_lifecycle;
    if workspace
        .listener_states
        .iter()
        .any(|state| state.policy.listener_lifecycle != listener_lifecycle)
    {
        return Err(ManagerError::io(
            "establish shared client flow",
            io::Error::other(
                "shared-flow transaction participants resolved different listener lifecycles",
            ),
        ));
    }
    if workspace
        .listener_states
        .iter()
        .zip(&workspace.listener_associations)
        .any(|(state, association)| state.sock.association() != *association)
    {
        return Err(ManagerError::io(
            "establish shared client flow",
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "listener association changed before client-flow transaction reservation",
            ),
        ));
    }
    let connected_owner_slot = listener_lifecycle
        .is_some_and(ListenerLockLifecycle::connects_after_lock)
        .then_some(update.admitting_listener_slot);
    for index in ordered.iter() {
        workspace
            .capacities
            .push(Some(managers[*index].precheck_version_capacity()?));
    }
    for state in &workspace.listener_states {
        match state.sock.reserve_topology(AssociationOperation::Connect) {
            Ok(reservation) => workspace.topology.push(Some(reservation)),
            Err(error) => {
                return Err(FailedClientFlowTopologyAcquisitionV1 {
                    visibility: prepared_visibility,
                    topology: &mut workspace.topology,
                    source: error,
                }
                .terminalize());
            }
        }
    }

    let mut failure = None;
    for (index, manager_index) in ordered.iter().enumerate() {
        let socket_slot = managers[*manager_index].socket_slot;
        let should_connect = connected_owner_slot == Some(socket_slot);
        if !matches!(
            workspace.listener_associations[index],
            crate::net::managed_socket::AssociationState::Unconnected { .. }
        ) {
            failure = Some((
                index,
                ManagerFailureMessage::new(ManagerFailureCode::ListenerReplacementInvariant),
            ));
            break;
        }
        if should_connect {
            workspace.transition_statuses[index] = ClientFlowSocketTransitionPhase::Attempted;
            workspace.journal[index].transition_attempted = true;
            let Some(topology) = workspace.topology.get_mut(index).and_then(Option::take) else {
                return Err(transaction_failure(
                    "establish shared client flow",
                    ManagerFailureCode::ListenerTopologyMissing,
                    std::mem::take(&mut workspace.journal),
                ));
            };
            match topology.attempt_connect(update.client) {
                Ok(topology) => {
                    workspace.applied_topology[index] = Some(topology);
                    workspace.transition_statuses[index] =
                        ClientFlowSocketTransitionPhase::Completed;
                    workspace.journal[index].transition_completed = true;
                }
                Err(..) => {
                    failure = Some((
                        index,
                        ManagerFailureMessage::new(ManagerFailureCode::ListenerTransition),
                    ));
                    break;
                }
            }
        }
    }

    if let Some((failed_index, cause)) = failure.take() {
        return match (FailedClientFlowRecoveryV1 {
            managers,
            ordered,
            listener_states: &workspace.listener_states,
            recovery_states: &mut workspace.recovery_listener_states,
            replacements: &mut workspace.recovery_replacements,
            retired_states: &mut workspace.recovery_retired_states,
            receiver_retirements: &mut workspace.recovery_receiver_retirements,
            topology: &mut workspace.topology,
            applied_topology: &mut workspace.applied_topology,
            capacities: &mut workspace.capacities,
            transition_statuses: &workspace.transition_statuses,
            journal: &mut workspace.journal,
            failed_index,
            cause,
        })
        .execute()
        {
            Err(error) => Err(error),
            Ok(_) => {
                publish_process_fatal_static(
                    "failed client-flow establishment unexpectedly returned usable state",
                );
                Err(ManagerError::Poisoned {
                    authority: "client-flow establishment recovery",
                })
            }
        };
    }

    let visibility =
        prepared_visibility
            .complete()
            .map_err(|_| ManagerError::TransactionFailed {
                operation: "establish shared client flow",
                cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyReservation),
                journal: Vec::new(),
            })?;
    Ok(PreparedClientFlowTransition {
        prepared,
        visibility: Some(visibility),
    })
}

fn execute_bound_client_flow_establishment<'workspace, 'manager, 'reservation, 'flow>(
    prepared: PreparedClientFlowGroup<'workspace, 'manager>,
    flow_transaction: &'reservation mut ClientFlowTransactionV1<'flow>,
    protocol_reset: SequencePairResetPublicationV1<'_>,
    claim_transaction: FlowClaimManagerTransactionV1,
) -> ClosedClientFlowEstablishmentTerminalV1<'workspace, 'manager> {
    let mut transition = match begin_closed_client_flow_establishment(prepared, flow_transaction) {
        Ok(transition) => transition,
        Err(error) => {
            return ClosedClientFlowEstablishmentTerminalV1::rejected(error, claim_transaction);
        }
    };
    match protocol_reset
        .bind_transition(transition.drained_flow_transaction())
        .execute()
    {
        Ok(()) => match transition.publish_closed_client_flow_establishment(claim_transaction) {
            Ok(publication) => ClosedClientFlowEstablishmentTerminalV1::published(publication),
            Err(error) => ClosedClientFlowEstablishmentTerminalV1::fatal(error),
        },
        Err(..) => match transition.abort_protocol_reset_failure() {
            Err(error) => {
                ClosedClientFlowEstablishmentTerminalV1::rejected(error, claim_transaction)
            }
            Ok(_) => {
                publish_process_fatal_static(
                    "client-flow transition abort returned usable manager state",
                );
                ClosedClientFlowEstablishmentTerminalV1::rejected(
                    ManagerError::Poisoned {
                        authority: "client-flow transition abort",
                    },
                    claim_transaction,
                )
            }
        },
    }
}

impl SocketManager {
    pub(crate) fn establish_client_flow_group<'workspace, 'manager>(
        prepared: PreparedClientFlowGroup<'workspace, 'manager>,
        flow_transaction: &mut ClientFlowTransactionV1<'_>,
        flow_claim: Option<FlowClaimV1>,
        protocol_reset: SequencePairResetPublicationV1<'_>,
    ) -> Result<PublishedClientFlowGroupV1<'workspace, 'manager>, ManagerError> {
        BoundClientFlowEstablishmentV1::bind(
            prepared,
            flow_transaction,
            protocol_reset,
            FlowClaimManagerTransactionV1::new(flow_claim),
        )
        .execute()
    }
}
#[cfg(all(test, not(miri)))]
mod client_flow_regressions {
    use crate::allocation_test_support::count_allocations;
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_key::{ClientFlowKey, SocketLegFlow};
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::SequenceResetDirectionV1;
    use crate::net::managed_socket::AssociationOperation::Connect;
    use crate::net::managed_socket::reset_topology_reservation_abandonments_v1;
    use crate::net::sock_mgr::tests::{
        PreparedSequencePairResetPublicationV1, establish_prepared_client_flow_transaction,
        listener_policy_connects_after_lock, make_mgr_with_slot_and_worker_policy,
    };
    use crate::net::sock_mgr::{
        ClientFlowUpdate, ClientFlowWorkspaceV1, SequencePairResetPublicationV1, SocketManager,
    };
    use pkthere_socket_policy::v1::listener_worker_socket_policy;
    use std::net::{Ipv4Addr, SocketAddr};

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
    fn shared_flow_connects_the_exact_admitting_listener_slot() {
        let worker_policy = listener_worker_socket_policy(3, true);
        let mut managers = [
            make_mgr_with_slot_and_worker_policy(0, worker_policy),
            make_mgr_with_slot_and_worker_policy(1, worker_policy),
            make_mgr_with_slot_and_worker_policy(2, worker_policy),
        ];
        let flow_state = FlowRuntimeStateV1::new();
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_003));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        let mut workspace =
            ClientFlowWorkspaceV1::new(managers.len()).expect("allocate shared-flow workspace");
        let prepared = SocketManager::prepare_client_flow_group(
            &mut workspace,
            &mut managers,
            0..3,
            ClientFlowUpdate {
                flow,
                listener_flow: SocketLegFlow::empty(),
                admitting_listener_slot: 2,
                client,
            },
        )
        .expect("prepare non-first admitting listener");
        let mut reset = PreparedSequencePairResetPublicationV1::new(&flow_state);
        let transaction = flow_state.reserve_client_flow();

        let admitting =
            establish_prepared_client_flow_transaction(&mut reset, prepared, transaction)
                .expect("publish shared flow from exact admitting listener");

        assert_eq!(
            admitting.route.listener.evidence_key.socket_slot, 2,
            "publication must return the admitting listener bundle"
        );
        for manager in &managers {
            let expects_connection = listener_policy_connects_after_lock(manager);
            assert_eq!(
                manager.test_handle_snapshot().listener_connected(),
                expects_connection && manager.socket_slot() == 2,
                "only the listener that admitted the packet may become connected; slot={}, connects_after_lock={expects_connection}",
                manager.socket_slot()
            );
        }
    }

    #[test]
    #[doc = "pkthere-evidence|shared-flow-reservation-prefix-explicit-rollback|SOCKET-RETIREMENT-TYPESTATE-001|production-core|native|net::sock_mgr::client_flow_establishment::client_flow_regressions::second_shared_listener_reservation_failure_rolls_back_the_first_without_abandonment"]
    #[doc = "pkthere-allocation-supplement|shared-flow-reservation-prefix-explicit-rollback"]
    fn second_shared_listener_reservation_failure_rolls_back_the_first_without_abandonment() {
        let worker_policy = listener_worker_socket_policy(2, true);
        let mut managers = [
            make_mgr_with_slot_and_worker_policy(0, worker_policy),
            make_mgr_with_slot_and_worker_policy(1, worker_policy),
        ];
        let contended_socket = managers[1].client_listen.sock.clone();
        let flow_state = FlowRuntimeStateV1::new();
        let client = SocketAddr::from((Ipv4Addr::LOCALHOST, 54_013));
        let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(client));
        let mut workspace =
            ClientFlowWorkspaceV1::new(managers.len()).expect("allocate shared-flow workspace");
        let prepared = SocketManager::prepare_client_flow_group(
            &mut workspace,
            &mut managers,
            0..2,
            ClientFlowUpdate {
                flow,
                listener_flow: SocketLegFlow::empty(),
                admitting_listener_slot: 0,
                client,
            },
        )
        .expect("prepare shared flow before injected second-owner contention");
        let mut transaction = flow_state.reserve_client_flow();
        let mut reset = PreparedSequencePairResetPublicationV1::new(&flow_state);
        let reset_publication = reset_publication(&mut reset);
        let (held_tx, held_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        let contention = std::thread::spawn(move || {
            let reservation = contended_socket
                .reserve_topology(Connect)
                .expect("hold second listener topology");
            held_tx.send(()).expect("publish held topology");
            release_rx.recv().expect("receive topology release");
            reservation
                .rollback()
                .expect("release injected second-listener contention");
        });
        held_rx.recv().expect("observe held second topology");
        reset_topology_reservation_abandonments_v1();
        let (result, allocations) = count_allocations(|| {
            SocketManager::establish_client_flow_group(
                prepared,
                &mut transaction,
                None,
                reset_publication,
            )
        });
        release_tx.send(()).expect("release held second topology");
        contention.join().expect("join topology contention owner");
        transaction
            .cancel_unpublished()
            .expect("release rejected flow reservation");
        assert!(
            result.is_err(),
            "second reservation contention unexpectedly published"
        );
        assert_eq!(
            allocations, 0,
            "reservation-prefix rollback allocated after topology gate closure"
        );
        assert_eq!(
            crate::net::managed_socket::topology_reservation_abandonments_v1(),
            0,
            "reservation-prefix rollback ordinary-dropped an armed topology owner"
        );
    }
}
