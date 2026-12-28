#[cfg(not(test))]
use crate::authority::group_publication_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::ClientFlowSocketTransitionsApplied;
use crate::flow_state::ClientFlowTopologyTransactionV1;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::DroppedReplyIdHandshakeV1;
use crate::flow_state::PreparedClientFlowTopology;
use crate::net::managed_socket::AppliedTopologyReservationV1;
use crate::net::managed_socket::ReplacementPublicationReservationV1;
use crate::net::managed_socket::park_topology_reservation_batch;
use crate::net::managed_socket::{
    DescriptorRetirementV1, ReplacementBoundTopologyReservationV1, TopologyReservationV1,
};
use crate::net::sock_mgr::error::ManagerFailureMessage;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::FailedTopologyFinalization;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::ListenerReplacement;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::ReplacementRollback;
use crate::net::sock_mgr::error::ManagerRecoveryFailure::RetiredTopologyFinalization;
use crate::net::sock_mgr::manager_listener_replacement::PreparedListenerReplacementV1;
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::version::VersionCapacityGuard;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_socket_policy::v1::{ListenerClearStrategy, ListenerLockLifecycle};
use std::io;
use std::mem::ManuallyDrop;

use super::{ManagerError, ManagerFailureCode, RecoveryOutcome, TransactionJournalEntry};

use crate::net::sock_mgr::receiver_slot::StagedReceiverV1;
use crate::net::sock_mgr::state::ClientListenState;

pub(super) use crate::net::sock_mgr::manager_helpers::{
    publish_socket_evidence, reserved_vec, transaction_failure, upstream_leg_flow,
};

pub(super) use crate::net::sock_mgr::manager_clear_publication::ListenerClearRetirementV1;
use crate::net::sock_mgr::manager_clear_publication::publish_listener_manager_state;
use crate::net::sock_mgr::manager_types::SocketManager;

#[must_use]
pub(super) struct ListenerClearTransactionV1 {
    state: Option<ManuallyDrop<ListenerClearWorkspaceV1>>,
    terminal: bool,
}

#[must_use = "failed listener-clear execution must retire every retained physical owner"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct FailedListenerClearExecutionV1 {
    transaction: ManuallyDrop<ListenerClearTransactionV1>,
    staged_receivers: ManuallyDrop<Vec<Option<StagedReceiverV1>>>,
}

#[must_use = "clear workspace must enter its consuming listener transaction"]
pub(super) struct ListenerClearWorkspaceV1 {
    pub(super) states: Vec<ClientListenState>,
    pub(super) was_connected: Vec<bool>,
    pub(super) topology: Vec<Option<TopologyReservationV1>>,
    pub(super) applied_topology: Vec<Option<AppliedTopologyReservationV1>>,
    pub(super) retired_topology: Vec<Option<DescriptorRetirementV1>>,
    pub(super) bound_topology: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    pub(super) journal: Vec<TransactionJournalEntry>,
    pub(super) replacements: Vec<Option<ReplacementPublicationReservationV1>>,
    pub(super) prepared_replacements: Vec<Option<PreparedListenerReplacementV1>>,
    pub(super) receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
}

#[must_use]
pub(super) struct PreparedListenerClear {
    state: Option<ManuallyDrop<PreparedListenerClearStateV1>>,
}

/// One consuming publication core for the exact listener topology and the
/// matching client-flow visibility transaction.  Binding performs the only
/// fallible flow typestate advance; callers cannot choose a sibling failure
/// terminal after socket topology has been armed.
#[must_use = "bound listener clear must publish its socket and flow owners together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundPreparedListenerClearV1<'reservation, 'flow> {
    listener: PreparedListenerClear,
    visibility: PreparedClientFlowTopology<'reservation, 'flow>,
}

#[must_use = "bound listener publication must consume socket, flow, and manager inputs together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundListenerClearPublicationV1<'reservation, 'flow, 'inputs> {
    clear: BoundPreparedListenerClearV1<'reservation, 'flow>,
    inputs: ListenerClearPublicationInputsV1<'inputs>,
}

#[must_use]
pub(super) struct PreparedListenerClearStateV1 {
    pub(super) states: Vec<ClientListenState>,
    pub(super) topology: Vec<Option<TopologyReservationV1>>,
    pub(super) applied_topology: Vec<Option<AppliedTopologyReservationV1>>,
    pub(super) retired_topology: Vec<Option<DescriptorRetirementV1>>,
    pub(super) bound_topology: Vec<Option<ReplacementBoundTopologyReservationV1>>,
    pub(super) journal: Vec<TransactionJournalEntry>,
    pub(super) replacements: Vec<Option<ReplacementPublicationReservationV1>>,
    pub(super) prepared_replacements: Vec<Option<PreparedListenerReplacementV1>>,
    pub(super) staged_receivers: Vec<Option<StagedReceiverV1>>,
    pub(super) receiver_retirements: Vec<ReceiverPublicationRetirementV1>,
    pub(super) terminal: bool,
}

#[must_use = "published listener-clear ownership must be retired after visibility publication"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(super) struct PublishedListenerClearV1 {
    state: Option<ManuallyDrop<PreparedListenerClearStateV1>>,
    topology: PublishedListenerTopologyPermitV1,
}

#[must_use = "published listener topology evidence must remain bound to the clear result"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct PublishedListenerTopologyPermitV1;

#[cfg(all(test, not(loom), not(miri)))]
impl PreparedListenerClearStateV1 {
    pub(super) fn retained_for_allocation_test() -> Self {
        Self {
            states: Vec::with_capacity(1),
            topology: Vec::with_capacity(1),
            applied_topology: Vec::with_capacity(1),
            retired_topology: Vec::with_capacity(1),
            bound_topology: Vec::with_capacity(1),
            journal: Vec::with_capacity(1),
            replacements: Vec::with_capacity(1),
            prepared_replacements: Vec::with_capacity(1),
            staged_receivers: Vec::with_capacity(1),
            receiver_retirements: Vec::with_capacity(1),
            terminal: false,
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl PreparedListenerClear {
    pub(super) fn retained_for_allocation_test() -> Self {
        Self {
            state: Some(ManuallyDrop::new(
                PreparedListenerClearStateV1::retained_for_allocation_test(),
            )),
        }
    }

    pub(super) fn abandon_fatally_for_allocation_test(self) -> Vec<TransactionJournalEntry> {
        self.abandon_fatally()
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl PublishedListenerClearV1 {
    pub(super) fn retained_for_allocation_test() -> Self {
        Self {
            state: Some(ManuallyDrop::new(
                PreparedListenerClearStateV1::retained_for_allocation_test(),
            )),
            topology: PublishedListenerTopologyPermitV1,
        }
    }
}

pub(super) struct ListenerClearPublicationInputsV1<'borrow> {
    pub(super) managers: &'borrow mut [SocketManager],
    pub(super) ordered: &'borrow [usize],
    pub(super) metadata_changed: &'borrow [bool],
    pub(super) capacities: &'borrow mut [Option<VersionCapacityGuard>],
    pub(super) updates: &'borrow mut Vec<super::PublishedUpdate>,
    pub(super) next_changed_manager: &'borrow mut usize,
}

impl ListenerClearTransactionV1 {
    pub(super) fn new(workspace: ListenerClearWorkspaceV1) -> Self {
        Self {
            state: Some(ManuallyDrop::new(workspace)),
            terminal: false,
        }
    }

    pub(super) fn execute(
        mut self,
        managers: &mut [SocketManager],
        ordered: &[usize],
        mut staged_receivers: Vec<Option<StagedReceiverV1>>,
    ) -> Result<PreparedListenerClear, ManagerError> {
        let workspace = self.state.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "listener clear transaction lost its retained workspace",
            )
        });
        let mut resources = ListenerClearResources {
            topology: &mut workspace.topology,
            applied_topology: &mut workspace.applied_topology,
            retired: &mut workspace.retired_topology,
            bound: &mut workspace.bound_topology,
            replacements: &mut workspace.replacements,
            prepared_replacements: &mut workspace.prepared_replacements,
            staged_receivers: &mut staged_receivers,
        };
        let result = apply_listener_clear_strategies(
            managers,
            ordered,
            &mut workspace.states,
            &workspace.was_connected,
            &mut workspace.journal,
            &mut resources,
        );
        if let Err(error) = result {
            return FailedListenerClearExecutionV1 {
                transaction: ManuallyDrop::new(self),
                staged_receivers: ManuallyDrop::new(staged_receivers),
            }
            .retire(error);
        }
        let workspace = ManuallyDrop::into_inner(self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "listener clear transaction lost its successful workspace",
            )
        }));
        self.terminal = true;
        Ok(PreparedListenerClear {
            state: Some(ManuallyDrop::new(PreparedListenerClearStateV1 {
                states: workspace.states,
                topology: workspace.topology,
                applied_topology: workspace.applied_topology,
                retired_topology: workspace.retired_topology,
                bound_topology: workspace.bound_topology,
                journal: workspace.journal,
                replacements: workspace.replacements,
                prepared_replacements: workspace.prepared_replacements,
                staged_receivers,
                receiver_retirements: workspace.receiver_retirements,
                terminal: false,
            })),
        })
    }
}

impl Drop for ListenerClearTransactionV1 {
    #[doc = "pkthere-allocation-owner|listener-clear-transaction-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(25));
        }
    }
}

impl FailedListenerClearExecutionV1 {
    fn retire(self, error: ManagerError) -> Result<PreparedListenerClear, ManagerError> {
        let mut transaction = ManuallyDrop::into_inner(self.transaction);
        let mut workspace =
            ManuallyDrop::into_inner(transaction.state.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "failed listener clear lost its retained workspace",
                )
            }));
        transaction.terminal = true;
        for receiver in ManuallyDrop::into_inner(self.staged_receivers)
            .into_iter()
            .rev()
            .flatten()
        {
            if receiver.retire_control_plane().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(10));
            }
        }
        for retirement in workspace.receiver_retirements.drain(..).rev() {
            if retirement.retire_control_plane().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(11));
            }
        }
        for publication in workspace.replacements.drain(..).rev().flatten() {
            if publication.cancel_before_publication().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(17));
            }
        }
        for applied in workspace.applied_topology.drain(..).rev().flatten() {
            if applied.terminate_after_group_failure().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(18));
            }
        }
        for topology in workspace.topology.drain(..).rev().flatten() {
            if topology.terminate_after_group_failure().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(19));
            }
        }
        for bound in workspace.bound_topology.drain(..).rev().flatten() {
            if bound.publish_retired().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(20));
            }
        }
        for retired in workspace.retired_topology.drain(..).rev().flatten() {
            if retired.publish_retired().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(21));
            }
        }
        for prepared in workspace.prepared_replacements.drain(..).rev().flatten() {
            if prepared.retire_unpublished().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(22));
            }
        }
        for state in workspace.states.drain(..).rev() {
            state.terminal_release();
        }
        Err(error)
    }
}

impl PreparedListenerClear {
    pub(super) fn bind_flow_visibility<'reservation, 'flow>(
        self,
        visibility: ClientFlowTopologyTransactionV1<'reservation, 'flow>,
    ) -> Result<BoundPreparedListenerClearV1<'reservation, 'flow>, ManagerError> {
        match visibility
            .socket_transitions_applied()
            .and_then(ClientFlowSocketTransitionsApplied::manager_state_prepared)
        {
            Ok(visibility) => Ok(BoundPreparedListenerClearV1 {
                listener: self,
                visibility,
            }),
            Err(..) => {
                let journal = self.abandon_fatally();
                Err(ManagerError::TransactionFailed {
                    operation: "clear shared client flow",
                    cause: ManagerFailureMessage::new(ManagerFailureCode::FlowTopologyAdvance),
                    journal,
                })
            }
        }
    }
}

impl BoundListenerClearPublicationV1<'_, '_, '_> {
    pub(super) fn publish(
        self,
    ) -> Result<(PublishedListenerClearV1, Option<DroppedReplyIdHandshakeV1>), ManagerError> {
        let BoundListenerClearPublicationV1 { clear, inputs } = self;
        let BoundPreparedListenerClearV1 {
            mut listener,
            visibility,
        } = clear;
        let state = listener.state.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("listener clear lost its retained resource state")
        });
        if let Err(error) = publish_listener_manager_state(state, inputs) {
            let _journal = listener.abandon_fatally();
            return Err(error);
        }
        let (visibility, dropped_handshake) = match visibility.commit_reset() {
            Ok(terminal) => terminal,
            Err(_) => {
                let _journal = listener.abandon_fatally();
                return Err(ManagerError::io(
                    "commit clear session visibility",
                    std::io::ErrorKind::Other.into(),
                ));
            }
        };
        if visibility.stage_for_worker_publication().is_err() {
            let _journal = listener.abandon_fatally();
            return Err(ManagerError::io(
                "stage clear flow visibility",
                std::io::ErrorKind::Other.into(),
            ));
        }
        let published = PublishedListenerClearV1 {
            state: listener.state.take(),
            topology: PublishedListenerTopologyPermitV1,
        };
        Ok((published, dropped_handshake))
    }
}

impl PreparedListenerClear {
    fn abandon_fatally(mut self) -> Vec<TransactionJournalEntry> {
        let state = self.state.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("listener clear lost its retained resource state")
        });
        if state.terminal {
            fatal_invariant_or_shutdown_static("listener clear fatal terminal was consumed twice");
        }
        // This is an explicit fatal terminal, not an ordinary Drop path.  A
        // flow-topology failure can happen after every socket topology gate is
        // armed but before manager publication.  Dropping any of those exact
        // owners would poison the socket topology a second time (and used to
        // latch socket-topology reason 2).  Consume every owner into its
        // fail-closed terminal instead.
        for publication in state.replacements.iter_mut().rev().filter_map(Option::take) {
            if publication.cancel_before_publication().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(12));
            }
        }
        for prepared in state
            .prepared_replacements
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if prepared.retire_unpublished().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(23));
            }
        }
        for applied in state
            .applied_topology
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if applied.terminate_after_group_failure().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(13));
            }
        }
        for reservation in state.topology.iter_mut().rev().filter_map(Option::take) {
            if reservation.terminate_after_group_failure().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(13));
            }
        }
        for retired in state
            .bound_topology
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if retired.publish_retired().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(14));
            }
        }
        for retired in state
            .retired_topology
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if retired.publish_retired().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(24));
            }
        }
        for receiver in state
            .staged_receivers
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if receiver.retire_control_plane().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(15));
            }
        }
        for retirement in state.receiver_retirements.drain(..).rev() {
            if retirement.retire_control_plane().is_err() {
                #[cfg(not(test))]
                latch_emergency_failure_code(group_publication_emergency_failure_code(16));
            }
        }
        for manager_state in state.states.drain(..).rev() {
            manager_state.terminal_release();
        }
        state.terminal = true;
        std::mem::take(&mut state.journal)
    }
}

impl<'reservation, 'flow> BoundPreparedListenerClearV1<'reservation, 'flow> {
    pub(super) fn drained_flow_transaction(&self) -> &ClientFlowTransactionV1<'_> {
        self.visibility.drained_flow_transaction()
    }

    pub(super) fn bind_publication<'inputs>(
        self,
        inputs: ListenerClearPublicationInputsV1<'inputs>,
    ) -> BoundListenerClearPublicationV1<'reservation, 'flow, 'inputs> {
        BoundListenerClearPublicationV1 {
            clear: self,
            inputs,
        }
    }
}

impl PublishedListenerClearV1 {
    pub(super) fn into_retirement(mut self) -> ListenerClearRetirementV1 {
        let _topology = &self.topology;
        let mut state = ManuallyDrop::into_inner(self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "published listener clear lost its retained resource state",
            )
        }));
        state.terminal = true;
        ListenerClearRetirementV1 {
            manager_states: state.states,
            receivers: state.receiver_retirements,
        }
    }
}

impl Drop for PublishedListenerClearV1 {
    #[doc = "pkthere-allocation-owner|published-listener-clear-v1|drop"]
    fn drop(&mut self) {
        if self.state.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(8));
        }
    }
}

impl Drop for PreparedListenerClear {
    #[doc = "pkthere-allocation-owner|prepared-listener-clear|drop"]
    fn drop(&mut self) {
        if self.state.as_deref().is_some_and(|state| !state.terminal) {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(7));
        }
    }
}

struct ListenerClearResources<'resources> {
    topology: &'resources mut [Option<TopologyReservationV1>],
    applied_topology: &'resources mut [Option<AppliedTopologyReservationV1>],
    retired: &'resources mut [Option<DescriptorRetirementV1>],
    bound: &'resources mut [Option<ReplacementBoundTopologyReservationV1>],
    replacements: &'resources mut [Option<ReplacementPublicationReservationV1>],
    prepared_replacements: &'resources mut [Option<PreparedListenerReplacementV1>],
    staged_receivers: &'resources mut [Option<StagedReceiverV1>],
}

fn apply_listener_clear_strategies(
    managers: &mut [SocketManager],
    ordered: &[usize],
    states: &mut [ClientListenState],
    was_connected: &[bool],
    journal: &mut Vec<TransactionJournalEntry>,
    resources: &mut ListenerClearResources<'_>,
) -> Result<(), ManagerError> {
    if let Err(error) = park_topology_reservation_batch(resources.topology) {
        return fail_listener_transition(io::Error::other(error), resources, journal);
    }
    // Retire every listener that requires replacement before binding any new
    // member of the reuse-port group. Interleaving retirement and bind leaves
    // Darwin with a mixture of old connected PCBs and a new same-bind member,
    // which can intermittently reject the first replacement with EADDRINUSE.
    // Every topology gate is already closed, so this remains one fail-closed
    // group transaction with no packet-visible intermediate state.
    for index in 0..ordered.len() {
        let lifecycle = states[index].policy.listener_lifecycle;
        let replace_on_clear = matches!(
            lifecycle,
            Some(ListenerLockLifecycle::StayUnconnectedReplaceOnClear)
                | Some(ListenerLockLifecycle::Connected {
                    clear: ListenerClearStrategy::ReplaceOwnerSameBind,
                })
        );
        if !replace_on_clear {
            continue;
        }
        journal[index].transition_attempted = true;
        let result = resources
            .topology
            .get_mut(index)
            .and_then(Option::take)
            .ok_or_else(|| {
                io::Error::other("listener replacement lost its old topology reservation")
            })
            .and_then(|reservation| {
                reservation
                    .into_retired_for_replacement()
                    .map_err(io::Error::other)
            });
        match result {
            Ok(reservation) => resources.retired[index] = Some(reservation),
            Err(error) => {
                journal[index].recovery = RecoveryOutcome::Failed;
                return fail_listener_retirement(error, resources, journal);
            }
        }
    }
    for index in 0..ordered.len() {
        let lifecycle = states[index].policy.listener_lifecycle;
        let replace_on_clear = matches!(
            lifecycle,
            Some(ListenerLockLifecycle::StayUnconnectedReplaceOnClear)
                | Some(ListenerLockLifecycle::Connected {
                    clear: ListenerClearStrategy::ReplaceOwnerSameBind,
                })
        );
        let descriptor_retired = resources
            .retired
            .get(index)
            .and_then(Option::as_ref)
            .is_some();
        if replace_on_clear && !descriptor_retired {
            journal[index].recovery = RecoveryOutcome::Failed;
            return fail_listener_replacement_invariant(resources, journal);
        }
    }

    for index in 0..ordered.len() {
        let state = &mut states[index];
        let lifecycle = state.policy.listener_lifecycle;
        let replace_on_clear = matches!(
            lifecycle,
            Some(ListenerLockLifecycle::StayUnconnectedReplaceOnClear)
                | Some(ListenerLockLifecycle::Connected {
                    clear: ListenerClearStrategy::ReplaceOwnerSameBind,
                })
        );
        if !was_connected[index] && !replace_on_clear {
            continue;
        }
        if !replace_on_clear {
            journal[index].transition_attempted = true;
        }
        let result = match lifecycle {
            Some(ListenerLockLifecycle::StayUnconnectedReplaceOnClear)
            | Some(ListenerLockLifecycle::Connected {
                clear: ListenerClearStrategy::ReplaceOwnerSameBind,
            }) => resources.prepared_replacements[index]
                .take()
                .ok_or_else(|| io::Error::other("listener clear lost its prepared replacement"))
                .and_then(|prepared| {
                    managers[ordered[index]].build_listener_replacement_on_clear(state, prepared)
                })
                .and_then(|(publication_gate, staged_receiver)| {
                    let retired = resources.retired[index].take().ok_or_else(|| {
                        io::Error::other("listener replacement lost retired topology ownership")
                    })?;
                    resources.bound[index] = Some(
                        retired
                            .record_replacement_bound(&publication_gate)
                            .map_err(io::Error::other)?,
                    );
                    resources.replacements[index] = Some(publication_gate);
                    resources.staged_receivers[index] = Some(staged_receiver);
                    journal[index].recovery = RecoveryOutcome::Replaced;
                    journal[index].forced_replacement = true;
                    Ok(())
                }),
            Some(ListenerLockLifecycle::Connected {
                clear: ListenerClearStrategy::DisconnectToOriginalBind,
            }) => match resources.topology.get_mut(index).and_then(Option::take) {
                Some(reservation) => match reservation.attempt_disconnect() {
                    Ok(reservation) => {
                        resources.applied_topology[index] = Some(reservation);
                        Ok(())
                    }
                    Err(error) => Err(io::Error::other(error)),
                },
                None => Err(io::Error::other(
                    "listener clear lost its topology reservation",
                )),
            },
            Some(ListenerLockLifecycle::Connected {
                clear: ListenerClearStrategy::ProcessExit,
            }) => Err(io::Error::other(
                "listener clear was requested for a process-exit-only connected socket",
            )),
            Some(ListenerLockLifecycle::StayUnconnected) | None => {
                if was_connected[index] {
                    Err(io::Error::other(
                        "listener was connected despite a stay-unconnected lifecycle policy",
                    ))
                } else {
                    Ok(())
                }
            }
        };
        match result {
            Ok(()) => journal[index].transition_completed = true,
            Err(error) => {
                journal[index].recovery = RecoveryOutcome::Failed;
                return fail_listener_transition(error, resources, journal);
            }
        }
    }
    if let Err(error) = park_topology_reservation_batch(resources.replacements) {
        return fail_listener_transition(io::Error::other(error), resources, journal);
    }
    Ok(())
}

fn fail_listener_retirement(
    error: io::Error,
    resources: &mut ListenerClearResources<'_>,
    journal: &mut Vec<TransactionJournalEntry>,
) -> Result<(), ManagerError> {
    FailedListenerClearV1::retirement(error, resources, journal).finalize()
}

fn fail_listener_replacement_invariant(
    resources: &mut ListenerClearResources<'_>,
    journal: &mut Vec<TransactionJournalEntry>,
) -> Result<(), ManagerError> {
    FailedListenerClearV1::replacement_invariant(resources, journal).finalize()
}

fn fail_listener_transition(
    error: io::Error,
    resources: &mut ListenerClearResources<'_>,
    journal: &mut Vec<TransactionJournalEntry>,
) -> Result<(), ManagerError> {
    FailedListenerClearV1::transition(error, resources, journal).finalize()
}

#[must_use = "listener-clear failure ownership must be finalized exactly once"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct FailedListenerClearV1<'transaction, 'resources> {
    cause: ManagerFailureMessage,
    resources: &'transaction mut ListenerClearResources<'resources>,
    journal: &'transaction mut Vec<TransactionJournalEntry>,
}

impl<'transaction, 'resources> FailedListenerClearV1<'transaction, 'resources> {
    fn retirement(
        error: io::Error,
        resources: &'transaction mut ListenerClearResources<'resources>,
        journal: &'transaction mut Vec<TransactionJournalEntry>,
    ) -> Self {
        Self {
            cause: ManagerFailureMessage::with_io_error(
                ManagerFailureCode::ListenerRetirement,
                &error,
            ),
            resources,
            journal,
        }
    }

    fn replacement_invariant(
        resources: &'transaction mut ListenerClearResources<'resources>,
        journal: &'transaction mut Vec<TransactionJournalEntry>,
    ) -> Self {
        Self {
            cause: ManagerFailureMessage::new(ManagerFailureCode::ListenerReplacementInvariant),
            resources,
            journal,
        }
    }

    fn transition(
        error: io::Error,
        resources: &'transaction mut ListenerClearResources<'resources>,
        journal: &'transaction mut Vec<TransactionJournalEntry>,
    ) -> Self {
        Self {
            cause: ManagerFailureMessage::with_io_error(
                ManagerFailureCode::ListenerTransition,
                &error,
            ),
            resources,
            journal,
        }
    }

    fn finalize(mut self) -> Result<(), ManagerError> {
        for prepared in self
            .resources
            .prepared_replacements
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if prepared.retire_unpublished().is_err() {
                self.cause.record_recovery_failure(ListenerReplacement);
            }
        }
        for reservation in self
            .resources
            .replacements
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if reservation.cancel_before_publication().is_err() {
                self.cause.record_recovery_failure(ReplacementRollback);
            }
        }
        for reservation in self
            .resources
            .retired
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if reservation.publish_retired().is_err() {
                self.cause
                    .record_recovery_failure(RetiredTopologyFinalization);
            }
        }
        for reservation in self
            .resources
            .bound
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if reservation.publish_retired().is_err() {
                self.cause
                    .record_recovery_failure(RetiredTopologyFinalization);
            }
        }
        // Failure may interrupt the transition between owner lanes. Consume
        // each live physical owner, without assuming sibling lane lengths or
        // allowing one occupied lane to hide another during fatal finality.
        for applied in self
            .resources
            .applied_topology
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if applied.terminate_after_group_failure().is_err() {
                self.cause
                    .record_recovery_failure(FailedTopologyFinalization);
            }
        }
        for reservation in self
            .resources
            .topology
            .iter_mut()
            .rev()
            .filter_map(Option::take)
        {
            if reservation.terminate_after_group_failure().is_err() {
                self.cause
                    .record_recovery_failure(FailedTopologyFinalization);
            }
        }
        Err(ManagerError::TransactionFailed {
            operation: "clear shared client flow",
            cause: self.cause,
            journal: std::mem::take(self.journal),
        })
    }
}
#[cfg(all(test, not(loom), not(miri)))]
mod manager_allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::net::managed_socket::{
        AssociationOperation, AssociationState, reset_topology_reservation_abandonments_v1,
        topology_reservation_abandonments_v1,
    };
    use crate::net::sock_mgr::error::ManagerRecoveryFailure::FailedTopologyFinalization;
    use crate::net::sock_mgr::error::{ManagerError, ManagerFailureCode, ManagerFailureMessage};
    use crate::net::sock_mgr::manager::{
        ListenerClearResources, ListenerClearTransactionV1, ListenerClearWorkspaceV1,
        PreparedListenerClear, PublishedListenerClearV1, fail_listener_transition,
    };
    use crate::net::sock_mgr::tests::make_mgr_with_slot;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    #[doc = "pkthere-allocation-evidence|listener-clear-transaction-v1|drop"]
    fn listener_clear_transaction_abandonment_is_allocation_free_and_retains_workspace() {
        let owner = ListenerClearTransactionV1::new(ListenerClearWorkspaceV1 {
            states: Vec::new(),
            was_connected: Vec::new(),
            topology: Vec::new(),
            applied_topology: Vec::new(),
            retired_topology: Vec::new(),
            bound_topology: Vec::new(),
            journal: Vec::new(),
            replacements: Vec::new(),
            prepared_replacements: Vec::new(),
            receiver_retirements: Vec::new(),
        });
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "listener-clear transaction Drop allocated");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|prepared-listener-clear|drop"]
    fn prepared_listener_clear_abandonment_is_allocation_free_and_retains_resource_state() {
        let owner = PreparedListenerClear::retained_for_allocation_test();
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "prepared listener-clear Drop allocated");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|published-listener-clear-v1|drop"]
    fn published_listener_clear_abandonment_is_allocation_free_and_retains_resource_state() {
        let owner = PublishedListenerClearV1::retained_for_allocation_test();
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "published listener-clear Drop allocated");
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|prepared-listener-clear-fatal-terminal-v1"]
    #[doc = "pkthere-evidence|listener-clear-fatal-terminal-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::sock_mgr::manager::manager_allocation_tests::prepared_listener_clear_fatal_terminal_explicitly_retires_without_allocation"]
    fn prepared_listener_clear_fatal_terminal_explicitly_retires_without_allocation() {
        let owner = PreparedListenerClear::retained_for_allocation_test();
        let (journal, allocations) =
            count_allocations(|| owner.abandon_fatally_for_allocation_test());

        assert_eq!(allocations, 0, "listener-clear fatal terminal allocated");
        assert!(
            journal.is_empty(),
            "empty retained fixture published a journal"
        );
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|failed-clear-owner-finality-v1"]
    fn failed_clear_consumes_unequal_owner_lanes_without_masking_transition_error() {
        // Exercise the actual fatal core with both partially populated lanes
        // and two live owners at the same ordinal in different lanes. These
        // are error-core fixtures, not valid successful preflight dimensions.
        for (unapplied, applied) in [(true, false), (false, true), (true, true)] {
            reset_topology_reservation_abandonments_v1();
            let first = make_mgr_with_slot(0);
            let second = make_mgr_with_slot(1);
            let mut topology = Vec::new();
            if unapplied {
                topology.push(Some(
                    first
                        .client_listen
                        .sock
                        .reserve_topology(AssociationOperation::PublishMetadata)
                        .expect("reserve unapplied physical owner"),
                ));
            }
            let mut applied_topology = Vec::new();
            if applied {
                applied_topology.push(Some(
                    second
                        .client_listen
                        .sock
                        .reserve_topology(AssociationOperation::Connect)
                        .expect("reserve applied physical owner")
                        .attempt_connect(SocketAddr::from((Ipv4Addr::LOCALHOST, 54_017)))
                        .expect("apply real socket connection"),
                ));
            }
            let mut resources = ListenerClearResources {
                topology: &mut topology,
                applied_topology: &mut applied_topology,
                retired: &mut [],
                bound: &mut [],
                replacements: &mut [],
                prepared_replacements: &mut [],
                staged_receivers: &mut [],
            };
            let original = io::Error::from_raw_os_error(13);
            let mut expected = ManagerFailureMessage::with_io_error(
                ManagerFailureCode::ListenerTransition,
                &original,
            );
            let (result, allocations) = count_allocations(|| {
                fail_listener_transition(original, &mut resources, &mut Vec::new())
            });
            let Err(ManagerError::TransactionFailed { cause, journal, .. }) = result else {
                panic!("failure finality must preserve a typed transition error");
            };
            // A real UDP backend may lose its bind while rolling back connect.
            // That exact secondary failure must retire the socket and retain
            // the original transition error, not be mistaken for a clean undo.
            if matches!(
                second.client_listen.sock.association(),
                AssociationState::Retired { .. }
            ) {
                expected.record_recovery_failure(FailedTopologyFinalization);
            }
            assert_eq!(cause, expected);
            assert!(journal.is_empty());
            assert_eq!(allocations, 0, "failure finality allocated");
            assert!(topology.iter().all(Option::is_none));
            assert!(applied_topology.iter().all(Option::is_none));
            assert_eq!(topology_reservation_abandonments_v1(), 0);
            first.retire_control_plane().expect("retire first manager");
            second
                .retire_control_plane()
                .expect("retire second manager");
        }
    }
}
