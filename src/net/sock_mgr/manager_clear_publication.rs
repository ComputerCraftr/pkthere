use super::ManagerError;
use crate::flow_key::SocketLegFlow;
use crate::net::sock_mgr::PublishedUpdate;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::net::sock_mgr::manager::{
    ListenerClearPublicationInputsV1, PreparedListenerClearStateV1,
};
use crate::net::sock_mgr::receiver_slot::ReceiverPublicationRetirementV1;
use crate::net::sock_mgr::receiver_slot::ReceiverRole;
use crate::net::sock_mgr::state::ClientListenState;
use std::io;

#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(super) struct ListenerClearRetirementV1 {
    pub(super) manager_states: Vec<ClientListenState>,
    pub(super) receivers: Vec<ReceiverPublicationRetirementV1>,
}

impl ListenerClearRetirementV1 {
    pub(super) fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            manager_states,
            receivers,
        } = self;
        let mut first_error = None;
        for retirement in receivers {
            if let Err(error) = retirement.retire_control_plane()
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for state in manager_states {
            state.terminal_release();
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

pub(super) fn publish_listener_manager_state(
    state: &mut PreparedListenerClearStateV1,
    inputs: ListenerClearPublicationInputsV1<'_>,
) -> Result<(), ManagerError> {
    let receiver_changed = state.bound_topology.iter().any(Option::is_some);
    if receiver_changed {
        for index in 0..inputs.ordered.len() {
            if state.bound_topology[index].is_none() {
                continue;
            }
            let receiver = state.staged_receivers[index]
                .take()
                .ok_or(ManagerError::Poisoned {
                    authority: "staged listener receiver publication",
                })?;
            if state.receiver_retirements.len() == state.receiver_retirements.capacity() {
                return Err(ManagerError::Poisoned {
                    authority: "preallocated receiver retirement capacity",
                });
            }
            let manager = &mut inputs.managers[inputs.ordered[index]];
            let retirement = manager.publish_staged_receiver(
                ReceiverRole::Listener,
                &state.states[index].sock,
                receiver,
            )?;
            state.receiver_retirements.push(retirement);
            std::mem::swap(&mut manager.client_listen, &mut state.states[index]);
        }
    }

    let manager_count = inputs
        .metadata_changed
        .iter()
        .enumerate()
        .filter(|(index, changed)| **changed || state.bound_topology[*index].is_some())
        .count();
    if manager_count != 0 {
        for index in inputs.ordered.iter().copied() {
            inputs.managers[index].client_listen.flow = None;
            inputs.managers[index].client_listen.listener_flow = SocketLegFlow::empty();
        }
    }
    for publication_index in 0..manager_count {
        if inputs.updates.len() == inputs.updates.capacity() {
            return Err(ManagerError::Poisoned {
                authority: "preallocated clear publication capacity",
            });
        }
        let index = (*inputs.next_changed_manager..inputs.ordered.len())
            .find(|index| inputs.metadata_changed[*index] || state.bound_topology[*index].is_some())
            .ok_or(ManagerError::Poisoned {
                authority: "changed manager publication index",
            })?;
        if publication_index != index {
            return Err(ManagerError::Poisoned {
                authority: "changed manager publication index mismatch",
            });
        }
        *inputs.next_changed_manager = index + 1;
        let replacement_committed = state.bound_topology[index].is_some();
        let capacity = inputs.capacities[index]
            .take()
            .ok_or(ManagerError::Poisoned {
                authority: "changed manager version capacity",
            })?;
        let manager_index = inputs.ordered[index];
        let version = inputs.managers[manager_index].publish_prechecked(capacity)?;
        if replacement_committed {
            state.journal[index].recovery_version = Some(version);
        }
        let manager = &mut inputs.managers[manager_index];
        let handles = WorkerSocketBundleV1::from_parts(
            manager.client_listen.metadata,
            manager.client_listen.sock.clone(),
            manager.upstream_state.metadata,
            manager.upstream_state.sock.clone(),
            version,
        );
        let (listener_receiver, upstream_receiver) = manager.take_worker_receiver_publications();
        inputs.updates.push(PublishedUpdate::new(
            handles,
            listener_receiver,
            upstream_receiver,
        ));
    }

    publish_listener_topology(state)
}

fn publish_listener_topology(state: &mut PreparedListenerClearStateV1) -> Result<(), ManagerError> {
    let mut unexpected_residual = false;
    for prepared in state
        .prepared_replacements
        .iter_mut()
        .rev()
        .filter_map(Option::take)
    {
        unexpected_residual = true;
        prepared.retire_unpublished().map_err(|_| {
            ManagerError::io(
                "retire residual prepared listener replacement",
                io::ErrorKind::Other.into(),
            )
        })?;
    }
    for retired in state
        .retired_topology
        .iter_mut()
        .rev()
        .filter_map(Option::take)
    {
        unexpected_residual = true;
        retired.publish_retired().map_err(|_| {
            ManagerError::io(
                "publish residual retired listener topology",
                io::ErrorKind::Other.into(),
            )
        })?;
    }
    if unexpected_residual {
        return Err(ManagerError::Poisoned {
            authority: "listener clear retained an unbound success-path owner",
        });
    }
    for publication_gate in state.replacements.iter_mut().rev().filter_map(Option::take) {
        publication_gate.publish().map_err(|_| {
            ManagerError::io(
                "publish replacement activation",
                io::ErrorKind::Other.into(),
            )
        })?;
    }
    for index in (0..state.topology.len()).rev() {
        if let Some(retired) = state.bound_topology.get_mut(index).and_then(Option::take) {
            if state.topology.get(index).is_some_and(Option::is_some)
                || state
                    .applied_topology
                    .get(index)
                    .is_some_and(Option::is_some)
            {
                state.bound_topology[index] = Some(retired);
                return Err(ManagerError::Poisoned {
                    authority: "overlapping listener topology publication owners",
                });
            }
            retired.publish_retired().map_err(|_| {
                ManagerError::io(
                    "publish retired listener topology",
                    io::ErrorKind::Other.into(),
                )
            })?;
        } else if let Some(applied) = state.applied_topology.get_mut(index).and_then(Option::take) {
            applied.commit().map_err(|_| {
                ManagerError::io(
                    "publish applied listener topology",
                    io::ErrorKind::Other.into(),
                )
            })?;
        } else {
            state.topology[index]
                .take()
                .ok_or(ManagerError::Poisoned {
                    authority: "listener topology reservation publication",
                })?
                .commit()
                .map_err(|_| {
                    ManagerError::io(
                        "publish listener topology reservation",
                        io::ErrorKind::Other.into(),
                    )
                })?;
        }
    }
    if state.topology.iter().any(Option::is_some)
        || state.applied_topology.iter().any(Option::is_some)
        || state.bound_topology.iter().any(Option::is_some)
        || state.replacements.iter().any(Option::is_some)
        || state.retired_topology.iter().any(Option::is_some)
        || state.prepared_replacements.iter().any(Option::is_some)
    {
        return Err(ManagerError::Poisoned {
            authority: "listener topology publication remained armed",
        });
    }
    Ok(())
}
