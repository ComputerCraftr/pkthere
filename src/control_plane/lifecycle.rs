use crate::cli::MAX_WORKER_PAIRS;
use crate::cli::{RuntimeConfig, WorkerFlowMode};
use crate::control_plane::PreparedTopologyBundleV1;
use crate::control_plane::reresolve_publication::{
    ReresolveFlowVisibility, ReresolvePublicationError, ReresolveVisibility,
};
use crate::flow_state::ClientFlowSocketTransitionsApplied;
use crate::flow_state::FlowAuthorityError::{Reservation, Topology};
use crate::flow_state::FlowTopologyError::OwnershipLost;
use crate::flow_state::StagedClientFlowPublicationV1;
use crate::flow_state::{ClientFlowTransactionV1, FlowRuntimeStateV1};
use crate::net::sock_mgr::{ManagerError, ReresolveSummary, SocketManager};
use crate::runtime_support::{
    RuntimeFailure, ShutdownControllerV1, fatal_invariant_or_shutdown_static, publish_process_fatal,
};
use std::sync::Arc;

pub(super) use super::publication::watchdog::{
    service_watchdog_control_plane_v1, watchdog_deadline_for_flow_v1,
};

#[must_use = "maintenance repair authority must be consumed by the control-plane operation"]
pub(crate) struct MaintenanceRepairPermitV1 {
    _sealed: (),
}

impl MaintenanceRepairPermitV1 {
    pub(super) const fn new() -> Self {
        Self { _sealed: () }
    }

    #[cfg(test)]
    pub(crate) const fn for_test() -> Self {
        Self::new()
    }

    pub(crate) const fn consume(self) {}
}

/// Sealed authority for interrupting payload-free worker polls after the
/// control plane has staged physical resource publication.
#[must_use = "worker wake authority must be consumed by the control-plane operation"]
pub(crate) struct WorkerControlWakePermitV1 {
    _sealed: std::marker::PhantomData<fn() -> ()>,
}

impl WorkerControlWakePermitV1 {
    pub(crate) const fn new() -> Self {
        Self {
            _sealed: std::marker::PhantomData,
        }
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) const fn for_test() -> Self {
        Self::new()
    }

    pub(crate) const fn consume(self) {}
}

#[must_use]
pub(crate) struct StagedReresolvePublicationV1 {
    pub(crate) summaries: Vec<ReresolveSummary>,
    pub(crate) flows: Vec<StagedClientFlowPublicationV1<'static>>,
    pub(crate) packet_retirement_flows: Vec<usize>,
}

struct ReresolveOperationV1<'a> {
    cfg: &'a RuntimeConfig,
    sock_mgrs: &'a mut [SocketManager],
    flow_states: &'a [Arc<FlowRuntimeStateV1>],
    allow_upstream: bool,
    allow_listen_rebind: bool,
    listen_addr: Option<std::net::SocketAddr>,
    upstream_addr: Option<std::net::SocketAddr>,
}

fn reresolve_all(
    operation: ReresolveOperationV1<'_>,
) -> Result<StagedReresolvePublicationV1, ManagerError> {
    let ReresolveOperationV1 {
        cfg,
        sock_mgrs,
        flow_states,
        allow_upstream,
        allow_listen_rebind,
        listen_addr,
        upstream_addr,
    } = operation;
    let manager_count = sock_mgrs.len();
    let mut manager_preflight = Some(SocketManager::preflight_reresolve_group_with_addresses(
        sock_mgrs,
        0..manager_count,
        allow_upstream,
        allow_listen_rebind,
        listen_addr,
        upstream_addr,
    )?);
    let mut unique_flow_states = Vec::<&Arc<FlowRuntimeStateV1>>::with_capacity(MAX_WORKER_PAIRS);
    for state in flow_states {
        if !unique_flow_states
            .iter()
            .any(|existing| Arc::ptr_eq(existing, state))
        {
            unique_flow_states.push(state);
        }
    }
    let mut flow_transactions = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut prepared_topology = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut visibility = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut prepared_visibility = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut final_visibility = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut packet_retirement_flows = Vec::with_capacity(MAX_WORKER_PAIRS);
    let mut staged_flows = Vec::with_capacity(MAX_WORKER_PAIRS);
    for state in &unique_flow_states {
        match state.try_reserve_client_flow_owned() {
            Ok(transaction) => flow_transactions.push(transaction),
            Err(cause) => {
                let error = ManagerError::Reservation {
                    operation: "reserve flow for grouped re-resolution",
                    cause,
                };
                let flow_cleanup = cancel_unpublished_reresolve_flows(flow_transactions);
                let manager_cleanup = manager_preflight
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "re-resolution lost manager preflight before flow reservation cleanup",
                        )
                    })
                    .retire_unpublished();
                return combine_reresolve_prebegin_cleanup(error, flow_cleanup, manager_cleanup);
            }
        }
    }
    for transaction in &mut flow_transactions {
        match transaction.prepare_topology_reservation() {
            Ok(prepared) => prepared_topology.push(prepared),
            Err(cause) => {
                let error = ManagerError::FlowTopology {
                    operation: "prepare re-resolution flow visibility",
                    cause,
                };
                drop(prepared_topology);
                let flow_cleanup = cancel_unpublished_reresolve_flows(flow_transactions);
                let manager_cleanup = manager_preflight
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "re-resolution lost manager preflight before topology cleanup",
                        )
                    })
                    .retire_unpublished();
                return combine_reresolve_prebegin_cleanup(error, flow_cleanup, manager_cleanup);
            }
        }
    }
    // Do not move the topology writer out of its exact outer flow owner until
    // every fallible manager reservation has succeeded.  A retryable manager
    // contention is therefore terminalized by dropping only these preparatory
    // borrows and explicitly cancelling the still-complete outer transactions;
    // it can never reach the fail-closed topology-writer abandonment Drop.
    let transition = match SocketManager::begin_reresolve_group_with_preflight(
        sock_mgrs,
        manager_preflight.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "re-resolution lost manager preflight before manager reservation",
            )
        }),
    ) {
        Ok(transition) => transition,
        Err(error) => {
            drop(prepared_topology);
            return match cancel_unpublished_reresolve_flows(flow_transactions) {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(cleanup_error),
            };
        }
    };
    for prepared in prepared_topology {
        visibility.push(
            prepared
                .complete()
                .map_err(|error| ManagerError::FlowTopology {
                    operation: "reserve re-resolution flow visibility",
                    cause: error,
                })?,
        );
    }
    for reservation in visibility {
        prepared_visibility.push(
            reservation
                .socket_transitions_applied()
                .and_then(ClientFlowSocketTransitionsApplied::manager_state_prepared)
                .map_err(|error| ManagerError::FlowTopology {
                    operation: "stage re-resolution flow visibility",
                    cause: error,
                })?,
        );
    }
    for (worker_pair, reservation) in prepared_visibility.into_iter().enumerate() {
        let summary = if cfg.worker_flow_mode == WorkerFlowMode::SharedFlow {
            transition
                .summaries()
                .iter()
                .find(|summary| summary.listener_replaced())
        } else {
            transition.summaries().iter().find(|summary| {
                summary.listener_replaced()
                    && usize::try_from(summary.socket_slot) == Ok(worker_pair)
            })
        };
        if summary.is_none() {
            final_visibility.push(ReresolveVisibility::Manager(reservation));
            continue;
        }
        let (committed, reset) =
            reservation
                .commit_reset()
                .map_err(|error| ManagerError::FlowTopology {
                    operation: "commit re-resolution session visibility",
                    cause: match error {
                        Topology(cause) => cause,
                        Reservation(_) => OwnershipLost,
                    },
                })?;
        if reset.is_some() {
            packet_retirement_flows.push(worker_pair);
        }
        final_visibility.push(ReresolveVisibility::Committed(committed));
    }
    let summaries = ReresolveFlowVisibility::new(final_visibility)
        .bind_manager(transition)
        .publish()
    .map_err(|error| match error {
        ReresolvePublicationError::Manager(error) => error,
        ReresolvePublicationError::FlowAfterManager(cause) => {
            publish_process_fatal(format_args!(
                "re-resolution flow visibility staging failed after manager publication: {cause}"
            ));
            ManagerError::FlowTopology {
                operation: "stage re-resolution flow visibility",
                cause,
            }
        }
    })?;
    for summary in &summaries {
        if let Some(manager) = sock_mgrs
            .iter()
            .find(|manager| manager.socket_slot() == summary.socket_slot)
        {
            manager.log_reresolve_summary(summary);
        }
    }
    for flow in flow_transactions {
        staged_flows.push(flow.into_staged_worker_publication().map_err(|error| {
            ManagerError::FlowTopology {
                operation: "seal re-resolution worker publication",
                cause: match error {
                    Topology(cause) => cause,
                    Reservation(_) => OwnershipLost,
                },
            }
        })?);
    }
    Ok(StagedReresolvePublicationV1 {
        summaries,
        flows: staged_flows,
        packet_retirement_flows,
    })
}

fn combine_reresolve_prebegin_cleanup(
    original: ManagerError,
    flow_cleanup: Result<(), ManagerError>,
    manager_cleanup: Result<(), ManagerError>,
) -> Result<StagedReresolvePublicationV1, ManagerError> {
    match (flow_cleanup, manager_cleanup) {
        (Ok(()), Ok(())) => Err(original),
        (Err(error), _) | (Ok(()), Err(error)) => Err(error),
    }
}

/// Consumes every exact outer flow authority on a recoverable pre-publication
/// failure.  Cleanup is exhaustive: one damaged participant cannot make later
/// participants fall through the latch-only abandonment `Drop`.
fn cancel_unpublished_reresolve_flows(
    flow_transactions: Vec<ClientFlowTransactionV1<'static>>,
) -> Result<(), ManagerError> {
    let mut first_error = None;
    for transaction in flow_transactions {
        if let Err(cause) = transaction.cancel_unpublished()
            && first_error.is_none()
        {
            first_error = Some(ManagerError::FlowTopology {
                operation: "cancel pre-publication re-resolution flow",
                cause: match cause {
                    Topology(cause) => cause,
                    Reservation(_) => OwnershipLost,
                },
            });
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub(crate) fn publish_prepared_topology_v1(
    cfg: &RuntimeConfig,
    sock_mgrs: &mut [SocketManager],
    flow_states: &[Arc<FlowRuntimeStateV1>],
    bundle: &PreparedTopologyBundleV1,
) -> Result<StagedReresolvePublicationV1, ManagerError> {
    reresolve_all(ReresolveOperationV1 {
        cfg,
        sock_mgrs,
        flow_states,
        allow_upstream: cfg.reresolve_mode.allow_upstream(),
        allow_listen_rebind: cfg.reresolve_mode.allow_listen(),
        listen_addr: bundle.listener(),
        upstream_addr: bundle.upstream(),
    })
}

pub(super) fn finish_flow_packet_lifecycles_for_shutdown(
    shutdown: &ShutdownControllerV1,
    flows: &[std::sync::Arc<FlowRuntimeStateV1>],
) -> Result<bool, RuntimeFailure> {
    Ok(flows.iter().all(|flow| {
        let shutdown_finality = shutdown
            .process_shutdown_finality_permit()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "packet finality continued without a published process shutdown",
                )
            });
        flow.finish_packet_lifecycles_for_shutdown_control_plane(shutdown_finality.authorize_flow())
    }))
}
