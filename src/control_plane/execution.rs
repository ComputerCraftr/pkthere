use super::{
    ControlStaleAssociationTransitionsV1, FlowRuntimeStateV1, ManagerControlOwnerV1,
    RuntimeFailure, transitions,
};
#[cfg(not(test))]
use crate::authority::group_publication_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown_static;

#[must_use]
struct RecoveredStaleAssociationCompletionV1(transitions::StaleAssociationCompletionPermitV1);
#[must_use]
struct RejectedStaleAssociationCompletionV1(transitions::StaleAssociationCompletionPermitV1);

impl RecoveredStaleAssociationCompletionV1 {
    fn terminalize(
        mut self,
    ) -> Result<transitions::CompletedStaleAssociationLaneV1, RuntimeFailure> {
        self.0
            .completion
            .try_push(transitions::StaleAssociationTransitionCompletionV1::Recovered)
            .map_err(|_| RuntimeFailure::fatal_static("stale completion lane failed"))?;
        Ok(transitions::CompletedStaleAssociationLaneV1 {
            worker_index: self.0.worker_index,
            completion: self.0.completion,
        })
    }
}

impl RejectedStaleAssociationCompletionV1 {
    fn terminalize(
        mut self,
    ) -> Result<transitions::CompletedStaleAssociationLaneV1, RuntimeFailure> {
        self.0
            .completion
            .try_push(transitions::StaleAssociationTransitionCompletionV1::Rejected)
            .map_err(|_| RuntimeFailure::fatal_static("stale completion lane failed"))?;
        Ok(transitions::CompletedStaleAssociationLaneV1 {
            worker_index: self.0.worker_index,
            completion: self.0.completion,
        })
    }
}
use std::sync::Arc;

#[must_use = "bound handshake cancellation must terminalize its exact transition"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundHandshakeTransitionCancellationV1<'flow> {
    flow: &'flow FlowRuntimeStateV1,
    owned: Option<std::mem::ManuallyDrop<transitions::OwnedHandshakeTransitionV1>>,
}

fn record_handshake_transition_cancellation_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(group_publication_emergency_failure_code(12));
}

impl transitions::OwnedHandshakeTransitionV1 {
    pub(super) fn bind_cancellation<'flow>(
        self,
        flows: &'flow [Arc<FlowRuntimeStateV1>],
    ) -> Result<BoundHandshakeTransitionCancellationV1<'flow>, RuntimeFailure> {
        let flow = flows.get(self.flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static(
                "cancelled handshake transition referenced an unknown flow",
            )
        })?;
        Ok(BoundHandshakeTransitionCancellationV1 {
            flow: flow.as_ref(),
            owned: Some(std::mem::ManuallyDrop::new(self)),
        })
    }
}

impl BoundHandshakeTransitionCancellationV1<'_> {
    pub(super) fn terminalize(mut self) -> Result<(), RuntimeFailure> {
        let owned = std::mem::ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound handshake cancellation lost its exact transition",
            )
        }));
        owned.request.rollback(self.flow)
    }
}

impl Drop for BoundHandshakeTransitionCancellationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-execution-boundhandshaketransitioncancellation-drop|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            record_handshake_transition_cancellation_abandonment_v1();
        }
    }
}

#[cfg(all(test, not(loom)))]
use super::publication::handshake::BoundHandshakeTransitionExecutionV1;
pub(super) use super::publication::handshake::HandshakeTransitionControlV1;

#[cfg(all(test, not(loom)))]
pub(in crate::control_plane) mod allocation_tests;
#[cfg(test)]
pub(in crate::control_plane) mod handshake_fixture;

pub(super) use super::publication::client_flow::{
    ClientFlowTransitionControlV1, execute_client_flow_transition_control_plane,
};

#[must_use]
pub(super) struct StaleAssociationTransitionControlV1<'a> {
    pub(super) manager_owner: &'a mut ManagerControlOwnerV1,
    pub(super) flows: &'a [Arc<FlowRuntimeStateV1>],
    pub(super) transitions: &'a mut ControlStaleAssociationTransitionsV1,
}

#[must_use = "bound stale-association transition must execute or retain its exact authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundStaleAssociationTransitionExecutionV1<'a> {
    control: Option<StaleAssociationTransitionControlV1<'a>>,
    owned: Option<std::mem::ManuallyDrop<transitions::OwnedStaleAssociationTransitionV1>>,
    #[cfg(all(test, not(loom)))]
    retention_probe: Option<std::mem::ManuallyDrop<Arc<()>>>,
}

fn record_stale_association_transition_execution_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(group_publication_emergency_failure_code(14));
}

impl<'a> StaleAssociationTransitionControlV1<'a> {
    pub(super) fn bind(
        self,
        owned: transitions::OwnedStaleAssociationTransitionV1,
    ) -> BoundStaleAssociationTransitionExecutionV1<'a> {
        BoundStaleAssociationTransitionExecutionV1 {
            control: Some(self),
            owned: Some(std::mem::ManuallyDrop::new(owned)),
            #[cfg(all(test, not(loom)))]
            retention_probe: None,
        }
    }
}

impl BoundStaleAssociationTransitionExecutionV1<'_> {
    #[cfg(all(test, not(loom)))]
    fn retained_only_for_test(
        probe: Arc<()>,
    ) -> BoundStaleAssociationTransitionExecutionV1<'static> {
        BoundStaleAssociationTransitionExecutionV1 {
            control: None,
            owned: None,
            retention_probe: Some(std::mem::ManuallyDrop::new(probe)),
        }
    }

    pub(super) fn execute(mut self) -> Result<(), RuntimeFailure> {
        let take_owned = |owned: &mut Option<
            std::mem::ManuallyDrop<transitions::OwnedStaleAssociationTransitionV1>,
        >| {
            std::mem::ManuallyDrop::into_inner(owned.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound stale-association transition lost its exact request",
                )
            }))
        };
        let control = self.control.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound stale-association transition lost its control authority",
            )
        });
        let owned = self.owned.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound stale-association transition lost its exact request",
            )
        });
        let worker_pair = owned.request.worker_pair;
        let session = owned.request.session;
        let expected_flow = owned.request.expected_flow;
        let expected_evidence = owned.request.expected_evidence;
        let c2u = owned.request.c2u;
        let expected_association_epoch = owned.request.expected_association_epoch;
        let StaleAssociationTransitionControlV1 {
            manager_owner,
            flows,
            transitions,
        } = control;
        let flow = flows.get(worker_pair).ok_or_else(|| {
            RuntimeFailure::fatal_static("stale-association request has no flow owner")
        })?;
        let manager = manager_owner
            .managers
            .get_mut()
            .get(worker_pair)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("stale-association request has no manager owner")
            })?;
        let transaction = match flow.try_reserve_client_flow() {
            Ok(transaction) => transaction,
            Err(error) if !error.class().is_fatal() => {
                let transitions::OwnedStaleAssociationTransitionV1 { completion, .. } =
                    take_owned(&mut self.owned);
                let completed = RejectedStaleAssociationCompletionV1(completion).terminalize()?;
                return transitions.restore_completed(completed);
            }
            Err(error) => {
                return Err(RuntimeFailure::fatal(format_args!(
                    "stale-association flow reservation failed: {error}"
                )));
            }
        };
        let current = flow
            .packet_snapshot_under(&transaction, session)
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "stale-association flow revalidation failed: {error}"
                ))
            })?;
        if current != expected_flow {
            transaction.cancel_unpublished().map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "stale-association stale-flow release failed: {error}"
                ))
            })?;
            let transitions::OwnedStaleAssociationTransitionV1 { completion, .. } =
                take_owned(&mut self.owned);
            let completed = RejectedStaleAssociationCompletionV1(completion).terminalize()?;
            return transitions.restore_completed(completed);
        }
        let reconciled = match manager.reconcile_stale_send_association_control_plane(
            expected_evidence,
            c2u,
            expected_association_epoch,
        ) {
            Ok(reconciled) => reconciled,
            Err(error) if !error.class().is_fatal() => false,
            Err(error) => {
                return Err(RuntimeFailure::fatal(format_args!(
                    "stale-association manager reconciliation failed: {error}"
                )));
            }
        };
        transaction.cancel_unpublished().map_err(|error| {
            RuntimeFailure::fatal(format_args!(
                "stale-association transaction release failed: {error}"
            ))
        })?;
        let transitions::OwnedStaleAssociationTransitionV1 { completion, .. } =
            take_owned(&mut self.owned);
        if reconciled {
            let completed = RecoveredStaleAssociationCompletionV1(completion).terminalize()?;
            transitions.restore_completed(completed)
        } else {
            let completed = RejectedStaleAssociationCompletionV1(completion).terminalize()?;
            transitions.restore_completed(completed)
        }
    }
}

impl Drop for BoundStaleAssociationTransitionExecutionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-execution-boundstaleassociationtransitionexecution-drop|drop"]
    fn drop(&mut self) {
        #[cfg(any(not(test), loom))]
        let armed = self.owned.is_some();
        #[cfg(all(test, not(loom)))]
        let armed = self.owned.is_some() || self.retention_probe.is_some();
        if armed {
            record_stale_association_transition_execution_abandonment_v1();
        }
    }
}
