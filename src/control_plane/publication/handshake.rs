use super::ActivatedWorkerPublicationGenerationV1;
#[cfg(all(test, not(loom), not(miri)))]
#[path = "handshake_tests.rs"]
mod tests;
#[cfg(not(test))]
use crate::authority::{group_publication_emergency_failure_code, latch_emergency_failure_code};
use crate::control_plane::sequence_owners::UpstreamTxActivationRequestV1;
use crate::control_plane::{
    FlowRuntimeStateV1, IcmpSequenceControlOwnersV1, ManagerControlOwnerV1,
    PendingWorkerPublicationV1, RuntimeConfig, RuntimeFailure, WorkerControlWakePermitV1,
    WorkerSendPublicationCoordinatorV1, transitions,
};
use crate::net::icmp_sequence::{PendingMatchedTxPublicationV1, StagedMatchedTxPublicationV1};
use crate::runtime_support::{
    FailureClass::RetryableContention, fatal_invariant_or_shutdown_static,
};
use std::sync::Arc;

#[must_use = "handshake flow visibility and payload activation must retire together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PendingHandshakePublicationV1 {
    resources: std::mem::ManuallyDrop<Option<HandshakePublicationResourcesV1>>,
}

struct HandshakePublicationResourcesV1 {
    publication: Option<PendingMatchedTxPublicationV1<'static>>,
}

impl PendingHandshakePublicationV1 {
    pub(super) fn complete(mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("handshake publication lost exact resources")
        });
        resources
            .publication
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("handshake publication lost staged activation")
            })
            .complete_after_worker_ack()?;
        drop(self.resources.take());
        Ok(())
    }

    pub(super) fn after_worker_enqueue(staged: StagedMatchedTxPublicationV1<'static>) -> Self {
        Self {
            resources: std::mem::ManuallyDrop::new(Some(HandshakePublicationResourcesV1 {
                publication: Some(staged.complete_worker_enqueue()),
            })),
        }
    }
}

impl Drop for PendingHandshakePublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-pending-handshake-publication|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            super::record_worker_activation_abandonment_v1(20);
        }
    }
}

#[must_use = "physical handshake publications must be activated or retained"]
struct HandshakePhysicalPublicationsV1 {
    publications: std::mem::ManuallyDrop<Option<Vec<crate::net::sock_mgr::PublishedUpdate>>>,
}

impl Drop for HandshakePhysicalPublicationsV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-handshake-physical-publications|drop"]
    fn drop(&mut self) {
        if self.publications.is_some() {
            super::record_worker_activation_abandonment_v1(21);
        }
    }
}

#[must_use]
pub(in crate::control_plane) struct HandshakeTransitionControlV1<'a> {
    pub(in crate::control_plane) cfg: &'a RuntimeConfig,
    pub(in crate::control_plane) manager_owner: &'a mut ManagerControlOwnerV1,
    pub(in crate::control_plane) flows: &'a [Arc<FlowRuntimeStateV1>],
    pub(in crate::control_plane) sequences: &'a mut IcmpSequenceControlOwnersV1,
    pub(in crate::control_plane) worker_send_publications:
        &'a mut WorkerSendPublicationCoordinatorV1,
    pub(in crate::control_plane) pending_transition:
        &'a mut Option<transitions::OwnedHandshakeTransitionV1>,
    pub(in crate::control_plane) pending_publication: &'a mut Option<PendingWorkerPublicationV1>,
}

#[must_use = "bound handshake transition must execute or retain its exact authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::control_plane) struct BoundHandshakeTransitionExecutionV1<'a> {
    control: Option<HandshakeTransitionControlV1<'a>>,
    owned: Option<std::mem::ManuallyDrop<transitions::OwnedHandshakeTransitionV1>>,
}

fn record_handshake_transition_execution_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(group_publication_emergency_failure_code(13));
}

impl<'a> HandshakeTransitionControlV1<'a> {
    pub(in crate::control_plane) fn bind(
        self,
        owned: transitions::OwnedHandshakeTransitionV1,
    ) -> BoundHandshakeTransitionExecutionV1<'a> {
        BoundHandshakeTransitionExecutionV1 {
            control: Some(self),
            owned: Some(std::mem::ManuallyDrop::new(owned)),
        }
    }
}

impl BoundHandshakeTransitionExecutionV1<'_> {
    pub(in crate::control_plane) fn execute(mut self) -> Result<bool, RuntimeFailure> {
        let take_owned = |owned: &mut Option<
            std::mem::ManuallyDrop<transitions::OwnedHandshakeTransitionV1>,
        >| {
            std::mem::ManuallyDrop::into_inner(owned.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound handshake transition lost its exact request",
                )
            }))
        };
        let control = self.control.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound handshake transition lost its control authority",
            )
        });
        let HandshakeTransitionControlV1 {
            cfg,
            manager_owner,
            flows,
            sequences,
            worker_send_publications,
            pending_transition,
            pending_publication,
        } = control;
        if pending_transition.is_some() || pending_publication.is_some() {
            return Err(RuntimeFailure::fatal_static(
                "handshake transition targeted an occupied control-plane slot",
            ));
        }
        let owned = self.owned.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound handshake transition lost its exact request")
        });
        let flow_index = owned.flow_index;
        let flow = flows.get(flow_index).ok_or_else(|| {
            RuntimeFailure::fatal_static("handshake transition referenced an unknown flow")
        })?;
        let observed_topology_epoch = owned.request.observed_topology_epoch;
        let peer_source_id = owned.request.peer_source_id;
        let peer_reply_id = owned.request.peer_reply_id;
        let owned = take_owned(&mut self.owned);
        let transmit_activation = match (UpstreamTxActivationRequestV1 {
            owners: sequences,
            flow: flow_index,
            state: flow,
            request: owned.request,
        })
        .prepare()
        {
            Ok(activation) => activation,
            Err(error) => {
                return Err(RuntimeFailure::fatal(format_args!(
                    "control-plane handshake transmit activation failed: {error:?}"
                )));
            }
        };
        let flow_transaction = match flow.try_reserve_client_flow_owned() {
            Ok(transaction) => transaction,
            Err(error) if error.class() == RetryableContention => {
                let request = transmit_activation.cancel_for_retry();
                flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
                *pending_transition = Some(transitions::owned_handshake_transition_v1(
                    flow_index, request,
                ));
                return Ok(false);
            }
            Err(error) => {
                transmit_activation.cancel_for_retry().rollback(flow)?;
                return Err(RuntimeFailure::fatal(format_args!(
                    "control-plane handshake flow reservation failed: {error}"
                )));
            }
        };
        let publications = match manager_owner.publish_upstream_peer_ids(
            cfg,
            flow_index,
            observed_topology_epoch,
            peer_source_id,
            peer_reply_id,
        ) {
            Ok(publications) => publications,
            Err(error) => {
                let rollback = transmit_activation.cancel_for_retry().rollback(flow);
                flow_transaction.cancel_unpublished().map_err(|cancel| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane handshake flow cancellation failed after manager error: {cancel:?}"
                ))
            })?;
                rollback?;
                return Err(error);
            }
        };
        let mut publications = HandshakePhysicalPublicationsV1 {
            publications: std::mem::ManuallyDrop::new(Some(publications)),
        };
        let installed = transmit_activation
            .bind_manager(flow_transaction, cfg)
            .execute()?;
        let staged = installed.into_staged_publication()?;
        let prepared = worker_send_publications.prepare_handshake_generation(
            publications.publications.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("handshake lost its exact physical publications")
            }),
            staged,
        )?;
        let bound = prepared.bind_handshake()?;
        #[cfg(test)]
        let (activated, allocations) =
            crate::allocation_test_support::count_allocations(|| bound.activate());
        #[cfg(test)]
        assert_eq!(
            allocations, 0,
            "gate-closed handshake publication activation allocated"
        );
        #[cfg(not(test))]
        let activated = bound.activate();
        let ActivatedWorkerPublicationGenerationV1::Peer {
            workspace: publications,
            pending: publication,
        } = activated?
        else {
            return Err(RuntimeFailure::fatal_static(
                "handshake peer generation produced non-peer publication evidence",
            ));
        };
        manager_owner.reclaim_publication_workspace(publications)?;
        *pending_publication = Some(publication);
        Ok(true)
    }

    #[cfg(all(test, not(loom)))]
    pub(in crate::control_plane) fn retained_only_for_test(
        owned: transitions::OwnedHandshakeTransitionV1,
    ) -> Self {
        Self {
            control: None,
            owned: Some(std::mem::ManuallyDrop::new(owned)),
        }
    }
}

impl Drop for BoundHandshakeTransitionExecutionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-execution-boundhandshaketransitionexecution-drop|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            record_handshake_transition_execution_abandonment_v1();
        }
    }
}
