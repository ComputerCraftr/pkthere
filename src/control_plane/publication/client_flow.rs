use crate::authority::clone_shared_owner;
use crate::cli::WorkerFlowMode::{SharedFlow, SingleFlow};
use crate::control_plane::publication::ActivatedWorkerPublicationGenerationV1;
use crate::control_plane::{
    ControlClientFlowTransitionsV1, FlowRuntimeStateV1, IcmpSequenceControlOwnersV1,
    ManagerControlOwnerV1, PendingWorkerPublicationV1, RuntimeConfig, RuntimeFailure,
    SocketManager, WorkerControlWakePermitV1, WorkerSendPublicationCoordinatorV1, transitions,
};
use crate::deferred_observability::{
    DiagnosticLevelV1::Error, DiagnosticReasonV1::ProtocolState, publish_worker_reason,
};
use crate::flow_claim::FlowClaimTableV1;
use crate::flow_state::StagedClientFlowPublicationV1;
use crate::net::sock_mgr::ClientFlowUpdate;
use crate::runtime_support::FailureClass::RetryableContention;
use crate::worker_support::PreparedAdmittedPacketActivationV1;
use std::mem::ManuallyDrop;
use std::sync::Arc;

#[cfg(all(test, not(loom), not(miri)))]
#[path = "client_flow_tests.rs"]
mod tests;

#[must_use = "client visibility and its admitted packet completion must retire together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PendingClientFlowPublicationV1 {
    resources: ManuallyDrop<Option<ClientFlowPublicationResourcesV1>>,
}

struct ClientFlowPublicationResourcesV1 {
    flow: Option<StagedClientFlowPublicationV1<'static>>,
    identity: Option<PreparedAdmittedPacketActivationV1>,
    completion: Option<transitions::ClientFlowCompletionPermitV1>,
    flow_owner: Arc<FlowRuntimeStateV1>,
}

impl PendingClientFlowPublicationV1 {
    pub(super) fn complete_after_worker_ack(
        mut self,
        client_flows: &mut ControlClientFlowTransitionsV1,
    ) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_mut().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "client publication lost exact resources",
            )
        });
        resources
            .flow
            .take()
            .unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client publication lost staged visibility",
                )
            })
            .complete_after_worker_ack()
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "client-flow visibility publication failed: {error}"
                ))
            })?;
        let identity = resources
            .identity
            .take()
            .unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client publication lost admitted identity",
                )
            })
            .complete_after_worker_ack();
        resources
            .completion
            .as_mut()
            .unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "client publication lost completion lane",
                )
            })
            .completion
            .try_push(transitions::ClientFlowTransitionCompletionV1::Activated(
                identity,
            ))
            .map_err(|_| RuntimeFailure::fatal_static("client-flow activation lane failed"))?;
        let completion = resources.completion.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "client publication lost completed lane",
            )
        });
        client_flows.restore_completed(transitions::CompletedClientFlowLaneV1 {
            flow_index: completion.flow_index,
            completion: completion.completion,
        })?;
        resources.flow_owner.invalidate_maintenance_schedule();
        resources
            .flow_owner
            .notify_worker_control_plane(WorkerControlWakePermitV1::new());
        drop(self.resources.take());
        Ok(())
    }
}

impl Drop for PendingClientFlowPublicationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-pending-client-flow-publication|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            super::record_worker_activation_abandonment_v1(19);
        }
    }
}

#[must_use]
struct RejectedClientFlowCompletionV1(transitions::ClientFlowCompletionPermitV1);
impl RejectedClientFlowCompletionV1 {
    fn terminalize(mut self) -> Result<transitions::CompletedClientFlowLaneV1, RuntimeFailure> {
        self.0
            .completion
            .try_push(transitions::ClientFlowTransitionCompletionV1::Rejected)
            .map_err(|_| RuntimeFailure::fatal_static("client-flow completion lane failed"))?;
        Ok(transitions::CompletedClientFlowLaneV1 {
            flow_index: self.0.flow_index,
            completion: self.0.completion,
        })
    }
}

pub(in crate::control_plane) struct ClientFlowTransitionControlV1<'a> {
    pub(in crate::control_plane) cfg: &'a RuntimeConfig,
    pub(in crate::control_plane) manager_owner: &'a mut ManagerControlOwnerV1,
    pub(in crate::control_plane) flows: &'a [Arc<FlowRuntimeStateV1>],
    pub(in crate::control_plane) sequences: &'a mut IcmpSequenceControlOwnersV1,
    pub(in crate::control_plane) flow_claims: Option<&'a mut FlowClaimTableV1>,
    pub(in crate::control_plane) worker_send_publications:
        &'a mut WorkerSendPublicationCoordinatorV1,
    pub(in crate::control_plane) client_flow_transitions: &'a mut ControlClientFlowTransitionsV1,
}

pub(in crate::control_plane) fn execute_client_flow_transition_control_plane(
    control: ClientFlowTransitionControlV1<'_>,
    owned: transitions::OwnedClientFlowTransitionV1,
) -> Result<Option<PendingWorkerPublicationV1>, RuntimeFailure> {
    let ClientFlowTransitionControlV1 {
        cfg,
        manager_owner,
        flows,
        sequences,
        flow_claims,
        worker_send_publications,
        client_flow_transitions,
    } = control;
    let transitions::OwnedClientFlowTransitionV1 {
        flow_index,
        request,
        authority,
        completion,
    } = owned;
    let flow = flows.get(flow_index).ok_or_else(|| {
        RuntimeFailure::fatal_static("client-flow transition referenced an unknown flow")
    })?;
    let mut flow_transaction = match authority {
        transitions::OwnedClientFlowAuthorityV1::Reserved(transaction) => transaction,
        transitions::OwnedClientFlowAuthorityV1::Fresh { .. } => {
            match flow.try_reserve_client_flow_owned() {
                Ok(transaction) => transaction,
                Err(error) if !error.class().is_fatal() => {
                    let completed = RejectedClientFlowCompletionV1(completion).terminalize()?;
                    client_flow_transitions.restore_completed(completed)?;
                    return Ok(None);
                }
                Err(error) => {
                    return Err(RuntimeFailure::fatal(format_args!(
                        "client-flow control reservation failed: {error}"
                    )));
                }
            }
        }
    };
    if flow_transaction.is_locked().map_err(|error| {
        RuntimeFailure::fatal(format_args!("client-flow lock observation failed: {error}"))
    })? {
        flow_transaction.cancel_unpublished().map_err(|error| {
            RuntimeFailure::fatal(format_args!("client-flow rejection failed: {error}"))
        })?;
        let completed = RejectedClientFlowCompletionV1(completion).terminalize()?;
        client_flow_transitions.restore_completed(completed)?;
        return Ok(None);
    }
    let claim = if cfg.worker_flow_mode == SingleFlow {
        let table = flow_claims.ok_or_else(|| {
            RuntimeFailure::fatal_static("single-flow control plane lost its claim owner")
        })?;
        match table.try_claim(request.candidate.flow_key, request.worker_pair) {
            Ok(claim) => Some(claim),
            Err(()) => {
                flow_transaction.cancel_unpublished().map_err(|error| {
                    RuntimeFailure::fatal(format_args!(
                        "client-flow claim rejection failed: {error}"
                    ))
                })?;
                let completed = RejectedClientFlowCompletionV1(completion).terminalize()?;
                client_flow_transitions.restore_completed(completed)?;
                return Ok(None);
            }
        }
    } else {
        None
    };
    let managers = manager_owner.managers.get_mut();
    let observed_socket_slot = managers
        .get(flow_index)
        .ok_or_else(|| {
            RuntimeFailure::fatal_static("client-flow transition lost its manager owner")
        })?
        .socket_slot();
    let update = ClientFlowUpdate {
        flow: request.candidate.flow_key,
        listener_flow: request.candidate.listener_flow,
        admitting_listener_slot: observed_socket_slot,
        client: request.candidate.listener_flow.inbound.map_or_else(
            || request.source.to_socket_addr(),
            |inbound| inbound.src.to_socket_addr(),
        ),
    };
    let prepared = if cfg.worker_flow_mode == SharedFlow {
        let manager_count = managers.len();
        SocketManager::prepare_client_flow_group(
            &mut manager_owner.client_flow_workspace,
            managers,
            0..manager_count,
            update,
        )
    } else {
        SocketManager::prepare_client_flow_group(
            &mut manager_owner.client_flow_workspace,
            managers,
            std::iter::once(flow_index),
            update,
        )
    }
    .map_err(|error| {
        RuntimeFailure::fatal(format_args!(
            "client-flow manager preparation failed: {error}"
        ))
    })?;
    let worker_sequences = sequences.worker_capabilities()?;
    let protocol_reset = match sequences.prepare_client_flow_reset(flow_index, request.initial) {
        Ok(reset) => reset,
        Err(error) => {
            worker_sequences.retire_control_plane();
            return Err(error);
        }
    };
    let publication = match SocketManager::establish_client_flow_group(
        prepared,
        &mut flow_transaction,
        claim,
        protocol_reset,
    ) {
        Ok(publication) => publication,
        Err(error) if error.class() == RetryableContention => {
            // The flow writer remains closed while payload-free socket readers
            // are interrupted. Retaining the exact transaction prevents a
            // peer worker from reacquiring flow admission between fair
            // control-plane passes and livelocking publication.
            flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
            let retained =
                client_flow_transitions.retain_retry(transitions::OwnedClientFlowTransitionV1 {
                    flow_index,
                    request,
                    authority: transitions::OwnedClientFlowAuthorityV1::Reserved(flow_transaction),
                    completion,
                });
            worker_sequences.retire_control_plane();
            retained?;
            return Ok(None);
        }
        Err(error) => {
            publish_worker_reason(Error, ProtocolState, [error.diagnostic_code(), 0, 0, 0])
                .discard_observational();
            worker_sequences.retire_control_plane();
            return Err(RuntimeFailure::fatal(format_args!(
                "client-flow establishment failed: {error}"
            )));
        }
    };
    let publications = match publication.into_all_publications() {
        Ok(publications) => publications,
        Err(error) => {
            worker_sequences.retire_control_plane();
            return Err(RuntimeFailure::fatal(format_args!(
                "client-flow publication lost its physical bundle: {error}"
            )));
        }
    };
    let activation_bundle = match publications.iter().find(|published| {
        published.handles.route.listener.evidence_key.socket_slot == observed_socket_slot
    }) {
        Some(bundle) => bundle,
        None => {
            worker_sequences.retire_control_plane();
            return Err(RuntimeFailure::fatal_static(
                "client-flow publication omitted the admitting socket bundle",
            ));
        }
    };
    let activation_snapshot =
        match flow.packet_snapshot_under(&flow_transaction, request.candidate.session_id()) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                worker_sequences.retire_control_plane();
                return Err(RuntimeFailure::fatal(format_args!(
                    "client-flow activation identity could not read committed state: {error}"
                )));
            }
        };
    let activation_identity = match request.packet_identity.prepare_client_flow_activation(
        &flow_transaction,
        &activation_snapshot,
        &activation_bundle.handles,
    ) {
        Ok(identity) => identity,
        Err(error) => {
            worker_sequences.retire_control_plane();
            return Err(RuntimeFailure::fatal_static(error));
        }
    };
    let staged = match flow_transaction.into_staged_worker_publication() {
        Ok(staged) => staged,
        Err(error) => {
            worker_sequences.retire_control_plane();
            return Err(RuntimeFailure::fatal(format_args!(
                "client-flow worker publication lost staged visibility: {error}"
            )));
        }
    };
    let flow_owner = clone_shared_owner(flow);
    let lifecycle = PendingClientFlowPublicationV1 {
        resources: std::mem::ManuallyDrop::new(Some(ClientFlowPublicationResourcesV1 {
            flow: Some(staged),
            identity: Some(activation_identity),
            completion: Some(completion),
            flow_owner,
        })),
    };
    let activated: Result<ActivatedWorkerPublicationGenerationV1, RuntimeFailure> = {
        match worker_send_publications.prepare_peer_generation(publications, worker_sequences) {
            Err(error) => Err(error),
            Ok(prepared) => match prepared
                .bind_complete(super::PendingWorkerLifecycleV1::ClientFlow(lifecycle))
            {
                Err(error) => Err(error),
                Ok(bound) => bound.activate(),
            },
        }
    };
    let (publications, pending) = match activated? {
        ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending } => (workspace, pending),
        unexpected => {
            let _retained = ManuallyDrop::new(unexpected);
            return Err(RuntimeFailure::fatal_static(
                "client-flow peer generation produced topology publication evidence",
            ));
        }
    };
    manager_owner.reclaim_publication_workspace(publications)?;
    Ok(Some(pending))
}
