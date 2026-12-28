#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    ControlClientFlowTransitionsV1, PendingPublicationActivationV1, PendingWorkerLifecycleV1,
    PendingWorkerPublicationV1, PreparedWorkerPublicationResourcesV1, RuntimeFailure,
    WorkerPublicationRetiredPermitV1, WorkerSendPublicationCoordinatorV1,
};
use crate::atomic_core::ClosedEpochGateV1;
use crate::control_plane::publication::ActivatedWorkerPublicationGenerationV1;
use crate::net::sock_mgr::ModeledPublicationResourceV1 as Resource;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationEndpointsV1, WorkerPublicationParticipantV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use loom::sync::{Arc, atomic::AtomicU64};

pub(crate) fn modeled_begin_worker_publication_generation(
    coordinator: &mut WorkerSendPublicationCoordinatorV1,
) -> Result<(), RuntimeFailure> {
    coordinator.mark_generation_started()
}

pub(crate) fn modeled_complete_worker_publication_generation(
    coordinator: &mut WorkerSendPublicationCoordinatorV1,
) -> Result<WorkerPublicationRetiredPermitV1, RuntimeFailure> {
    let expected = coordinator.active_generation.ok_or_else(|| {
        RuntimeFailure::fatal_static("modeled publication lacked an active generation")
    })?;
    coordinator.complete_generation_retirement(expected)
}

pub(crate) fn modeled_bind_worker_publication_activation<Activation>(
    coordinator: &mut WorkerSendPublicationCoordinatorV1,
    activation: Activation,
) -> Result<PendingPublicationActivationV1<Activation>, RuntimeFailure> {
    let identity = coordinator.active_generation.ok_or_else(|| {
        RuntimeFailure::fatal_static("modeled activation lacked a prepared generation")
    })?;
    let actual = coordinator.active_generation.ok_or_else(|| {
        RuntimeFailure::fatal_static(
            "pending activation lacked its exact worker publication generation",
        )
    })?;
    if actual != identity {
        return Err(RuntimeFailure::fatal_static(
            "activation binding targeted a foreign prepared generation",
        ));
    }
    if coordinator.activation_binding_issued {
        return Err(RuntimeFailure::fatal_static(
            "worker publication generation issued duplicate activation binding authority",
        ));
    }
    coordinator.activation_binding_issued = true;
    Ok(super::WorkerPublicationActivationBindingPermitV1 { identity }.bind(activation))
}

pub(crate) fn weakened_into_activation_without_retirement<Activation>(
    mut pending: PendingPublicationActivationV1<Activation>,
) -> Activation {
    pending.activation.take().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("weakened publication activation lost its exact owner")
    })
}

// One owner keeps the actual coordinator, participant set, and pending gate.
// No model caller can supply another group's retirement token at completion.
#[must_use = "modeled publication batch must drive one terminal transition"]
pub(crate) struct ModeledPublicationBatchV1 {
    coordinator: WorkerSendPublicationCoordinatorV1,
    pending: Option<PendingWorkerPublicationV1>,
}

impl ModeledPublicationBatchV1 {
    pub(crate) fn prepare(
        endpoints: Vec<WorkerPublicationEndpointsV1<Resource>>,
        resources: Vec<Resource>,
        gate: ClosedEpochGateV1<Arc<AtomicU64>>,
    ) -> (Self, Vec<WorkerPublicationParticipantV1<Resource>>) {
        let (participants, workers) =
            super::participant_batch::PublicationParticipantBatchV1::modeled(endpoints);
        let mut coordinator = WorkerSendPublicationCoordinatorV1::modeled_new(1);
        coordinator.participants = participants;
        let prepared = coordinator
            .prepare_generation_with_resources(PreparedWorkerPublicationResourcesV1::Modeled {
                resources,
            })
            .expect("prepare actual participant generation");
        let bound = prepared
            .bind_complete(PendingWorkerLifecycleV1::ModeledGate { gate })
            .expect("retain exact gate before worker commands");
        let ActivatedWorkerPublicationGenerationV1::Modeled { pending } =
            bound.activate().expect("enqueue actual worker commands")
        else {
            panic!("model preparation returned a production variant");
        };
        (
            Self {
                coordinator,
                pending: Some(pending),
            },
            workers,
        )
    }

    pub(crate) fn service(&mut self) -> usize {
        self.coordinator
            .service()
            .expect("collect actual worker progress")
    }

    pub(crate) fn pending(&self) -> bool {
        self.coordinator.generation_pending()
    }

    pub(crate) fn complete(&mut self) {
        let pending = self.pending.take().expect("one pending generation");
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        assert!(
            self.coordinator
                .complete_pending_generation(pending, &mut transitions, None)
                .expect("actual batch retirement before visibility")
                .is_none()
        );
        transitions
            .terminal_release()
            .expect("empty observation table terminal");
    }

    pub(crate) fn complete_without_resource_retirement(&mut self) {
        let pending = self.pending.take().expect("one pending generation");
        let retirement = self
            .coordinator
            .complete_generation_retirement_with_validation::<true>(pending.binding.identity)
            .expect("weakening skips only actual collected-resource retirement");
        let mut transitions = ControlClientFlowTransitionsV1::empty_for_publication_test();
        assert!(
            pending
                .complete_after_exact_retirement(retirement, &mut transitions, None)
                .expect("unchanged exact generation and gate completion")
                .is_none()
        );
        transitions
            .terminal_release()
            .expect("empty observation table terminal");
    }

    pub(crate) fn finish(mut self) {
        assert!(self.pending.is_none());
        self.coordinator
            .service()
            .expect("collect actual normal worker exits");
        self.coordinator
            .retire_collected_control_plane()
            .expect("retire all exact returned owners");
        assert!(!self.coordinator.any_owned());
    }
}
