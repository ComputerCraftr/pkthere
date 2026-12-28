use super::{
    ControlClientFlowTransitionsV1, ControlPlanePreparationV1, RuntimeFailure, preparation,
};
use crate::atomic_core::{MonotonicDeadlineV1, SystemMonotonicClockV1};
#[cfg(not(test))]
use crate::authority::group_publication_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::sock_mgr::PublishedUpdate;
use crate::net::sock_mgr::ReresolveSummary;
#[cfg(test)]
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::WorkerSendPublicationControlV1;

pub(super) mod client_flow;
mod enqueue_leg;
mod generation_prepare;
pub(super) mod handshake;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod loom_support;
mod participant_batch;
mod pending_worker;
#[cfg(all(test, not(loom), not(miri)))]
mod sequence_capability_retirement_tests;
#[cfg(all(test, not(miri)))]
mod test_support;
#[cfg(all(test, not(miri)))]
pub(crate) use test_support::PublicationFixtureV1;
mod topology_plan;
pub(super) mod watchdog;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use loom_support::{
    ModeledPublicationBatchV1, modeled_begin_worker_publication_generation,
    modeled_bind_worker_publication_activation, modeled_complete_worker_publication_generation,
    weakened_into_activation_without_retirement,
};

/// Evidence that every ACK was collected and every returned physical resource was retired.
#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct WorkerPublicationRetiredPermitV1 {
    identity: WorkerPublicationGenerationIdentityV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
struct WorkerPublicationGenerationIdentityV1 {
    coordinator: u64,
    generation: u64,
}

#[must_use]
struct WorkerPublicationGenerationBindingV1 {
    identity: WorkerPublicationGenerationIdentityV1,
}

#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) struct WorkerPublicationActivationBindingPermitV1 {
    identity: WorkerPublicationGenerationIdentityV1,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl WorkerPublicationActivationBindingPermitV1 {
    pub(crate) fn bind<Activation>(
        self,
        activation: Activation,
    ) -> PendingPublicationActivationV1<Activation> {
        PendingPublicationActivationV1::new(activation, self.identity)
    }
}

/// Activation ownership retained before the physical publication boundary.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[cfg(test)]
pub(crate) struct PendingPublicationActivationV1<Activation> {
    activation: std::mem::ManuallyDrop<Option<Activation>>,
    identity: WorkerPublicationGenerationIdentityV1,
}

/// Activation ownership authorized by the exact ACK/retirement permit.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[cfg(test)]
pub(crate) struct AuthorizedPublicationActivationV1<Activation> {
    activation: std::mem::ManuallyDrop<Option<Activation>>,
}

#[cfg(test)]
impl<Activation> PendingPublicationActivationV1<Activation> {
    const fn new(activation: Activation, identity: WorkerPublicationGenerationIdentityV1) -> Self {
        Self {
            activation: std::mem::ManuallyDrop::new(Some(activation)),
            identity,
        }
    }

    pub(crate) fn authorize_after_retirement(
        mut self,
        permit: WorkerPublicationRetiredPermitV1,
    ) -> AuthorizedPublicationActivationV1<Activation> {
        let WorkerPublicationRetiredPermitV1 { identity } = permit;
        if identity != self.identity {
            fatal_invariant_or_shutdown_static(
                "handshake activation received a foreign publication retirement",
            );
        }
        AuthorizedPublicationActivationV1 {
            activation: std::mem::ManuallyDrop::new(Some(self.activation.take().unwrap_or_else(
                || {
                    fatal_invariant_or_shutdown_static(
                        "pending publication activation lost its exact owner",
                    )
                },
            ))),
        }
    }
}

#[cfg(test)]
impl<Activation> AuthorizedPublicationActivationV1<Activation> {
    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn into_activation(mut self) -> Activation {
        self.activation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "authorized publication activation lost its exact owner",
            )
        })
    }
}

#[cfg(test)]
impl<Activation> Drop for PendingPublicationActivationV1<Activation> {
    fn drop(&mut self) {
        if self.activation.is_some() {
            record_worker_activation_abandonment_v1(9);
        }
    }
}

#[cfg(test)]
impl<Activation> Drop for AuthorizedPublicationActivationV1<Activation> {
    fn drop(&mut self) {
        if self.activation.is_some() {
            record_worker_activation_abandonment_v1(10);
        }
    }
}

fn record_worker_activation_abandonment_v1(reason: u8) {
    #[cfg(not(test))]
    latch_emergency_failure_code(group_publication_emergency_failure_code(reason));
    #[cfg(test)]
    acknowledge_unavailable_target_input(reason);
}

pub(crate) struct WorkerSendPublicationCoordinatorV1 {
    participants: participant_batch::PublicationParticipantBatchV1,
    generation_was_started: bool,
    coordinator_identity: u64,
    next_generation: u64,
    active_generation: Option<WorkerPublicationGenerationIdentityV1>,
    activation_binding_issued: bool,
}

#[must_use = "drained publication workspace must return to its manager owner or be retired"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(super) struct DrainedWorkerPublicationWorkspaceV1 {
    publications: Option<std::mem::ManuallyDrop<Vec<PublishedUpdate>>>,
}

impl DrainedWorkerPublicationWorkspaceV1 {
    pub(super) fn into_reclaimed_capacity(mut self) -> Vec<PublishedUpdate> {
        std::mem::ManuallyDrop::into_inner(self.publications.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "drained publication workspace lost its exact allocation owner",
            )
        }))
    }

    pub(super) fn retire_control_plane(mut self) {
        drop(std::mem::ManuallyDrop::into_inner(
            self.publications.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "drained publication workspace lost its exact retirement owner",
                )
            }),
        ));
    }
}

impl Drop for DrainedWorkerPublicationWorkspaceV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-publication-drainedworkerpublicationworkspace-drop|drop"]
    fn drop(&mut self) {
        if self.publications.is_some() {
            record_worker_activation_abandonment_v1(11);
        }
    }
}

// Topology plans cannot enter the legacy peer lifecycle pairing API. The
// complete staged topology owns its summaries and visibility transactions.
enum PendingWorkerLifecycleV1 {
    Handshake(handshake::PendingHandshakePublicationV1),
    Topology(preparation::StagedPreparedTopologyV1),
    Watchdog(watchdog::PendingWatchdogPublicationV1),
    ClientFlow(client_flow::PendingClientFlowPublicationV1),
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    ModeledGate {
        gate: crate::atomic_core::ClosedEpochGateV1<loom::sync::Arc<loom::sync::atomic::AtomicU64>>,
    },
}

#[must_use]
pub(super) struct PendingWorkerPublicationV1 {
    lifecycle: PendingWorkerLifecycleV1,
    binding: WorkerPublicationGenerationBindingV1,
    deadline: MonotonicDeadlineV1<SystemMonotonicClockV1>,
}

/// Generation identity minted before any worker command becomes reachable.
#[must_use = "prepared worker publication generation must bind one lifecycle"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct PreparedWorkerPublicationGenerationV1<'coordinator> {
    coordinator: Option<&'coordinator mut WorkerSendPublicationCoordinatorV1>,
    binding: Option<WorkerPublicationGenerationBindingV1>,
    resources: Option<std::mem::ManuallyDrop<PreparedWorkerPublicationResourcesV1<'coordinator>>>,
    handshake_staged: Option<
        std::mem::ManuallyDrop<crate::net::icmp_sequence::StagedMatchedTxPublicationV1<'static>>,
    >,
    terminal: bool,
}

enum PreparedWorkerPublicationResourcesV1<'borrow> {
    Handshake {
        publications: Vec<PublishedUpdate>,
    },
    Peer {
        publications: Vec<PublishedUpdate>,
        sequences: std::mem::ManuallyDrop<crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1>,
    },
    Topology {
        sequences: &'borrow super::IcmpSequenceControlOwnersV1,
    },
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Modeled {
        resources: Vec<crate::net::sock_mgr::ModeledPublicationResourceV1>,
    },
}

#[must_use = "fatal peer-publication custody must enter its sealed retention terminal"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct FatalRetainedPeerPublicationsV1 {
    _publications: std::mem::ManuallyDrop<Vec<PublishedUpdate>>,
}

impl FatalRetainedPeerPublicationsV1 {
    fn new(publications: Vec<PublishedUpdate>) -> Self {
        Self {
            _publications: std::mem::ManuallyDrop::new(publications),
        }
    }

    fn retain_for_fatal_shutdown(self) {
        std::mem::forget(self);
    }
}

impl Drop for FatalRetainedPeerPublicationsV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-publication-fatalretainedpeerpublications-drop|drop"]
    fn drop(&mut self) {
        record_worker_activation_abandonment_v1(14);
    }
}

#[must_use = "fatal peer generation custody must enter its sealed retention terminal"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct FatalRetainedPeerGenerationV1 {
    _publications: std::mem::ManuallyDrop<Vec<PublishedUpdate>>,
    _sequences: std::mem::ManuallyDrop<crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1>,
}

impl FatalRetainedPeerGenerationV1 {
    fn new(
        publications: Vec<PublishedUpdate>,
        sequences: crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1,
    ) -> Self {
        Self {
            _publications: std::mem::ManuallyDrop::new(publications),
            _sequences: std::mem::ManuallyDrop::new(sequences),
        }
    }

    fn retain_for_fatal_shutdown(self) {
        std::mem::forget(self);
    }
}

impl Drop for FatalRetainedPeerGenerationV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-fatal-retained-peer-generation|drop"]
    fn drop(&mut self) {
        record_worker_activation_abandonment_v1(24);
    }
}

#[must_use = "bound worker publication generation must activate exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundWorkerPublicationGenerationV1<'coordinator> {
    coordinator: Option<&'coordinator mut WorkerSendPublicationCoordinatorV1>,
    lifecycle: Option<std::mem::ManuallyDrop<PendingWorkerLifecycleV1>>,
    binding: Option<WorkerPublicationGenerationBindingV1>,
    resources: Option<std::mem::ManuallyDrop<PreparedWorkerPublicationResourcesV1<'coordinator>>>,
    handshake_staged: Option<
        std::mem::ManuallyDrop<crate::net::icmp_sequence::StagedMatchedTxPublicationV1<'static>>,
    >,
    terminal: bool,
}

impl<'coordinator> PreparedWorkerPublicationGenerationV1<'coordinator> {
    fn bind_handshake(
        mut self,
    ) -> Result<BoundWorkerPublicationGenerationV1<'coordinator>, RuntimeFailure> {
        if self.binding.is_none() {
            self.terminal = true;
            return Err(RuntimeFailure::fatal_static(
                "prepared handshake generation lost its binding",
            ));
        }
        if !matches!(
            self.resources.as_deref(),
            Some(PreparedWorkerPublicationResourcesV1::Handshake { .. })
        ) || self.handshake_staged.is_none()
        {
            self.terminal = true;
            return Err(RuntimeFailure::fatal_static(
                "handshake generation carried foreign prepared resources",
            ));
        }
        self.terminal = true;
        Ok(BoundWorkerPublicationGenerationV1 {
            coordinator: self.coordinator.take(),
            lifecycle: None,
            binding: self.binding.take(),
            resources: self.resources.take(),
            handshake_staged: self.handshake_staged.take(),
            terminal: false,
        })
    }

    fn bind_complete(
        mut self,
        lifecycle: PendingWorkerLifecycleV1,
    ) -> Result<BoundWorkerPublicationGenerationV1<'coordinator>, RuntimeFailure> {
        if self.binding.is_none() {
            let _retained_lifecycle = std::mem::ManuallyDrop::new(lifecycle);
            self.terminal = true;
            return Err(RuntimeFailure::fatal_static(
                "prepared generation lost its binding",
            ));
        }
        self.terminal = true;
        Ok(BoundWorkerPublicationGenerationV1 {
            coordinator: self.coordinator.take(),
            lifecycle: Some(std::mem::ManuallyDrop::new(lifecycle)),
            binding: self.binding.take(),
            resources: self.resources.take(),
            handshake_staged: self.handshake_staged.take(),
            terminal: false,
        })
    }
}

impl Drop for PreparedWorkerPublicationGenerationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-publication-preparedworkerpublicationgeneration-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            record_worker_activation_abandonment_v1(12);
        }
    }
}

impl Drop for BoundWorkerPublicationGenerationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-publication-boundworkerpublicationgeneration-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            record_worker_activation_abandonment_v1(13);
        }
    }
}

impl BoundWorkerPublicationGenerationV1<'_> {
    fn finish(mut self) -> PendingWorkerPublicationV1 {
        if self.lifecycle.is_none() {
            fatal_invariant_or_shutdown_static("bound worker publication lost its lifecycle");
        }
        if self.binding.is_none() {
            fatal_invariant_or_shutdown_static("bound worker publication lost its binding");
        }
        let lifecycle =
            std::mem::ManuallyDrop::into_inner(self.lifecycle.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "checked worker publication lifecycle disappeared",
                )
            }));
        let binding = self.binding.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("checked worker publication binding disappeared")
        });
        let pending = PendingWorkerPublicationV1::new(lifecycle, binding);
        self.terminal = true;
        pending
    }

    #[doc = "pkthere-allocation-owner|allocation-hot-control-plane-publication-boundworkerpublicationgeneration-activate|hot"]
    pub(super) fn activate(
        mut self,
    ) -> Result<ActivatedWorkerPublicationGenerationV1, RuntimeFailure> {
        let Some(resources) = self.resources.take() else {
            self.terminal = true;
            return Err(RuntimeFailure::fatal_static(
                "bound worker publication lost prepared resources",
            ));
        };
        let resources = std::mem::ManuallyDrop::into_inner(resources);
        match resources {
            PreparedWorkerPublicationResourcesV1::Handshake { publications } => {
                let staged = std::mem::ManuallyDrop::into_inner(
                    self.handshake_staged.take().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "bound handshake publication lost its staged owner",
                        )
                    }),
                );
                let Some(coordinator) = self.coordinator.as_deref_mut() else {
                    FatalRetainedPeerPublicationsV1::new(publications).retain_for_fatal_shutdown();
                    self.terminal = true;
                    return Err(RuntimeFailure::fatal_static(
                        "bound handshake publication lost coordinator",
                    ));
                };
                let workspace = match coordinator
                    .enqueue_peer_publications(publications, staged.worker_capabilities())
                {
                    Ok(workspace) => workspace,
                    Err(_) => {
                        self.terminal = true;
                        return Err(RuntimeFailure::fatal_static(
                            "worker handshake publication enqueue failed after explicit retirement",
                        ));
                    }
                };
                self.lifecycle = Some(std::mem::ManuallyDrop::new(
                    PendingWorkerLifecycleV1::Handshake(
                        handshake::PendingHandshakePublicationV1::after_worker_enqueue(staged),
                    ),
                ));
                let pending = self.finish();
                Ok(ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending })
            }
            PreparedWorkerPublicationResourcesV1::Peer {
                publications,
                sequences,
            } => {
                let Some(coordinator) = self.coordinator.as_deref_mut() else {
                    FatalRetainedPeerGenerationV1::new(
                        publications,
                        std::mem::ManuallyDrop::into_inner(sequences),
                    )
                    .retain_for_fatal_shutdown();
                    self.terminal = true;
                    return Err(RuntimeFailure::fatal_static(
                        "bound publication lost coordinator",
                    ));
                };
                let workspace = match coordinator
                    .enqueue_peer_publications(publications, sequences.as_slice())
                {
                    Ok(workspace) => workspace,
                    Err(_) => {
                        std::mem::ManuallyDrop::into_inner(sequences).retire_control_plane();
                        self.terminal = true;
                        return Err(RuntimeFailure::fatal_static(
                            "worker peer publication enqueue failed after explicit retirement",
                        ));
                    }
                };
                std::mem::ManuallyDrop::into_inner(sequences).retire_control_plane();
                let pending = self.finish();
                Ok(ActivatedWorkerPublicationGenerationV1::Peer { workspace, pending })
            }
            PreparedWorkerPublicationResourcesV1::Topology { sequences } => {
                let publication = match self.lifecycle.as_deref_mut() {
                    Some(PendingWorkerLifecycleV1::Topology(publication)) => publication,
                    _ => {
                        self.terminal = true;
                        return Err(RuntimeFailure::fatal_static(
                            "prepared-topology activation carried another lifecycle",
                        ));
                    }
                };
                let Some(coordinator) = self.coordinator.as_deref_mut() else {
                    self.terminal = true;
                    return Err(RuntimeFailure::fatal_static(
                        "bound publication lost coordinator",
                    ));
                };
                if coordinator
                    .enqueue_generation(publication.summaries_mut(), sequences)
                    .is_err()
                {
                    self.terminal = true;
                    return Err(RuntimeFailure::fatal_static(
                        "worker topology publication enqueue failed after explicit retirement",
                    ));
                }
                let pending = self.finish();
                Ok(ActivatedWorkerPublicationGenerationV1::Topology { pending })
            }
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            PreparedWorkerPublicationResourcesV1::Modeled { resources } => {
                let Some(PendingWorkerLifecycleV1::ModeledGate { gate }) =
                    self.lifecycle.as_deref()
                else {
                    panic!("modeled activation carried another lifecycle");
                };
                gate.confirm()
                    .expect("actual visibility gate remains closed before commands");
                self.coordinator
                    .as_deref_mut()
                    .expect("exact prepared coordinator")
                    .participants
                    .enqueue_modeled(resources)?;
                let pending = self.finish();
                Ok(ActivatedWorkerPublicationGenerationV1::Modeled { pending })
            }
        }
    }
}

#[must_use]
pub(super) enum ActivatedWorkerPublicationGenerationV1 {
    Peer {
        workspace: DrainedWorkerPublicationWorkspaceV1,
        pending: PendingWorkerPublicationV1,
    },
    Topology {
        pending: PendingWorkerPublicationV1,
    },
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Modeled {
        pending: PendingWorkerPublicationV1,
    },
}

impl WorkerSendPublicationCoordinatorV1 {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn modeled_new(coordinator_identity: u64) -> Self {
        Self::new_with_identity(Vec::new(), coordinator_identity)
    }

    fn mark_generation_started(&mut self) -> Result<(), RuntimeFailure> {
        if self.active_generation.is_some() || self.generation_was_started {
            return Err(RuntimeFailure::fatal_static(
                "worker publication generation identity overlapped a live generation",
            ));
        }
        let identity = WorkerPublicationGenerationIdentityV1 {
            coordinator: self.coordinator_identity,
            generation: self.next_generation,
        };
        self.next_generation = self.next_generation.checked_add(1).ok_or_else(|| {
            RuntimeFailure::fatal_static("worker publication generation identity exhausted")
        })?;
        self.active_generation = Some(identity);
        self.activation_binding_issued = false;
        self.generation_was_started = true;
        Ok(())
    }

    pub(super) fn complete_pending_generation(
        &mut self,
        pending: PendingWorkerPublicationV1,
        client_flows: &mut ControlClientFlowTransitionsV1,
        preparation: Option<&mut ControlPlanePreparationV1>,
    ) -> Result<Option<preparation::PublishedTopologyV1>, RuntimeFailure> {
        let expected = pending.binding.identity;
        let retirement = self.complete_generation_retirement(expected)?;
        pending.complete_after_exact_retirement(retirement, client_flows, preparation)
    }

    pub(super) fn new(controls: Vec<Option<WorkerSendPublicationControlV1>>) -> Self {
        // V1 owns exactly one production control plane and therefore exactly
        // one publication coordinator. The singleton identity is a protocol
        // fact; modeled multi-coordinator schedules supply explicit identities.
        Self::new_with_identity(controls, 1)
    }

    fn new_with_identity(
        controls: Vec<Option<WorkerSendPublicationControlV1>>,
        coordinator_identity: u64,
    ) -> Self {
        Self {
            participants: participant_batch::PublicationParticipantBatchV1::new(controls),
            generation_was_started: false,
            coordinator_identity,
            next_generation: 1,
            active_generation: None,
            activation_binding_issued: false,
        }
    }

    pub(super) fn service(&mut self) -> Result<usize, RuntimeFailure> {
        self.participants.service()
    }

    fn has_collected_retirements(&self) -> bool {
        self.participants.has_collected_retirements()
    }

    fn enqueue_generation(
        &mut self,
        summaries: &mut [ReresolveSummary],
        sequences: &super::IcmpSequenceControlOwnersV1,
    ) -> Result<(), RuntimeFailure> {
        if !self.generation_was_started || self.has_collected_retirements() {
            return Err(RuntimeFailure::fatal_static(
                "worker publication enqueue lacked a prepared generation or prior retirement",
            ));
        }
        for (manager_index, summary) in summaries.iter_mut().enumerate() {
            let [client_sequence, upstream_sequence] =
                sequences.worker_capability_pair(manager_index)?;
            let first_handles = summary.handles.duplicate_for_control_plane();
            let second_handles = summary.handles.duplicate_for_control_plane();
            let listener_receiver = summary.listener_receiver.take();
            let upstream_receiver = summary.upstream_receiver.take();
            let result = if let Err(error) = self.enqueue_peer_leg(
                manager_index.saturating_mul(2),
                first_handles,
                listener_receiver,
                &client_sequence,
                &upstream_sequence,
            ) {
                Self::retire_unsubmitted_worker_leg(second_handles, upstream_receiver);
                Err(error)
            } else {
                self.enqueue_peer_leg(
                    manager_index.saturating_mul(2).saturating_add(1),
                    second_handles,
                    upstream_receiver,
                    &client_sequence,
                    &upstream_sequence,
                )
            };
            client_sequence.retire_control_plane();
            upstream_sequence.retire_control_plane();
            result?;
        }
        Ok(())
    }

    fn enqueue_peer_publications(
        &mut self,
        mut publications: Vec<PublishedUpdate>,
        sequences: &[[WorkerIcmpSequenceCapabilityV1; 2]],
    ) -> Result<DrainedWorkerPublicationWorkspaceV1, RuntimeFailure> {
        if !self.generation_was_started || self.has_collected_retirements() {
            return Err(RuntimeFailure::fatal_static(
                "worker peer publication enqueue lacked a prepared generation or prior retirement",
            ));
        }
        while let Some(publication) = publications.pop() {
            let slot = match usize::try_from(
                publication.handles.route.listener.evidence_key.socket_slot,
            ) {
                Ok(slot) => slot,
                Err(_) => {
                    publication.retire_control_plane();
                    Self::retire_unsubmitted_peer_publications(&mut publications);
                    return Err(RuntimeFailure::fatal_static(
                        "worker publication socket slot overflow",
                    ));
                }
            };
            let Some([client_sequence, upstream_sequence]) = sequences.get(slot) else {
                publication.retire_control_plane();
                Self::retire_unsubmitted_peer_publications(&mut publications);
                return Err(RuntimeFailure::fatal_static(
                    "worker peer publication sequence set is incomplete",
                ));
            };
            let PublishedUpdate {
                handles,
                listener_receiver,
                upstream_receiver,
            } = publication;
            let second_handles = handles.duplicate_for_control_plane();
            if let Err(error) = self.enqueue_peer_leg(
                slot.saturating_mul(2),
                handles,
                listener_receiver,
                client_sequence,
                upstream_sequence,
            ) {
                Self::retire_unsubmitted_worker_leg(second_handles, upstream_receiver);
                Self::retire_unsubmitted_peer_publications(&mut publications);
                return Err(error);
            }
            if let Err(error) = self.enqueue_peer_leg(
                slot.saturating_mul(2).saturating_add(1),
                second_handles,
                upstream_receiver,
                client_sequence,
                upstream_sequence,
            ) {
                Self::retire_unsubmitted_peer_publications(&mut publications);
                return Err(error);
            }
        }
        Ok(DrainedWorkerPublicationWorkspaceV1 {
            publications: Some(std::mem::ManuallyDrop::new(publications)),
        })
    }

    pub(crate) fn generation_pending(&self) -> bool {
        self.participants.pending()
    }

    pub(crate) fn first_pending_participant(&self) -> Option<usize> {
        self.participants.first_pending()
    }

    pub(crate) fn retire_collected_control_plane(&mut self) -> Result<(), RuntimeFailure> {
        self.participants.retire_collected()
    }

    fn complete_generation_retirement(
        &mut self,
        expected: WorkerPublicationGenerationIdentityV1,
    ) -> Result<WorkerPublicationRetiredPermitV1, RuntimeFailure> {
        self.complete_generation_retirement_with_validation::<false>(expected)
    }

    fn complete_generation_retirement_with_validation<const SKIP_RETIREMENT: bool>(
        &mut self,
        expected: WorkerPublicationGenerationIdentityV1,
    ) -> Result<WorkerPublicationRetiredPermitV1, RuntimeFailure> {
        if self.generation_pending() {
            return Err(RuntimeFailure::fatal_static(
                "worker publication activation requested before every participant ACK",
            ));
        }
        if !self.generation_was_started {
            return Err(RuntimeFailure::fatal_static(
                "worker publication activation lacked an exact begun generation",
            ));
        }
        if self.active_generation != Some(expected) {
            return Err(RuntimeFailure::fatal_static(
                "worker publication completion targeted a foreign coordinator generation",
            ));
        }
        if !SKIP_RETIREMENT {
            self.retire_collected_control_plane()?;
        }
        self.generation_was_started = false;
        self.active_generation = None;
        self.activation_binding_issued = false;
        Ok(WorkerPublicationRetiredPermitV1 { identity: expected })
    }

    pub(super) fn any_owned(&self) -> bool {
        self.participants.any_owned()
    }
}

#[cfg(all(test, not(miri)))]
mod activation_abandonment_tests;

#[cfg(all(test, miri))]
mod publication_owner_miri_tests {
    #[test]
    #[doc = "pkthere-miri|Control-plane publication workspace ManuallyDrop custody returns or retires exactly once|pkthere|--bin|pkthere|control_plane::publication::publication_owner_miri_tests::drained_workspace_reclaims_or_retires_its_exact_vec_owner_once"]
    fn drained_workspace_reclaims_or_retires_its_exact_vec_owner_once() {
        let reclaimed = super::DrainedWorkerPublicationWorkspaceV1 {
            publications: Some(std::mem::ManuallyDrop::new(Vec::with_capacity(4))),
        }
        .into_reclaimed_capacity();
        assert!(reclaimed.capacity() >= 4);
        drop(reclaimed);

        super::DrainedWorkerPublicationWorkspaceV1 {
            publications: Some(std::mem::ManuallyDrop::new(Vec::with_capacity(3))),
        }
        .retire_control_plane();
    }
}
