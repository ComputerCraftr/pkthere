use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1, deferred_spsc_v1,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::net::packet_transaction::WorkerPublishedSendStateV1;
use crate::net::sock_mgr::worker_bundle::{
    ACK_CAPACITY, PUBLICATION_CAPACITY, SealedWorkerPublicationResourceV1,
    WorkerPublicationBundleV1, publication_workspace_bytes_v1,
};
use crate::net::sock_mgr::worker_publication_transaction::publish_worker_publication_transaction_abandonment_v1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::io;
use std::net::UdpSocket;
use std::time::Instant;

pub(super) const fn workspace_bytes_v1<Resource: WorkerPublicationResourceV1>() -> usize {
    publication_workspace_bytes_v1::<Resource>()
}

pub(crate) trait WorkerPublicationResourceV1:
    SealedWorkerPublicationResourceV1 + Send + Sized
{
    type Staged: Send;
    type Retired: Send;

    fn install_staged(&mut self, staged: Self::Staged) -> Self::Retired;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WorkerPublicationErrorV1 {
    GenerationExhausted,
    PublicationPending,
    ParticipantExited,
    ChannelCorrupted,
    AckGenerationMismatch,
    PublicationEndpointMissing,
    PublicationCursorCorrupted,
    InstalledResourceMissing,
    TerminalResponseDuplicate,
    EmergencyRetirementUnavailable,
    ServingPermitStale,
}

pub(crate) struct WorkerPublicationCollectErrorV1<Resource: WorkerPublicationResourceV1> {
    pub(crate) kind: WorkerPublicationErrorV1,
    pub(crate) response: Option<WorkerPublicationResponseV1<Resource>>,
}

impl<Resource: WorkerPublicationResourceV1> std::fmt::Debug
    for WorkerPublicationCollectErrorV1<Resource>
{
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerPublicationCollectErrorV1")
            .field("kind", &self.kind)
            .field("retains_response", &self.response.is_some())
            .finish()
    }
}

/// Evidence that every resource dependency was prepared before transfer.
/// Installation is infallible; workers cannot acknowledge partial generations.
#[must_use]
pub(crate) struct WorkerReadyResourceV1<Resource>(Resource);

#[must_use]
pub(crate) struct WorkerStagedResourceV1<Resource: WorkerPublicationResourceV1>(Resource::Staged);

pub(crate) fn ready_worker_resource_v1<Resource>(
    resource: Resource,
) -> WorkerReadyResourceV1<Resource> {
    WorkerReadyResourceV1(resource)
}

pub(crate) fn staged_worker_resource_v1<Resource: WorkerPublicationResourceV1>(
    resource: Resource::Staged,
) -> WorkerStagedResourceV1<Resource> {
    WorkerStagedResourceV1(resource)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn modeled_ready_resource_v1<Resource>(
    resource: Resource,
) -> WorkerReadyResourceV1<Resource> {
    WorkerReadyResourceV1(resource)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn modeled_staged_resource_v1<Resource: WorkerPublicationResourceV1>(
    resource: Resource::Staged,
) -> WorkerStagedResourceV1<Resource> {
    WorkerStagedResourceV1(resource)
}

impl<Resource> WorkerReadyResourceV1<Resource> {
    pub(super) fn into_inner(self) -> Resource {
        self.0
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerStagedResourceV1<Resource> {
    pub(crate) fn into_inner(self) -> Resource::Staged {
        self.0
    }
}

#[must_use]
pub(crate) struct WorkerPublicationAckV1<Resource: WorkerPublicationResourceV1> {
    generation: u64,
    retired_old_resource: Resource::Retired,
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationAckV1<Resource> {
    pub(crate) fn into_retired_resource(self) -> Resource::Retired {
        self.retired_old_resource
    }
}

#[must_use]
pub(crate) enum WorkerPublicationResponseV1<Resource: WorkerPublicationResourceV1> {
    Installed(WorkerPublicationAckV1<Resource>),
    Exited(WorkerPublicationExitV1<Resource>),
}

#[must_use]
pub(crate) struct WorkerPublicationExitV1<Resource: WorkerPublicationResourceV1> {
    generation: u64,
    installed_resource: Resource,
    staged_generation: Option<u64>,
    staged_resource: Option<Resource::Staged>,
    unacknowledged_retired_generation: Option<u64>,
    unacknowledged_retired_resource: Option<Resource::Retired>,
}

impl<Resource: WorkerPublicationResourceV1> std::fmt::Debug for WorkerPublicationExitV1<Resource> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerPublicationExitV1")
            .field("generation", &self.generation)
            .field("staged_generation", &self.staged_generation)
            .field(
                "unacknowledged_retired_generation",
                &self.unacknowledged_retired_generation,
            )
            .finish_non_exhaustive()
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationExitV1<Resource> {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn staged_generation(&self) -> Option<u64> {
        self.staged_generation
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Resource,
        Option<Resource::Staged>,
        Option<Resource::Retired>,
    ) {
        (
            self.installed_resource,
            self.staged_resource,
            self.unacknowledged_retired_resource,
        )
    }
}

impl<Resource> WorkerPublicationExitV1<Resource>
where
    Resource: WorkerPublicationResourceV1<Staged = Resource, Retired = Resource>,
{
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn into_resources(self) -> [Option<Resource>; 3] {
        let (installed, staged, retired) = self.into_parts();
        [Some(installed), staged, retired]
    }
}

#[must_use]
pub(crate) struct WorkerPublicationControlV1<Resource: WorkerPublicationResourceV1> {
    publications: DeferredSpscProducerV1<WorkerPublicationBundleV1<Resource>, PUBLICATION_CAPACITY>,
    responses: DeferredSpscConsumerV1<WorkerPublicationResponseV1<Resource>, ACK_CAPACITY>,
    control_wake: Option<std::mem::ManuallyDrop<PendingControlWakeProducerV1>>,
    generation: u64,
    awaiting_generation: Option<u64>,
    participant_exited: bool,
}

#[must_use = "a rejected worker publication returns both control and staged resource ownership"]
pub(crate) struct WorkerPublicationBeginErrorV1<Resource: WorkerPublicationResourceV1> {
    pub(crate) control: WorkerPublicationControlV1<Resource>,
    pub(crate) error: WorkerPublicationErrorV1,
    pub(crate) resource: WorkerStagedResourceV1<Resource>,
}

#[must_use]
pub(crate) struct WorkerPublicationRetirementV1<Resource: WorkerPublicationResourceV1> {
    retirements:
        Option<DeferredSpscConsumerV1<WorkerPublicationExitV1<Resource>, PUBLICATION_CAPACITY>>,
}

#[must_use = "a worker resource publication must be driven to one physical-resource response"]
pub(crate) struct WorkerPublicationTransactionV1<Resource: WorkerPublicationResourceV1> {
    // Lexical abandonment must not close an in-flight endpoint's SPSC lanes
    // (or run any endpoint/resource destructor); the process-fatal supervisor
    // path owns the fixed terminal publication instead.
    pub(super) control: Option<std::mem::ManuallyDrop<WorkerPublicationControlV1<Resource>>>,
    pub(super) generation: u64,
    pub(super) armed: bool,
}

#[must_use = "worker resource publication progress must be retained or terminally processed"]
pub(crate) enum WorkerPublicationProgressV1<Resource: WorkerPublicationResourceV1> {
    Pending(WorkerPublicationTransactionV1<Resource>),
    Complete {
        control: WorkerPublicationControlV1<Resource>,
        response: WorkerPublicationResponseV1<Resource>,
    },
}

#[must_use = "worker publication participation must acknowledge, exit, or return resources"]
pub(crate) struct WorkerPublicationParticipantV1<Resource: WorkerPublicationResourceV1> {
    state: Option<std::mem::ManuallyDrop<WorkerPublicationParticipantStateV1<Resource>>>,
    terminal: bool,
}

/// Resource-bearing publication state is deliberately retained on lexical
/// abandonment. The outer supervised-thread guard publishes fixed panic
/// evidence; unwinding must not run socket/resource cleanup or attempt a
/// multi-lane protocol transaction from `Drop`.
pub(crate) struct WorkerPublicationParticipantStateV1<Resource: WorkerPublicationResourceV1> {
    publications:
        Option<DeferredSpscConsumerV1<WorkerPublicationBundleV1<Resource>, PUBLICATION_CAPACITY>>,
    responses: DeferredSpscProducerV1<WorkerPublicationResponseV1<Resource>, ACK_CAPACITY>,
    emergency_retirement:
        DeferredSpscProducerV1<WorkerPublicationExitV1<Resource>, PUBLICATION_CAPACITY>,
    control_wake: Option<PendingControlWakeProducerV1>,
    installed: Option<(u64, Resource)>,
    pending_response: Option<WorkerPublicationResponseV1<Resource>>,
}

/// Worker-side observation installs pending and publishes retired ownership;
/// callers cannot observe a new generation while retaining the old resource.
#[must_use]
pub(crate) struct WorkerPublicationAccessV1<'resource, Resource> {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    generation: u64,
    resource: &'resource mut Resource,
}

/// Non-cloneable evidence that the worker serviced its publication endpoint at
/// a payload-free iteration boundary. Packet code can borrow only the exact
/// generation named by this permit; it cannot independently advance the
/// publication protocol.
#[must_use = "a serving transaction must return or terminalize its exact participant"]
pub(crate) struct WorkerPublicationServingPermitV1<Resource: WorkerPublicationResourceV1> {
    participant: WorkerPublicationParticipantV1<Resource>,
    generation: u64,
}

#[must_use = "a rejected serving transition returns its exact participant owner"]
pub(crate) struct WorkerPublicationServingBeginErrorV1<Resource: WorkerPublicationResourceV1> {
    pub(crate) participant: WorkerPublicationParticipantV1<Resource>,
    pub(crate) error: WorkerPublicationErrorV1,
}

#[must_use = "a serving transition must consume its exact participant outcome"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum WorkerPublicationServingBeginV1<Resource: WorkerPublicationResourceV1> {
    Serving(Option<std::mem::ManuallyDrop<WorkerPublicationServingPermitV1<Resource>>>),
    Rejected(Option<std::mem::ManuallyDrop<WorkerPublicationServingBeginErrorV1<Resource>>>),
}

#[must_use]
pub(crate) enum ConsumedWorkerPublicationServingBeginV1<Resource: WorkerPublicationResourceV1> {
    Serving(WorkerPublicationServingPermitV1<Resource>),
    Rejected(WorkerPublicationServingBeginErrorV1<Resource>),
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Resource: WorkerPublicationResourceV1> WorkerPublicationServingBeginV1<Resource> {
    pub(crate) fn expect_for_model(
        self,
        message: &'static str,
    ) -> WorkerPublicationServingPermitV1<Resource> {
        match self.consume() {
            ConsumedWorkerPublicationServingBeginV1::Serving(permit) => permit,
            ConsumedWorkerPublicationServingBeginV1::Rejected(_) => {
                fatal_invariant_or_shutdown_static(message)
            }
        }
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationServingBeginV1<Resource> {
    pub(crate) fn consume(mut self) -> ConsumedWorkerPublicationServingBeginV1<Resource> {
        match &mut self {
            Self::Serving(permit) => ConsumedWorkerPublicationServingBeginV1::Serving(
                std::mem::ManuallyDrop::into_inner(permit.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "worker publication serving result lost its exact permit",
                    )
                })),
            ),
            Self::Rejected(error) => ConsumedWorkerPublicationServingBeginV1::Rejected(
                std::mem::ManuallyDrop::into_inner(error.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "worker publication serving rejection lost its exact participant",
                    )
                })),
            ),
        }
    }
}

impl<Resource: WorkerPublicationResourceV1> Drop for WorkerPublicationServingBeginV1<Resource> {
    #[doc = "pkthere-allocation-owner|worker-publication-serving-begin-v1|drop"]
    fn drop(&mut self) {
        match self {
            Self::Serving(Some(_)) => {
                publish_worker_publication_abandonment_v1();
            }
            Self::Rejected(Some(_)) => {
                publish_worker_publication_abandonment_v1();
            }
            Self::Serving(_) | Self::Rejected(_) => {}
        }
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationServingPermitV1<Resource> {
    pub(crate) fn access(
        &mut self,
    ) -> Result<WorkerPublicationAccessV1<'_, Resource>, WorkerPublicationErrorV1> {
        if self.participant.pending_response.is_some() {
            return Err(WorkerPublicationErrorV1::PublicationPending);
        }
        let (generation, resource) = self
            .participant
            .installed
            .as_mut()
            .ok_or(WorkerPublicationErrorV1::ParticipantExited)?;
        if *generation != self.generation {
            return Err(WorkerPublicationErrorV1::ServingPermitStale);
        }
        Ok(WorkerPublicationAccessV1 {
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            generation: *generation,
            resource,
        })
    }

    pub(crate) fn finish(self) -> WorkerPublicationParticipantV1<Resource> {
        self.participant
    }
}

impl<'resource, Resource> WorkerPublicationAccessV1<'resource, Resource> {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) const fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) const fn modeled_resource(&self) -> &Resource {
        self.resource
    }

    pub(crate) fn resource_mut(self) -> &'resource mut Resource {
        self.resource
    }
}

#[must_use]
pub(crate) struct WorkerPublicationEndpointsV1<Resource: WorkerPublicationResourceV1> {
    control: WorkerPublicationControlV1<Resource>,
    participant: WorkerPublicationParticipantV1<Resource>,
    retirement: WorkerPublicationRetirementV1<Resource>,
}

#[must_use]
struct WorkerPublicationPartsV1<Resource: WorkerPublicationResourceV1> {
    control: WorkerPublicationControlV1<Resource>,
    state: WorkerPublicationParticipantStateV1<Resource>,
    retirement: WorkerPublicationRetirementV1<Resource>,
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationEndpointsV1<Resource> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        WorkerPublicationControlV1<Resource>,
        WorkerPublicationParticipantV1<Resource>,
        WorkerPublicationRetirementV1<Resource>,
    ) {
        (self.control, self.participant, self.retirement)
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn modeled_worker_publication_v1<Resource: WorkerPublicationResourceV1>(
    initial_generation: u64,
    initial_resource: WorkerReadyResourceV1<Resource>,
) -> Result<WorkerPublicationEndpointsV1<Resource>, WorkerPublicationErrorV1> {
    worker_resource_publication_v1(initial_generation, initial_resource, None)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) fn modeled_worker_publication_abandonment_v1<Resource: WorkerPublicationResourceV1>(
    initial_generation: u64,
    initial_resource: WorkerReadyResourceV1<Resource>,
) -> Result<ModeledWorkerPublicationAbandonmentEndpointsV1<Resource>, WorkerPublicationErrorV1> {
    let WorkerPublicationPartsV1 {
        control,
        state,
        retirement,
    } = worker_resource_publication_parts_v1(initial_generation, initial_resource, None)?;
    Ok(ModeledWorkerPublicationAbandonmentEndpointsV1 {
        control,
        abandonment: ModeledWorkerPublicationAbandonmentV1 {
            state: std::mem::ManuallyDrop::new(state),
        },
        retirement,
    })
}

pub(crate) fn worker_control_publication_v1<Resource: WorkerPublicationResourceV1>(
    initial_generation: u64,
    initial_resource: WorkerReadyResourceV1<Resource>,
    control_wake: PendingControlWakeProducerV1,
) -> Result<WorkerPublicationEndpointsV1<Resource>, WorkerPublicationErrorV1> {
    worker_resource_publication_v1(initial_generation, initial_resource, Some(control_wake))
}

pub(super) fn worker_resource_publication_v1<Resource: WorkerPublicationResourceV1>(
    initial_generation: u64,
    initial_resource: WorkerReadyResourceV1<Resource>,
    control_wake: Option<PendingControlWakeProducerV1>,
) -> Result<WorkerPublicationEndpointsV1<Resource>, WorkerPublicationErrorV1> {
    let WorkerPublicationPartsV1 {
        control,
        state,
        retirement,
    } = worker_resource_publication_parts_v1(initial_generation, initial_resource, control_wake)?;
    Ok(WorkerPublicationEndpointsV1 {
        control,
        participant: WorkerPublicationParticipantV1 {
            state: Some(std::mem::ManuallyDrop::new(state)),
            terminal: false,
        },
        retirement,
    })
}

fn worker_resource_publication_parts_v1<Resource: WorkerPublicationResourceV1>(
    initial_generation: u64,
    initial_resource: WorkerReadyResourceV1<Resource>,
    control_wake: Option<PendingControlWakeProducerV1>,
) -> Result<WorkerPublicationPartsV1<Resource>, WorkerPublicationErrorV1> {
    if initial_generation == 0 {
        return Err(WorkerPublicationErrorV1::ChannelCorrupted);
    }
    let (publication_tx, publication_rx) =
        deferred_spsc_v1().map_err(|_| WorkerPublicationErrorV1::ChannelCorrupted)?;
    let (response_tx, response_rx) =
        deferred_spsc_v1().map_err(|_| WorkerPublicationErrorV1::ChannelCorrupted)?;
    let (retirement_tx, retirement_rx) =
        deferred_spsc_v1().map_err(|_| WorkerPublicationErrorV1::ChannelCorrupted)?;
    let publication_wake = control_wake
        .as_ref()
        .map(PendingControlWakeProducerV1::clone_for_transfer);
    Ok(WorkerPublicationPartsV1 {
        control: WorkerPublicationControlV1 {
            publications: publication_tx,
            responses: response_rx,
            control_wake: publication_wake.map(std::mem::ManuallyDrop::new),
            generation: initial_generation,
            awaiting_generation: None,
            participant_exited: false,
        },
        state: WorkerPublicationParticipantStateV1 {
            publications: Some(publication_rx),
            responses: response_tx,
            emergency_retirement: retirement_tx,
            control_wake,
            installed: Some((initial_generation, initial_resource.into_inner())),
            pending_response: None,
        },
        retirement: WorkerPublicationRetirementV1 {
            retirements: Some(retirement_rx),
        },
    })
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationRetirementV1<Resource> {
    pub(crate) fn try_collect(
        &mut self,
    ) -> Result<Option<WorkerPublicationExitV1<Resource>>, WorkerPublicationErrorV1> {
        self.retirements
            .as_mut()
            .ok_or(WorkerPublicationErrorV1::PublicationEndpointMissing)?
            .try_pop()
            .map_err(|_| WorkerPublicationErrorV1::ChannelCorrupted)
    }

    /// Consumes the exact emergency-retirement consumer after the worker's
    /// corresponding producer has reached normal terminal publication.
    pub(crate) fn terminal_release(&mut self) {
        self.retirements
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "worker retirement endpoint was already released",
                )
            })
            .close();
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationControlV1<Resource> {
    /// Releases both control-side endpoint anchors after the participant's
    /// terminal response has been collected. This is the normal consuming
    /// finality path; armed lexical Drop remains retention-only.
    pub(crate) fn terminal_release(mut self) {
        if !self.participant_exited || self.awaiting_generation.is_some() {
            fatal_invariant_or_shutdown_static(
                "worker publication control released before terminal collection",
            );
        }
        self.publications.terminal_release();
        self.responses.close();
        if let Some(wake) = self.control_wake.take() {
            std::mem::ManuallyDrop::into_inner(wake).terminal_release();
        }
    }

    pub(crate) fn begin(
        mut self,
        resource: WorkerStagedResourceV1<Resource>,
    ) -> Result<WorkerPublicationTransactionV1<Resource>, WorkerPublicationBeginErrorV1<Resource>>
    {
        if self.participant_exited {
            return Err(WorkerPublicationBeginErrorV1 {
                control: self,
                error: WorkerPublicationErrorV1::ParticipantExited,
                resource,
            });
        }
        if self.awaiting_generation.is_some() {
            return Err(WorkerPublicationBeginErrorV1 {
                control: self,
                error: WorkerPublicationErrorV1::PublicationPending,
                resource,
            });
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return Err(WorkerPublicationBeginErrorV1 {
                control: self,
                error: WorkerPublicationErrorV1::GenerationExhausted,
                resource,
            });
        };
        let bundle = WorkerPublicationBundleV1 {
            generation,
            resource,
        };
        match self.publications.try_push(bundle) {
            Ok(()) => {
                self.generation = generation;
                self.awaiting_generation = Some(generation);
                if let Some(wake) = self.control_wake.as_deref() {
                    wake.notify();
                }
                Ok(WorkerPublicationTransactionV1 {
                    control: Some(std::mem::ManuallyDrop::new(self)),
                    generation,
                    armed: true,
                })
            }
            Err(error) => {
                let bundle = match error {
                    DeferredSpscPushErrorV1::Full(bundle) => {
                        return Err(WorkerPublicationBeginErrorV1 {
                            control: self,
                            error: WorkerPublicationErrorV1::PublicationPending,
                            resource: bundle.resource,
                        });
                    }
                    DeferredSpscPushErrorV1::ConsumerClosed(bundle) => {
                        self.participant_exited = true;
                        return Err(WorkerPublicationBeginErrorV1 {
                            control: self,
                            error: WorkerPublicationErrorV1::ParticipantExited,
                            resource: bundle.resource,
                        });
                    }
                    DeferredSpscPushErrorV1::CursorExhausted(bundle)
                    | DeferredSpscPushErrorV1::Corrupted(bundle) => bundle,
                };
                Err(WorkerPublicationBeginErrorV1 {
                    control: self,
                    error: WorkerPublicationErrorV1::ChannelCorrupted,
                    resource: bundle.resource,
                })
            }
        }
    }

    pub(super) fn try_collect(
        &mut self,
    ) -> Result<
        Option<WorkerPublicationResponseV1<Resource>>,
        WorkerPublicationCollectErrorV1<Resource>,
    > {
        let response = self
            .responses
            .try_pop()
            .map_err(|_| WorkerPublicationCollectErrorV1 {
                kind: WorkerPublicationErrorV1::ChannelCorrupted,
                response: None,
            })?;
        let Some(response) = response else {
            return Ok(None);
        };
        match response {
            WorkerPublicationResponseV1::Installed(ack) => {
                if self.awaiting_generation != Some(ack.generation) {
                    return Err(WorkerPublicationCollectErrorV1 {
                        kind: WorkerPublicationErrorV1::AckGenerationMismatch,
                        response: Some(WorkerPublicationResponseV1::Installed(ack)),
                    });
                }
                self.awaiting_generation = None;
                Ok(Some(WorkerPublicationResponseV1::Installed(ack)))
            }
            WorkerPublicationResponseV1::Exited(exit) => {
                if !self.validate_terminal_generation(&exit) {
                    return Err(WorkerPublicationCollectErrorV1 {
                        kind: WorkerPublicationErrorV1::AckGenerationMismatch,
                        response: Some(WorkerPublicationResponseV1::Exited(exit)),
                    });
                }
                Ok(Some(WorkerPublicationResponseV1::Exited(exit)))
            }
        }
    }

    pub(crate) fn try_collect_response(
        &mut self,
    ) -> Result<
        Option<WorkerPublicationResponseV1<Resource>>,
        WorkerPublicationCollectErrorV1<Resource>,
    > {
        self.try_collect()
    }

    fn validate_terminal_generation(&mut self, exit: &WorkerPublicationExitV1<Resource>) -> bool {
        let terminal_pending_generation = exit
            .staged_generation
            .or(exit.unacknowledged_retired_generation);
        if self.awaiting_generation != terminal_pending_generation {
            return false;
        }
        self.participant_exited = true;
        self.awaiting_generation = None;
        true
    }
}

impl<Resource: WorkerPublicationResourceV1> Drop for WorkerPublicationTransactionV1<Resource> {
    #[doc = "pkthere-allocation-owner|worker-publication-transaction-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            publish_worker_publication_transaction_abandonment_v1();
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use = "the Loom retention owner must remain live until observations complete"]
pub(super) struct RetainedWorkerPublicationControlForModelV1<Resource: WorkerPublicationResourceV1>(
    pub(super) std::mem::ManuallyDrop<WorkerPublicationControlV1<Resource>>,
);

impl<Resource: WorkerPublicationResourceV1> std::ops::Deref
    for WorkerPublicationParticipantV1<Resource>
{
    type Target = WorkerPublicationParticipantStateV1<Resource>;

    fn deref(&self) -> &Self::Target {
        self.state.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "worker publication participant lost its retained state",
            )
        })
    }
}

impl WorkerPublicationParticipantV1<WorkerPublishedSendStateV1> {
    pub(in crate::net) fn wait_for_receive(
        &mut self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<()> {
        let (_, resource) = self.installed.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        resource.wait_for_receive(wake, deadline)
    }
}

impl<Resource: WorkerPublicationResourceV1> std::ops::DerefMut
    for WorkerPublicationParticipantV1<Resource>
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "worker publication participant lost its retained state",
            )
        })
    }
}

impl<Resource: WorkerPublicationResourceV1> WorkerPublicationParticipantV1<Resource> {
    /// Builds a controlled initial state for shutdown-finality fault tests.
    /// The consuming transform closes the real publication consumer; it does
    /// not inject an error result or expose mutable protocol state.
    #[cfg(test)]
    pub(crate) fn with_closed_publication_for_fault_test(mut self) -> Self {
        self.publications
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "worker publication fault fixture closed its consumer twice",
                )
            })
            .close();
        self
    }

    fn release_terminal_state(&mut self) {
        let state = self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "terminal worker publication lost its retained state",
            )
        });
        let mut state = std::mem::ManuallyDrop::into_inner(state);
        state
            .publications
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "terminal worker publication lost its publication consumer",
                )
            })
            .close();
        state.responses.terminal_release();
        state.emergency_retirement.terminal_release();
        drop(state.control_wake);
        if state.installed.is_some() || state.pending_response.is_some() {
            fatal_invariant_or_shutdown_static(
                "terminal worker publication retained untransferred resources",
            );
        }
    }

    fn take_installed(&mut self) -> (u64, Resource) {
        self.installed.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "armed worker publication participant lost its installed resource",
            )
        })
    }

    fn service_serving_iteration(&mut self) -> Result<u64, WorkerPublicationErrorV1> {
        self.flush_pending_response()?;
        let publication = self
            .publications
            .as_mut()
            .ok_or(WorkerPublicationErrorV1::ParticipantExited)?
            .try_pop()
            .map_err(|_| WorkerPublicationErrorV1::ChannelCorrupted)?;
        if let Some(publication) = publication {
            let Some(_) = self.installed.as_ref() else {
                return Err(WorkerPublicationErrorV1::ParticipantExited);
            };
            let (_, mut installed_resource) = self.take_installed();
            let retired_old_resource =
                installed_resource.install_staged(publication.resource.into_inner());
            self.installed = Some((publication.generation, installed_resource));
            self.pending_response = Some(WorkerPublicationResponseV1::Installed(
                WorkerPublicationAckV1 {
                    generation: publication.generation,
                    retired_old_resource,
                },
            ));
            self.flush_pending_response()?;
        }
        let (generation, _resource) = self
            .installed
            .as_mut()
            .ok_or(WorkerPublicationErrorV1::ParticipantExited)?;
        Ok(*generation)
    }

    pub(crate) fn begin_serving_iteration(self) -> WorkerPublicationServingBeginV1<Resource> {
        let mut participant = self;
        match participant.service_serving_iteration() {
            Ok(generation) => WorkerPublicationServingBeginV1::Serving(Some(
                std::mem::ManuallyDrop::new(WorkerPublicationServingPermitV1 {
                    participant,
                    generation,
                }),
            )),
            Err(error) => {
                WorkerPublicationServingBeginV1::Rejected(Some(std::mem::ManuallyDrop::new(
                    WorkerPublicationServingBeginErrorV1 { participant, error },
                )))
            }
        }
    }

    fn flush_pending_response(&mut self) -> Result<(), WorkerPublicationErrorV1> {
        let Some(response) = self.pending_response.take() else {
            return Ok(());
        };
        match self.responses.try_push(response) {
            Ok(()) => {
                if let Some(wake) = &self.control_wake {
                    wake.notify();
                }
                Ok(())
            }
            Err(error) => {
                self.pending_response = Some(error.into_value());
                Err(WorkerPublicationErrorV1::PublicationPending)
            }
        }
    }

    pub(crate) fn exit_to_control_plane(mut self) -> Result<(), WorkerPublicationErrorV1> {
        let exit = self.take_terminal_resources()?;
        match self.publish_terminal_response(WorkerPublicationResponseV1::Exited(exit)) {
            Ok(()) => {
                self.release_terminal_state();
                Ok(())
            }
            Err(exit) => {
                self.emergency_retirement.try_push(exit).map_err(|error| {
                    let _retained_until_process_exit =
                        std::mem::ManuallyDrop::new(error.into_value());
                    WorkerPublicationErrorV1::EmergencyRetirementUnavailable
                })?;
                if let Some(wake) = &self.control_wake {
                    wake.notify();
                }
                self.terminal = true;
                self.release_terminal_state();
                Ok(())
            }
        }
    }

    fn take_terminal_resources(
        &mut self,
    ) -> Result<WorkerPublicationExitV1<Resource>, WorkerPublicationErrorV1> {
        match self.flush_pending_response() {
            Ok(()) | Err(WorkerPublicationErrorV1::PublicationPending) => {}
            Err(error) => return Err(error),
        }
        if matches!(
            self.pending_response.as_ref(),
            Some(WorkerPublicationResponseV1::Exited(_))
        ) {
            return Err(WorkerPublicationErrorV1::TerminalResponseDuplicate);
        }
        let staged = self
            .publications
            .as_mut()
            .ok_or(WorkerPublicationErrorV1::PublicationEndpointMissing)?
            .try_pop()
            .map_err(|_| WorkerPublicationErrorV1::PublicationCursorCorrupted)?;
        let (unacknowledged_retired_generation, unacknowledged_retired_resource) =
            match self.pending_response.take() {
                Some(WorkerPublicationResponseV1::Installed(ack)) => {
                    (Some(ack.generation), Some(ack.retired_old_resource))
                }
                Some(WorkerPublicationResponseV1::Exited(_)) => {
                    return Err(WorkerPublicationErrorV1::TerminalResponseDuplicate);
                }
                None => (None, None),
            };
        let (staged_generation, staged_resource) = staged.map_or((None, None), |bundle| {
            (Some(bundle.generation), Some(bundle.resource.into_inner()))
        });
        let (generation, installed_resource) = self
            .installed
            .take()
            .ok_or(WorkerPublicationErrorV1::InstalledResourceMissing)?;
        Ok(WorkerPublicationExitV1 {
            generation,
            installed_resource,
            staged_generation,
            staged_resource,
            unacknowledged_retired_generation,
            unacknowledged_retired_resource,
        })
    }

    fn publish_terminal_response(
        &mut self,
        response: WorkerPublicationResponseV1<Resource>,
    ) -> Result<(), WorkerPublicationExitV1<Resource>> {
        match self.responses.try_push(response) {
            Ok(()) => {
                self.terminal = true;
                if let Some(wake) = &self.control_wake {
                    wake.notify();
                }
                Ok(())
            }
            Err(error) => {
                self.terminal = true;
                match error.into_value() {
                    WorkerPublicationResponseV1::Exited(exit) => Err(exit),
                    WorkerPublicationResponseV1::Installed(_) => {
                        fatal_invariant_or_shutdown_static(
                            "exit publication returned a nonterminal response",
                        )
                    }
                }
            }
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use]
pub(super) struct ModeledWorkerPublicationAbandonmentEndpointsV1<
    Resource: WorkerPublicationResourceV1,
> {
    control: WorkerPublicationControlV1<Resource>,
    abandonment: ModeledWorkerPublicationAbandonmentV1<Resource>,
    retirement: WorkerPublicationRetirementV1<Resource>,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Resource: WorkerPublicationResourceV1>
    ModeledWorkerPublicationAbandonmentEndpointsV1<Resource>
{
    pub(super) fn into_parts(
        self,
    ) -> (
        WorkerPublicationControlV1<Resource>,
        ModeledWorkerPublicationAbandonmentV1<Resource>,
        WorkerPublicationRetirementV1<Resource>,
    ) {
        (self.control, self.abandonment, self.retirement)
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use = "modeled abandonment must publish fixed evidence and retain exact state"]
pub(super) struct ModeledWorkerPublicationAbandonmentV1<Resource: WorkerPublicationResourceV1> {
    state: std::mem::ManuallyDrop<WorkerPublicationParticipantStateV1<Resource>>,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Resource: WorkerPublicationResourceV1> ModeledWorkerPublicationAbandonmentV1<Resource> {
    pub(super) fn publish_fixed_evidence(
        self,
    ) -> RetainedWorkerPublicationStateForModelV1<Resource> {
        publish_worker_publication_abandonment_v1();
        RetainedWorkerPublicationStateForModelV1(self.state)
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[must_use = "the Loom retention owner must remain live until observations complete"]
pub(super) struct RetainedWorkerPublicationStateForModelV1<Resource: WorkerPublicationResourceV1>(
    std::mem::ManuallyDrop<WorkerPublicationParticipantStateV1<Resource>>,
);

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Resource: WorkerPublicationResourceV1> RetainedWorkerPublicationStateForModelV1<Resource> {
    pub(super) fn release_after_observation(self) {
        drop(std::mem::ManuallyDrop::into_inner(self.0));
    }
}

fn publish_worker_publication_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(receiver_claim_emergency_failure_code(9));
}

impl<Resource: WorkerPublicationResourceV1> Drop for WorkerPublicationParticipantV1<Resource> {
    #[doc = "pkthere-allocation-owner|worker-publication-participant-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            // ManuallyDrop keeps abandonment inert; the outer guard owns shutdown and wake.
            // No lane, socket, retirement protocol, or resource destructor runs here.
            publish_worker_publication_abandonment_v1();
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) use super::worker_publication_test_support;
