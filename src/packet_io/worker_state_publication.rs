use crate::atomic_core::OwnershipTransferOutcomeV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::WorkerSocketIoRetirement;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::Lifecycle;
use crate::deferred_observability::publish_worker_reason;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
#[cfg(all(test, not(miri)))]
use crate::net::managed_socket::ManagedSocket;
use crate::net::managed_socket::SocketIoLane;
use crate::net::packet_transaction::send_capability::{
    PreparedWorkerSendUpdateV1, RetiredWorkerSendResourcesV1, WorkerRouteIdentityV1,
    WorkerSendCapabilityV1,
};
use crate::net::sock_mgr::PreparedReceiverPublicationV1;
use crate::net::sock_mgr::RetiredReceiverPublicationV1;
use crate::net::sock_mgr::WorkerPublicationServingPermitV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::net::sock_mgr::worker_publication::ConsumedWorkerPublicationServingBeginV1::Rejected;
use crate::net::sock_mgr::worker_publication::ConsumedWorkerPublicationServingBeginV1::Serving;
use crate::net::sock_mgr::worker_publication::WorkerPublicationBeginErrorV1;
use crate::net::sock_mgr::worker_publication::WorkerPublicationExitV1;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationCollectErrorV1, WorkerPublicationControlV1, WorkerPublicationErrorV1,
    WorkerPublicationParticipantV1, WorkerPublicationProgressV1, WorkerPublicationResourceV1,
    WorkerPublicationResponseV1, WorkerPublicationRetirementV1, WorkerPublicationTransactionV1,
    ready_worker_resource_v1, staged_worker_resource_v1, worker_control_publication_v1,
};
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::io;
use std::net::UdpSocket;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum WorkerSendPublicationErrorV1 {
    GenerationExhausted,
    PublicationPending,
    ParticipantExited,
    TransportCorrupted,
    GenerationMismatch,
    ResourcePreparation,
    PublicationEndpointMissing,
    PublicationCursorCorrupted,
    InstalledResourceMissing,
    TerminalResponseDuplicate,
    EmergencyRetirementUnavailable,
}

impl WorkerSendPublicationErrorV1 {
    pub(crate) const fn diagnostic_code(self) -> u64 {
        match self {
            Self::GenerationExhausted => 1,
            Self::PublicationPending => 2,
            Self::ParticipantExited => 3,
            Self::TransportCorrupted => 4,
            Self::GenerationMismatch => 5,
            Self::ResourcePreparation => 6,
            Self::PublicationEndpointMissing => 7,
            Self::PublicationCursorCorrupted => 8,
            Self::InstalledResourceMissing => 9,
            Self::TerminalResponseDuplicate => 10,
            Self::EmergencyRetirementUnavailable => 11,
        }
    }
}

pub(super) fn client_resource_retirement_failure(
    error: WorkerSendPublicationErrorV1,
) -> RuntimeFailure {
    publish_worker_reason(Error, Lifecycle, [error.diagnostic_code(), 1, 1, 0])
        .discard_observational();
    RuntimeFailure::fatal_static("worker resource retirement failed")
}

pub(super) fn upstream_resource_retirement_failure(
    error: WorkerSendPublicationErrorV1,
) -> RuntimeFailure {
    publish_worker_reason(Error, Lifecycle, [error.diagnostic_code(), 0, 1, 0])
        .discard_observational();
    RuntimeFailure::fatal_static("worker resource retirement failed")
}

pub(super) fn report_client_publication_failure(error: WorkerSendPublicationErrorV1) {
    publish_worker_reason(Error, Lifecycle, [error.diagnostic_code(), 1, 3, 0])
        .discard_observational();
}

pub(super) fn report_upstream_publication_failure(error: WorkerSendPublicationErrorV1) {
    publish_worker_reason(Error, Lifecycle, [error.diagnostic_code(), 0, 3, 0])
        .discard_observational();
}

/// Complete physical send-side state installed in one forwarding worker.
/// Replacement is owned by the shared worker-publication state machine.
#[must_use]
#[doc = "pkthere-semantic-classification|worker-send-publication"]
pub(crate) struct WorkerPublishedSendStateV1 {
    pub(crate) receiver: super::PacketReceiver,
    pub(crate) bundle: WorkerSocketBundleV1,
    pub(crate) primary: WorkerSendCapabilityV1,
    pub(crate) auxiliary: Option<WorkerSendCapabilityV1>,
    pub(crate) client_sequence: WorkerIcmpSequenceCapabilityV1,
    pub(crate) upstream_sequence: WorkerIcmpSequenceCapabilityV1,
}

impl WorkerPublishedSendStateV1 {
    pub(in crate::net) fn wait_for_receive(
        &mut self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<()> {
        self.receiver.wait_advisory(wake, deadline)
    }

    pub(crate) const fn new(
        receiver: super::PacketReceiver,
        bundle: WorkerSocketBundleV1,
        primary: WorkerSendCapabilityV1,
        auxiliary: Option<WorkerSendCapabilityV1>,
        client_sequence: WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        Self {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
        }
    }

    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
        } = self;
        let (receiver_result, transport) = receiver.retire().into_parts();
        transport.retire();
        let primary_result = primary.retire();
        let auxiliary_result = auxiliary.map_or(Ok(()), WorkerSendCapabilityV1::retire);
        client_sequence.retire_control_plane();
        upstream_sequence.retire_control_plane();
        bundle.retire_control_plane();
        receiver_result.and(primary_result).and(auxiliary_result)
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|prepared-worker-send-publication"]
pub(crate) struct PreparedWorkerSendPublicationV1 {
    receiver: Option<PreparedReceiverPublicationV1>,
    bundle: WorkerSocketBundleV1,
    primary: PreparedWorkerSendUpdateV1,
    auxiliary: Option<PreparedWorkerSendUpdateV1>,
    client_sequence: WorkerIcmpSequenceCapabilityV1,
    upstream_sequence: WorkerIcmpSequenceCapabilityV1,
}

impl PreparedWorkerSendPublicationV1 {
    fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
        } = self;
        let receiver = receiver.map_or(Ok(()), |receiver| receiver.retire_control_plane());
        let transport_retirement =
            SendTransportRetirementTransactionV1::new(bundle, primary, auxiliary);
        client_sequence.retire_control_plane();
        upstream_sequence.retire_control_plane();
        let transport = transport_retirement.terminal_release();
        receiver.and(transport)
    }

    fn cancel_begin(self) -> WorkerSocketBundleV1 {
        let Self {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
        } = self;
        if let Some(receiver) = receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_retirement_failure();
        }
        if primary.retire_control_plane().is_err() {
            publish_retirement_failure();
        }
        if let Some(auxiliary) = auxiliary
            && auxiliary.retire_control_plane().is_err()
        {
            publish_retirement_failure();
        }
        client_sequence.retire_control_plane();
        upstream_sequence.retire_control_plane();
        bundle
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|retired-worker-send-publication"]
pub(crate) struct RetiredWorkerSendPublicationV1 {
    receiver: Option<RetiredReceiverPublicationV1>,
    bundle: WorkerSocketBundleV1,
    primary: RetiredWorkerSendResourcesV1,
    auxiliary: Option<RetiredWorkerSendResourcesV1>,
    client_sequence: WorkerIcmpSequenceCapabilityV1,
    upstream_sequence: WorkerIcmpSequenceCapabilityV1,
    installed_primary: WorkerRouteIdentityV1,
    installed_auxiliary: Option<WorkerRouteIdentityV1>,
}

impl RetiredWorkerSendPublicationV1 {
    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
            installed_primary: _,
            installed_auxiliary: _,
        } = self;
        let receiver = receiver.map_or(Ok(()), |receiver| receiver.retire_control_plane());
        let transport_retirement =
            SendTransportRetirementTransactionV1::new(bundle, primary, auxiliary);
        client_sequence.retire_control_plane();
        upstream_sequence.retire_control_plane();
        let transport = transport_retirement.terminal_release();
        receiver.and(transport)
    }

    #[cfg(test)]
    pub(crate) fn sequence_identities_for_test(&self) -> [u64; 2] {
        [
            self.client_sequence.identity(),
            self.upstream_sequence.identity(),
        ]
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn returned_receiver_matches_for_test(&self, socket: &ManagedSocket) -> bool {
        self.receiver
            .as_ref()
            .is_some_and(|receiver| receiver.same_descriptor_for_test(socket))
    }
}

/// Bound transaction that owns both concrete send backends and their exact
/// socket bundle before any retirement operation can run.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "send backend retirement evidence must consume its exact socket bundle"]
pub(in crate::net::packet_transaction) struct SendTransportRetirementTransactionV1<Backend> {
    bundle: Option<std::mem::ManuallyDrop<WorkerSocketBundleV1>>,
    primary_owner: Option<std::mem::ManuallyDrop<Backend>>,
    auxiliary_owner: Option<std::mem::ManuallyDrop<Option<Backend>>>,
    primary: Option<std::mem::ManuallyDrop<io::Result<()>>>,
    auxiliary: Option<std::mem::ManuallyDrop<io::Result<()>>>,
    armed: bool,
}

pub(in crate::net::packet_transaction) trait SendBackendRetirementV1 {
    fn retire_backend(self) -> io::Result<()>;
}

impl SendBackendRetirementV1 for PreparedWorkerSendUpdateV1 {
    fn retire_backend(self) -> io::Result<()> {
        self.retire_control_plane()
    }
}

impl SendBackendRetirementV1 for RetiredWorkerSendResourcesV1 {
    fn retire_backend(self) -> io::Result<()> {
        self.retire_control_plane()
    }
}

impl<Backend: SendBackendRetirementV1> SendTransportRetirementTransactionV1<Backend> {
    pub(in crate::net::packet_transaction) fn new(
        bundle: WorkerSocketBundleV1,
        primary: Backend,
        auxiliary: Option<Backend>,
    ) -> Self {
        Self {
            bundle: Some(std::mem::ManuallyDrop::new(bundle)),
            primary_owner: Some(std::mem::ManuallyDrop::new(primary)),
            auxiliary_owner: Some(std::mem::ManuallyDrop::new(auxiliary)),
            primary: None,
            auxiliary: None,
            armed: true,
        }
    }

    fn terminal_release(mut self) -> io::Result<()> {
        let primary_owner =
            std::mem::ManuallyDrop::into_inner(self.primary_owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("send retirement lost its primary backend owner")
            }));
        self.primary = Some(std::mem::ManuallyDrop::new(primary_owner.retire_backend()));
        let auxiliary_owner =
            std::mem::ManuallyDrop::into_inner(self.auxiliary_owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "send retirement lost its auxiliary backend owner",
                )
            }));
        self.auxiliary = Some(std::mem::ManuallyDrop::new(
            auxiliary_owner.map_or(Ok(()), SendBackendRetirementV1::retire_backend),
        ));
        let bundle = std::mem::ManuallyDrop::into_inner(self.bundle.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("send retirement lost its exact socket bundle")
        }));
        bundle.retire_control_plane();
        let primary =
            std::mem::ManuallyDrop::into_inner(self.primary.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "send retirement lost its primary backend evidence",
                )
            }));
        let auxiliary =
            std::mem::ManuallyDrop::into_inner(self.auxiliary.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "send retirement lost its auxiliary backend evidence",
                )
            }));
        self.armed = false;
        primary.and(auxiliary)
    }
}

impl<Backend> Drop for SendTransportRetirementTransactionV1<Backend> {
    #[doc = "pkthere-allocation-owner|send-transport-retirement-transaction-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(24));
        }
    }
}

impl WorkerPublicationResourceV1 for WorkerPublishedSendStateV1 {
    type Staged = PreparedWorkerSendPublicationV1;
    type Retired = RetiredWorkerSendPublicationV1;

    fn install_staged(&mut self, staged: Self::Staged) -> Self::Retired {
        let receiver = staged
            .receiver
            .map(|receiver| self.receiver.install_receiver_publication(receiver));
        let retired_bundle = std::mem::replace(&mut self.bundle, staged.bundle);
        let primary = self.primary.install_prepared_publication(staged.primary);
        let auxiliary = match (self.auxiliary.as_mut(), staged.auxiliary) {
            (Some(installed), Some(update)) => Some(installed.install_prepared_publication(update)),
            (None, None) => None,
            _ => fatal_invariant_or_shutdown_static(
                "worker publication changed auxiliary send ownership",
            ),
        };
        let client_sequence = std::mem::replace(&mut self.client_sequence, staged.client_sequence);
        let upstream_sequence =
            std::mem::replace(&mut self.upstream_sequence, staged.upstream_sequence);
        RetiredWorkerSendPublicationV1 {
            receiver,
            bundle: retired_bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
            installed_primary: self.primary.publication_identity(),
            installed_auxiliary: self
                .auxiliary
                .as_ref()
                .map(WorkerSendCapabilityV1::publication_identity),
        }
    }
}

#[derive(Clone, Copy)]
struct SendDirectionPreparationV1 {
    c2u: bool,
    lane: SocketIoLane,
    current: WorkerRouteIdentityV1,
}

#[must_use]
pub(crate) struct WorkerSendPublicationControlV1 {
    core: Option<WorkerPublicationControlV1<WorkerPublishedSendStateV1>>,
    emergency: WorkerPublicationRetirementV1<WorkerPublishedSendStateV1>,
    primary: SendDirectionPreparationV1,
    auxiliary: Option<SendDirectionPreparationV1>,
    exited: bool,
}

#[must_use]
pub(crate) struct WorkerSendPublicationParticipantV1(
    Option<WorkerPublicationParticipantV1<WorkerPublishedSendStateV1>>,
);

#[must_use = "send publication must collect one physical-resource acknowledgement or exit"]
pub(crate) struct WorkerSendPublicationTransactionV1 {
    core: Option<WorkerPublicationTransactionV1<WorkerPublishedSendStateV1>>,
    emergency: WorkerPublicationRetirementV1<WorkerPublishedSendStateV1>,
    primary: SendDirectionPreparationV1,
    auxiliary: Option<SendDirectionPreparationV1>,
}

#[must_use]
pub(crate) struct WorkerSendPublicationExitV1 {
    core: WorkerPublicationExitV1<WorkerPublishedSendStateV1>,
    abandoned: bool,
}

impl WorkerSendPublicationExitV1 {
    pub(crate) const fn was_abandoned(&self) -> bool {
        self.abandoned
    }

    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        let (installed, staged, retired) = self.core.into_parts();
        let installed_result = installed.retire_control_plane();
        let staged_result = staged.map_or(
            Ok(()),
            PreparedWorkerSendPublicationV1::retire_control_plane,
        );
        let retired_result =
            retired.map_or(Ok(()), RetiredWorkerSendPublicationV1::retire_control_plane);
        installed_result.and(staged_result).and(retired_result)
    }
}

#[must_use = "worker send publication progress must be retained or terminally processed"]
pub(crate) enum WorkerSendPublicationProgressV1 {
    Pending(WorkerSendPublicationTransactionV1),
    Complete {
        control: WorkerSendPublicationControlV1,
        retired: RetiredWorkerSendPublicationV1,
    },
    Exited {
        exit: WorkerSendPublicationExitV1,
    },
    EmergencyRetired {
        exit: WorkerSendPublicationExitV1,
    },
}

pub(crate) fn worker_send_publication_v1(
    initial: WorkerPublishedSendStateV1,
    control_wake: PendingControlWakeProducerV1,
) -> (
    WorkerSendPublicationControlV1,
    WorkerSendPublicationParticipantV1,
) {
    let primary = SendDirectionPreparationV1 {
        c2u: initial.primary.direction_is_c2u(),
        lane: initial.primary.publication_lane(),
        current: initial.primary.publication_identity(),
    };
    let auxiliary = initial
        .auxiliary
        .as_ref()
        .map(|state| SendDirectionPreparationV1 {
            c2u: state.direction_is_c2u(),
            lane: state.publication_lane(),
            current: state.publication_identity(),
        });
    // All three deferred transports have compile-time non-zero capacities.
    // Their constructor's error type exists for generic/model zero-capacity
    // callers; this concrete production construction has no fallible branch
    // after physical startup ownership is transferred.
    let (core, participant, emergency) =
        worker_control_publication_v1(1, ready_worker_resource_v1(initial), control_wake)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "fixed-capacity worker publication construction was unavailable",
                )
            })
            .into_parts();
    (
        WorkerSendPublicationControlV1 {
            core: Some(core),
            emergency,
            primary,
            auxiliary,
            exited: false,
        },
        WorkerSendPublicationParticipantV1(Some(participant)),
    )
}

impl WorkerSendPublicationControlV1 {
    pub(crate) fn try_collect_terminal(
        &mut self,
    ) -> Result<Option<WorkerSendPublicationExitV1>, WorkerSendPublicationErrorV1> {
        if let Some(exit) = self.emergency.try_collect().map_err(map_core_error)? {
            self.exited = true;
            self.emergency.terminal_release();
            return Ok(Some(WorkerSendPublicationExitV1 {
                core: exit,
                abandoned: true,
            }));
        }
        let core = self
            .core
            .as_mut()
            .ok_or(WorkerSendPublicationErrorV1::ParticipantExited)?;
        match core.try_collect_response() {
            Ok(None) => Ok(None),
            Ok(Some(WorkerPublicationResponseV1::Installed(ack))) => {
                if ack.into_retired_resource().retire_control_plane().is_err() {
                    publish_retirement_failure();
                }
                Err(WorkerSendPublicationErrorV1::GenerationMismatch)
            }
            Ok(Some(WorkerPublicationResponseV1::Exited(exit))) => {
                self.exited = true;
                self.core
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "terminal worker send publication lost its control endpoint",
                        )
                    })
                    .terminal_release();
                self.emergency.terminal_release();
                Ok(Some(WorkerSendPublicationExitV1 {
                    core: exit,
                    abandoned: false,
                }))
            }
            Err(error) => {
                retire_collect_error(error);
                Err(WorkerSendPublicationErrorV1::GenerationMismatch)
            }
        }
    }

    pub(crate) fn begin(
        mut self,
        bundle: WorkerSocketBundleV1,
        receiver: Option<PreparedReceiverPublicationV1>,
        client_sequence: WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: WorkerIcmpSequenceCapabilityV1,
    ) -> OwnershipTransferOutcomeV1<
        WorkerSendPublicationTransactionV1,
        (Self, WorkerSendPublicationErrorV1, WorkerSocketBundleV1),
    > {
        if self.exited {
            if let Some(receiver) = receiver
                && receiver.retire_control_plane().is_err()
            {
                publish_retirement_failure();
            }
            retire_sequence_capabilities_control_plane(client_sequence, upstream_sequence);
            return OwnershipTransferOutcomeV1::rejected((
                self,
                WorkerSendPublicationErrorV1::ParticipantExited,
                bundle,
            ));
        }
        let primary = match WorkerSendCapabilityV1::prepare_publication(
            self.primary.c2u,
            self.primary.lane,
            self.primary.current,
            &bundle,
        ) {
            Ok(update) => update,
            Err(_) => {
                retire_sequence_capabilities_control_plane(client_sequence, upstream_sequence);
                return OwnershipTransferOutcomeV1::rejected((
                    self,
                    WorkerSendPublicationErrorV1::ResourcePreparation,
                    bundle,
                ));
            }
        };
        let auxiliary = if let Some(auxiliary) = self.auxiliary {
            match WorkerSendCapabilityV1::prepare_publication(
                auxiliary.c2u,
                auxiliary.lane,
                auxiliary.current,
                &bundle,
            ) {
                Ok(update) => Some(update),
                Err(_) => {
                    if primary.retire_control_plane().is_err() {
                        publish_retirement_failure();
                    }
                    retire_sequence_capabilities_control_plane(client_sequence, upstream_sequence);
                    return OwnershipTransferOutcomeV1::rejected((
                        self,
                        WorkerSendPublicationErrorV1::ResourcePreparation,
                        bundle,
                    ));
                }
            }
        } else {
            None
        };
        let staged = PreparedWorkerSendPublicationV1 {
            receiver,
            bundle,
            primary,
            auxiliary,
            client_sequence,
            upstream_sequence,
        };
        let core = self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("worker send publication lost its shared core")
        });
        match core.begin(staged_worker_resource_v1(staged)) {
            Ok(core) => OwnershipTransferOutcomeV1::accepted(WorkerSendPublicationTransactionV1 {
                core: Some(core),
                emergency: self.emergency,
                primary: self.primary,
                auxiliary: self.auxiliary,
            }),
            Err(WorkerPublicationBeginErrorV1 {
                control: core,
                error,
                resource: staged,
            }) => {
                self.core = Some(core);
                let bundle = staged.into_inner().cancel_begin();
                OwnershipTransferOutcomeV1::rejected((self, map_core_error(error), bundle))
            }
        }
    }
}

fn retire_sequence_capabilities_control_plane(
    client: WorkerIcmpSequenceCapabilityV1,
    upstream: WorkerIcmpSequenceCapabilityV1,
) {
    client.retire_control_plane();
    upstream.retire_control_plane();
}

impl WorkerSendPublicationTransactionV1 {
    pub(crate) fn try_complete(
        mut self,
    ) -> OwnershipTransferOutcomeV1<
        WorkerSendPublicationProgressV1,
        (Self, WorkerSendPublicationErrorV1),
    > {
        match self.emergency.try_collect() {
            Ok(Some(exit)) => {
                self.emergency.terminal_release();
                return OwnershipTransferOutcomeV1::accepted(
                    WorkerSendPublicationProgressV1::EmergencyRetired {
                        exit: WorkerSendPublicationExitV1 {
                            core: exit,
                            abandoned: true,
                        },
                    },
                );
            }
            Ok(None) => {}
            Err(error) => {
                return OwnershipTransferOutcomeV1::rejected((self, map_core_error(error)));
            }
        }
        let core = self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "worker send publication transaction lost its shared core",
            )
        });
        match core.try_complete().into_result() {
            Ok(WorkerPublicationProgressV1::Pending(core)) => {
                self.core = Some(core);
                OwnershipTransferOutcomeV1::accepted(WorkerSendPublicationProgressV1::Pending(self))
            }
            Ok(WorkerPublicationProgressV1::Complete { control, response }) => match response {
                WorkerPublicationResponseV1::Installed(ack) => {
                    let retired = ack.into_retired_resource();
                    self.primary.current = retired.installed_primary;
                    if let Some(auxiliary) = self.auxiliary.as_mut() {
                        auxiliary.current = retired.installed_auxiliary.unwrap_or_else(|| {
                            fatal_invariant_or_shutdown_static(
                                "worker send publication lost auxiliary identity",
                            )
                        });
                    }
                    OwnershipTransferOutcomeV1::accepted(
                        WorkerSendPublicationProgressV1::Complete {
                            control: WorkerSendPublicationControlV1 {
                                core: Some(control),
                                emergency: self.emergency,
                                primary: self.primary,
                                auxiliary: self.auxiliary,
                                exited: false,
                            },
                            retired,
                        },
                    )
                }
                WorkerPublicationResponseV1::Exited(exit) => {
                    control.terminal_release();
                    self.emergency.terminal_release();
                    OwnershipTransferOutcomeV1::accepted(WorkerSendPublicationProgressV1::Exited {
                        exit: WorkerSendPublicationExitV1 {
                            core: exit,
                            abandoned: false,
                        },
                    })
                }
            },
            Err((core, error)) => {
                self.core = Some(core);
                let kind = map_core_error(error.kind);
                retire_collect_error(error);
                OwnershipTransferOutcomeV1::rejected((self, kind))
            }
        }
    }
}

impl WorkerSendPublicationParticipantV1 {
    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn with_closed_publication_for_fault_test(
        mut self,
    ) -> Self {
        let participant = self.0.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "send publication fault fixture lost its participant owner",
            )
        });
        self.0 = Some(participant.with_closed_publication_for_fault_test());
        self
    }

    pub(in crate::net::packet_transaction) fn wait_for_receive(
        &mut self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<()> {
        self.0
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .wait_for_receive(wake, deadline)
    }

    /// Services publication only at a payload-free worker-loop boundary.
    /// Packet code cannot use this operation to swap generations after it has
    /// acquired flow, socket, sequence, or payload ownership.
    pub(crate) fn begin_serving_iteration(
        &mut self,
    ) -> Result<WorkerSendServingPermitV1, WorkerSendPublicationErrorV1> {
        let participant = self.0.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "worker serving iteration overlapped its exact participant owner",
            )
        });
        match participant.begin_serving_iteration().consume() {
            Serving(serving) => Ok(WorkerSendServingPermitV1(serving)),
            Rejected(error) => {
                self.0 = Some(error.participant);
                Err(map_core_error(error.error))
            }
        }
    }

    /// Services and validates the initial physical publication before the
    /// worker can publish `Ready`. No serving permit escapes this bootstrap
    /// transaction for a caller to forget or use out of order.
    pub(crate) fn service_initial_publication(
        &mut self,
    ) -> Result<(), WorkerSendPublicationErrorV1> {
        let permit = self.begin_serving_iteration()?;
        let mut permit = permit;
        let result = permit.0.access().map(|_| ()).map_err(map_core_error);
        *self = permit.finish();
        result
    }

    pub(crate) fn exit(self) -> Result<(), WorkerSendPublicationErrorV1> {
        self.0
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "worker participant retirement overlapped a serving iteration",
                )
            })
            .exit_to_control_plane()
            .map_err(map_core_error)
    }
}

/// Sealed proof that worker publication was serviced before this serving
/// iteration acquired any packet, flow, socket, or sequence ownership.
#[must_use = "a serving permit must guard one payload-free serving iteration"]
pub(crate) struct WorkerSendServingPermitV1(
    WorkerPublicationServingPermitV1<WorkerPublishedSendStateV1>,
);

impl WorkerSendServingPermitV1 {
    pub(crate) fn installed(&mut self) -> &mut WorkerPublishedSendStateV1 {
        self.0
            .access()
            .map(|access| access.resource_mut())
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "worker send publication serving permit is stale or incoherent",
                )
            })
    }

    pub(crate) fn finish(self) -> WorkerSendPublicationParticipantV1 {
        WorkerSendPublicationParticipantV1(Some(self.0.finish()))
    }
}

pub(crate) fn retire_worker_send_participant_v1(
    participant: WorkerSendPublicationParticipantV1,
) -> Result<(), WorkerSendPublicationErrorV1> {
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(WorkerSocketIoRetirement);
    participant.exit()
}

fn map_core_error(error: WorkerPublicationErrorV1) -> WorkerSendPublicationErrorV1 {
    match error {
        WorkerPublicationErrorV1::GenerationExhausted => {
            WorkerSendPublicationErrorV1::GenerationExhausted
        }
        WorkerPublicationErrorV1::PublicationPending => {
            WorkerSendPublicationErrorV1::PublicationPending
        }
        WorkerPublicationErrorV1::ParticipantExited => {
            WorkerSendPublicationErrorV1::ParticipantExited
        }
        WorkerPublicationErrorV1::ChannelCorrupted => {
            WorkerSendPublicationErrorV1::TransportCorrupted
        }
        WorkerPublicationErrorV1::AckGenerationMismatch => {
            WorkerSendPublicationErrorV1::GenerationMismatch
        }
        WorkerPublicationErrorV1::PublicationEndpointMissing => {
            WorkerSendPublicationErrorV1::PublicationEndpointMissing
        }
        WorkerPublicationErrorV1::PublicationCursorCorrupted => {
            WorkerSendPublicationErrorV1::PublicationCursorCorrupted
        }
        WorkerPublicationErrorV1::InstalledResourceMissing => {
            WorkerSendPublicationErrorV1::InstalledResourceMissing
        }
        WorkerPublicationErrorV1::TerminalResponseDuplicate => {
            WorkerSendPublicationErrorV1::TerminalResponseDuplicate
        }
        WorkerPublicationErrorV1::EmergencyRetirementUnavailable => {
            WorkerSendPublicationErrorV1::EmergencyRetirementUnavailable
        }
        WorkerPublicationErrorV1::ServingPermitStale => {
            WorkerSendPublicationErrorV1::GenerationMismatch
        }
    }
}

fn retire_collect_error(error: WorkerPublicationCollectErrorV1<WorkerPublishedSendStateV1>) {
    if let Some(response) = error.response {
        match response {
            WorkerPublicationResponseV1::Installed(ack) => {
                if ack.into_retired_resource().retire_control_plane().is_err() {
                    publish_retirement_failure();
                }
            }
            WorkerPublicationResponseV1::Exited(exit) => {
                if (WorkerSendPublicationExitV1 {
                    core: exit,
                    abandoned: true,
                })
                .retire_control_plane()
                .is_err()
                {
                    publish_retirement_failure();
                }
            }
        }
    }
}

fn publish_retirement_failure() {
    publish_process_fatal_static("worker publication resource retirement failed");
}
