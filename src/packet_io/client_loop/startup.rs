use super::sync_startup::ClientSyncStartupV1;
use super::{
    CLIENT_TO_UPSTREAM, ClientFlowWorkerTransitionV1, ClientLoopState, PacketReceiver,
    StaleAssociationWorkerTransitionV1, TxRolloverWorkerTransitionV1, WorkerPublishedSendStateV1,
    WorkerSendCapabilityV1, WorkerSendPublicationControlV1, WorkerSendPublicationParticipantV1,
};
use super::{
    ClientPacketRunFailureV1, LoopAction, WorkerBootstrapTokenV1, begin_worker_packet_finality,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
use crate::authority::{AuditDirection::ClientToUpstream, WorkerAuditIdentity};
use crate::control_plane::PendingControlWakeProducerV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::packet_transaction::InitializedWorkerResourcesV1;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::WorkerPacketFinalityDrainedV1;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::dispatch::SyncWorkerCustodyV1;
use crate::net::packet_transaction::readiness_resources::ReadinessResourceSealed;
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::worker_send_publication_v1;
use crate::net::packet_transaction::worker_state_publication::retire_worker_send_participant_v1;
use crate::net::packet_transaction::{ClientWorkerResourcesV1, CompleteClientWorkerV1};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::ObservedRuntimeStopV1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::runtime_support::{ReadyWorkerV1, RuntimeFailure};
use std::mem::ManuallyDrop;

/// Complete socket/receiver/send-capability ownership prepared before the
/// forwarding thread is spawned. The worker consumes this bundle once and has
/// no fallback path that captures manager state during bootstrap.
#[must_use = "client worker startup resources must activate or retire every physical owner"]
pub(crate) struct ClientStartupResourcesV1 {
    send: Option<ManuallyDrop<WorkerSendPublicationParticipantV1>>,
    #[cfg(all(test, not(loom), not(miri)))]
    _retained_test_owner: Option<ManuallyDrop<std::sync::Arc<()>>>,
}

impl ClientStartupResourcesV1 {
    #[cfg(all(test, not(loom), not(miri)))]
    pub(crate) fn with_closed_publication_for_fault_test(mut self) -> Self {
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "client startup fault fixture lost worker publication ownership",
            )
        });
        self.send = Some(ManuallyDrop::new(
            ManuallyDrop::into_inner(send).with_closed_publication_for_fault_test(),
        ));
        self
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn from_acknowledged_participant_for_test(
        send: WorkerSendPublicationParticipantV1,
    ) -> Self {
        Self {
            send: Some(ManuallyDrop::new(send)),
            #[cfg(not(loom))]
            _retained_test_owner: None,
        }
    }

    pub(super) fn into_send(mut self) -> WorkerSendPublicationParticipantV1 {
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "client startup bundle lost physical worker publication ownership",
            )
        });
        ManuallyDrop::into_inner(send)
    }

    pub(crate) fn cancel_before_start(mut self) -> Result<(), RuntimeFailure> {
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "client startup cancellation lost worker publication ownership",
            )
        });
        retire_worker_send_participant_v1(ManuallyDrop::into_inner(send)).map_err(|_| {
            RuntimeFailure::fatal_static(
                "client startup cancellation could not retire worker publication",
            )
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
pub(super) fn retained_startup_owner_for_allocation_test(
    owner: std::sync::Arc<()>,
) -> ClientStartupResourcesV1 {
    ClientStartupResourcesV1 {
        send: None,
        _retained_test_owner: Some(ManuallyDrop::new(owner)),
    }
}

impl Drop for ClientStartupResourcesV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-startup-clientstartupresources-drop|drop"]
    fn drop(&mut self) {
        if self.send.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(11));
        }
    }
}

pub(crate) fn assemble_client_startup_resources_v1(
    handles: WorkerSocketBundleV1,
    receiver: PacketReceiver,
    worker_id: usize,
    control_wake: PendingControlWakeProducerV1,
    client_sequence: WorkerIcmpSequenceCapabilityV1,
    upstream_sequence: WorkerIcmpSequenceCapabilityV1,
) -> std::io::Result<(ClientStartupResourcesV1, WorkerSendPublicationControlV1)> {
    ClientStartupAssemblyCoreV1::new(
        handles,
        receiver,
        worker_id,
        control_wake,
        client_sequence,
        upstream_sequence,
    )
    .execute()
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "client startup assembly must publish or explicitly retire every physical owner"]
pub(super) struct ClientStartupAssemblyCoreV1 {
    handles: Option<ManuallyDrop<WorkerSocketBundleV1>>,
    receiver: Option<ManuallyDrop<PacketReceiver>>,
    worker_id: usize,
    control_wake: Option<ManuallyDrop<PendingControlWakeProducerV1>>,
    client_sequence: Option<ManuallyDrop<WorkerIcmpSequenceCapabilityV1>>,
    upstream_sequence: Option<ManuallyDrop<WorkerIcmpSequenceCapabilityV1>>,
    armed: bool,
}

impl ClientStartupAssemblyCoreV1 {
    pub(super) fn new(
        handles: WorkerSocketBundleV1,
        receiver: PacketReceiver,
        worker_id: usize,
        control_wake: PendingControlWakeProducerV1,
        client_sequence: WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        Self {
            handles: Some(ManuallyDrop::new(handles)),
            receiver: Some(ManuallyDrop::new(receiver)),
            worker_id,
            control_wake: Some(ManuallyDrop::new(control_wake)),
            client_sequence: Some(ManuallyDrop::new(client_sequence)),
            upstream_sequence: Some(ManuallyDrop::new(upstream_sequence)),
            armed: true,
        }
    }

    fn execute(
        mut self,
    ) -> std::io::Result<(ClientStartupResourcesV1, WorkerSendPublicationControlV1)> {
        let send_capability = match WorkerSendCapabilityV1::new(
            CLIENT_TO_UPSTREAM,
            self.worker_id,
            self.handles
                .as_deref()
                .unwrap_or_else(|| startup_owner_missing("socket bundle")),
        ) {
            Ok(capability) => capability,
            Err(error) => {
                self.terminal_release();
                return Err(error);
            }
        };
        let handles = ManuallyDrop::into_inner(
            self.handles
                .take()
                .unwrap_or_else(|| startup_owner_missing("socket bundle")),
        );
        let receiver = ManuallyDrop::into_inner(
            self.receiver
                .take()
                .unwrap_or_else(|| startup_owner_missing("receiver")),
        );
        let control_wake = ManuallyDrop::into_inner(
            self.control_wake
                .take()
                .unwrap_or_else(|| startup_owner_missing("control wake")),
        );
        let client_sequence = ManuallyDrop::into_inner(
            self.client_sequence
                .take()
                .unwrap_or_else(|| startup_owner_missing("client sequence")),
        );
        let upstream_sequence = ManuallyDrop::into_inner(
            self.upstream_sequence
                .take()
                .unwrap_or_else(|| startup_owner_missing("upstream sequence")),
        );
        self.armed = false;
        let (control, send) = worker_send_publication_v1(
            WorkerPublishedSendStateV1::new(
                receiver,
                handles,
                send_capability,
                None,
                client_sequence,
                upstream_sequence,
            ),
            control_wake,
        );
        Ok((
            ClientStartupResourcesV1 {
                send: Some(ManuallyDrop::new(send)),
                #[cfg(all(test, not(loom), not(miri)))]
                _retained_test_owner: None,
            },
            control,
        ))
    }

    fn terminal_release(mut self) {
        let receiver = ManuallyDrop::into_inner(
            self.receiver
                .take()
                .unwrap_or_else(|| startup_owner_missing("receiver")),
        );
        let retirement = receiver.retire();
        let (receiver_result, transport) = retirement.into_parts();
        transport.retire();
        ManuallyDrop::into_inner(
            self.handles
                .take()
                .unwrap_or_else(|| startup_owner_missing("socket bundle")),
        )
        .retire_control_plane();
        ManuallyDrop::into_inner(
            self.client_sequence
                .take()
                .unwrap_or_else(|| startup_owner_missing("client sequence")),
        )
        .retire_control_plane();
        ManuallyDrop::into_inner(
            self.upstream_sequence
                .take()
                .unwrap_or_else(|| startup_owner_missing("upstream sequence")),
        )
        .retire_control_plane();
        ManuallyDrop::into_inner(
            self.control_wake
                .take()
                .unwrap_or_else(|| startup_owner_missing("control wake")),
        )
        .terminal_release();
        self.armed = false;
        if receiver_result.is_err() {
            publish_process_fatal_static(
                "rejected client startup could not retire receiver ownership",
            );
        }
    }
}

impl Drop for ClientStartupAssemblyCoreV1 {
    #[doc = "pkthere-allocation-owner|client-startup-assembly-core-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(13));
        }
    }
}

fn startup_owner_missing<T>(owner: &'static str) -> T {
    fatal_invariant_or_shutdown(format_args!(
        "client startup assembly lost its exact {owner} owner"
    ))
}

impl<'manager> ClientLoopState<'manager> {
    pub(super) fn new(
        context: &mut ClientWorkerContext<'manager>,
        startup: ClientStartupResourcesV1,
    ) -> std::io::Result<Self> {
        let mut send = startup.into_send();
        // No endpoint is taken until every fallible startup check succeeds.
        // A normal error therefore cannot strand a partially assembled owner.
        let initialization = (|| {
            if context.client_flow_transitions.is_none()
                || context.stale_association_transitions.is_none()
                || context.deferred_upstream_control.is_none()
                || context.tx_rollover.is_none()
                || context.rx_control.is_none()
                || context.sync_payload.is_none()
                || context.tx_pool_control.is_none()
                || context.recovery_payload.is_none()
                || context.reply_payload.is_none()
                || context.sync_custody_storage.is_none()
            {
                return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
            }
            send.service_initial_publication()
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            let receive_returns = ReceiveBufferLocalReturnsV1::new(RECEIVE_BUFFER_POOL_SIZE_V1)?;
            let worker_command_wake = context
                .flow_state
                .register_worker_command_wake(context.flow_lane)?;
            Ok((receive_returns, worker_command_wake))
        })();
        let (receive_returns, worker_command_wake) = match initialization {
            Ok(resources) => resources,
            Err(error) => {
                if retire_worker_send_participant_v1(send).is_err() {
                    publish_process_fatal_static(
                        "client startup failure could not retire worker send resources",
                    );
                }
                return Err(error);
            }
        };
        if let Some(schedule) = context.sync_schedule.as_mut() {
            schedule.bind_current_worker_execution_domain();
        }
        let state = Self {
            clock: Default::default(),
            #[cfg(test)]
            exclude_prepared_background_for_test: false,
            #[cfg(test)]
            forced_packet_stage_failure: None,
            #[cfg(test)]
            force_sync_topology_read_failure: false,
            pending_iteration_failure: None,
            identity: WorkerAuditIdentity {
                worker: context.worker_pair_id,
                direction: ClientToUpstream,
            },
            send,
            was_locked: false,
            active_serving: None,
            pending_wait: None,
            receive_readiness_observed: false,
            worker_command_wake,
            client_flow_transitions: Some(ClientFlowWorkerTransitionV1::new(
                context.client_flow_transitions.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated client transition startup owner")
                }),
            )),
            activated_client_packet: None,
            stale_association_transitions: Some(StaleAssociationWorkerTransitionV1::new(
                context
                    .stale_association_transitions
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "validated stale association startup owner",
                        )
                    }),
            )),
            deferred_upstream_control: context.deferred_upstream_control.take().unwrap_or_else(
                || fatal_invariant_or_shutdown_static("validated deferred control startup owner"),
            ),
            tx_rollover: Some(TxRolloverWorkerTransitionV1::new(
                context.tx_rollover.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated rollover startup owner")
                }),
            )),
            sync_startup: context.sync_schedule.take().map(ClientSyncStartupV1::new),
            rx_control: context.rx_control.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("validated receive control startup owner")
            }),
            receive_returns,
            sync_terminal: None,
            sync_payload: Some(SyncWorkerCustodyV1::Idle({
                let pending = context.sync_payload.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated pending packet startup owner")
                });
                let control = context.tx_pool_control.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated transmit control startup owner")
                });
                let recovery = context.recovery_payload.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated recovery startup owner")
                });
                let reply = context.reply_payload.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static("validated reply startup owner")
                });
                context
                    .sync_custody_storage
                    .take()
                    .unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static("validated common custody startup owner")
                    })
                    .initialize(pending, control, recovery, reply)
            })),
        };
        Ok(state)
    }
}
impl ReadinessResourceSealed for CompleteClientWorkerV1<'_> {}

#[must_use]
pub(in crate::net::packet_transaction) struct ClientStartupRejectionV1 {
    failure: ClientPacketRunFailureV1,
    readiness: WorkerBootstrapTokenV1,
}

impl ClientStartupRejectionV1 {
    fn terminalize(
        self,
        finality: super::WorkerPacketFinalityOwnerV1,
    ) -> WorkerPacketFinalityDrainedV1 {
        finality
            .bind_failure(self.failure)
            .terminalize_startup_failure(self.readiness)
    }
}

impl InitializedWorkerResourcesV1 for CompleteClientWorkerV1<'_> {
    type Rejection = ClientStartupRejectionV1;

    fn reject_initialization(
        self,
        cause: RuntimeFailure,
        readiness: WorkerBootstrapTokenV1,
    ) -> Self::Rejection {
        if self.into_shutdown().terminalize().is_err() {
            publish_process_fatal_static(
                "client readiness failure could not finalize pending custody",
            );
        }
        ClientStartupRejectionV1 {
            failure: ClientPacketRunFailureV1(cause),
            readiness,
        }
    }

    fn readiness_identity(&self) -> WorkerAuditIdentity {
        self.resources
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete client resources already consumed")
            })
            .state
            .identity
    }
}

#[doc = "pkthere-allocation-owner|allocation-hot-worker-support-client-loop-free-run|hot"]
pub(in crate::net::packet_transaction) fn run(
    mut context: ClientWorkerContext<'_>,
    startup: ClientStartupResourcesV1,
    readiness: WorkerBootstrapTokenV1,
) -> WorkerPacketFinalityDrainedV1 {
    let packet_finality_owner = begin_worker_packet_finality();
    let state = match ClientLoopState::new(&mut context, startup) {
        Ok(state) => state,
        Err(..) => {
            if let Some(storage) = context.sync_custody_storage.take() {
                storage.cancel_empty();
            }
            return packet_finality_owner
                .bind_failure(ClientPacketRunFailureV1(RuntimeFailure::fatal_static(
                    "client worker initialization failed",
                )))
                .terminalize_startup_failure(readiness);
        }
    };
    let stop = context.exit_code_set;
    let owner = CompleteClientWorkerV1 {
        resources: Some(ManuallyDrop::new(ClientWorkerResourcesV1 {
            context,
            state,
        })),
    };
    let ready = match readiness.activate(owner, stop) {
        Ok(ready) => ready,
        Err(rejection) => return rejection.terminalize(packet_finality_owner),
    };
    terminalize_client_serving(ClientServingOwnerV1::Ready(ready), packet_finality_owner)
}

#[must_use = "activated client serving ownership must reach packet finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum ClientServingOwnerV1<'runtime> {
    Ready(ReadyWorkerV1<CompleteClientWorkerV1<'runtime>>),
    #[cfg(test)]
    Initialized(CompleteClientWorkerV1<'runtime>),
}

impl<'runtime> ClientServingOwnerV1<'runtime> {
    fn resources_mut(&mut self) -> &mut CompleteClientWorkerV1<'runtime> {
        match self {
            Self::Ready(ready) => ready.resources_mut(),
            #[cfg(test)]
            Self::Initialized(worker) => worker,
        }
    }

    fn into_resources(self) -> CompleteClientWorkerV1<'runtime> {
        match self {
            Self::Ready(ready) => ready.into_resources(),
            #[cfg(test)]
            Self::Initialized(worker) => worker,
        }
    }
}

fn terminalize_client_serving(
    mut owner: ClientServingOwnerV1<'_>,
    packet_finality_owner: super::WorkerPacketFinalityOwnerV1,
) -> WorkerPacketFinalityDrainedV1 {
    let serving = loop {
        if let Some(observed) = owner.resources_mut().observe_stop() {
            break Ok(observed);
        }
        let action = match owner.resources_mut().run_iteration() {
            Ok(action) => action,
            Err(error) => break Err(error),
        };
        match action {
            LoopAction::Continue => {}
            LoopAction::Stop(observed) => break Ok(observed),
            LoopAction::Exit => {
                break Err(RuntimeFailure::fatal_static(
                    "client failure marker escaped its causal iteration terminal",
                ));
            }
        }
    };
    let cleanup = owner.into_resources().into_shutdown().terminalize();
    let result = match (serving, cleanup) {
        (Err(error), _) | (Ok(_), Err(error)) => Err(error),
        (Ok(observed), Ok(())) => Ok(observed),
    };
    match result {
        Ok(observed) => ClientStoppedServingV1(observed).terminalize(packet_finality_owner),
        Err(error) => packet_finality_owner
            .bind_failure(ClientPacketRunFailureV1(error))
            .terminalize(),
    }
}

#[must_use = "observed client stop must consume packet finality"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct ClientStoppedServingV1(ObservedRuntimeStopV1);

impl ClientStoppedServingV1 {
    fn terminalize(
        self,
        packet_finality_owner: super::WorkerPacketFinalityOwnerV1,
    ) -> WorkerPacketFinalityDrainedV1 {
        let Self(_observed) = self;
        packet_finality_owner.bind_completed().terminalize()
    }
}

#[cfg(test)]
pub(super) fn terminalize_initialized_client_for_test(
    worker: CompleteClientWorkerV1<'_>,
) -> WorkerPacketFinalityDrainedV1 {
    terminalize_client_serving(
        ClientServingOwnerV1::Initialized(worker),
        begin_worker_packet_finality(),
    )
}
