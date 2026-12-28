use super::{
    CompleteUpstreamWorkerV1, UpstreamPacketRunFailureV1, UpstreamRunTerminalV1,
    UpstreamServingActionV1, UpstreamWorkerContext, UpstreamWorkerResourcesV1, WorkerAuditIdentity,
    WorkerBootstrapTokenV1, WorkerDeferredUpstreamControlProducerV1,
    WorkerStaleAssociationTransitionReadyV1, WorkerTxPoolControlProducerV1,
    flush_worker_diagnostics_v1, initialize_upstream_loop, pending_reply,
};
use super::{PacketReceiver, WorkerSendCapabilityV1, WorkerSendPublicationParticipantV1};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::packet_transaction::InitializedWorkerResourcesV1;
use crate::net::packet_transaction::auxiliary_socket_io_owner_lane;
use crate::net::packet_transaction::readiness_resources::ReadinessResourceSealed;
use crate::net::packet_transaction::worker_send_publication_v1;
use crate::net::packet_transaction::{WorkerPublishedSendStateV1, WorkerSendPublicationControlV1};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::mem::ManuallyDrop;

/// Complete worker ownership consumed by one upstream-loop initialization.
#[must_use]
pub(crate) struct UpstreamStartupResourcesV1 {
    send: Option<ManuallyDrop<WorkerSendPublicationParticipantV1>>,
}

pub(crate) struct UpstreamStartupAssemblyV1 {
    pub(crate) handles: WorkerSocketBundleV1,
    pub(crate) receiver: PacketReceiver,
    pub(crate) worker_id: usize,
    pub(crate) worker_pairs: usize,
    pub(crate) control_wake: PendingControlWakeProducerV1,
    pub(crate) sequences: [WorkerIcmpSequenceCapabilityV1; 2],
}

impl UpstreamStartupResourcesV1 {
    pub(super) fn into_send(mut self) -> WorkerSendPublicationParticipantV1 {
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "upstream startup bundle lost physical worker publication ownership",
            )
        });
        ManuallyDrop::into_inner(send)
    }

    pub(crate) fn cancel_before_start(mut self) -> Result<(), RuntimeFailure> {
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "upstream startup cancellation lost worker publication ownership",
            )
        });
        ManuallyDrop::into_inner(send).exit().map_err(|_| {
            RuntimeFailure::fatal_static(
                "upstream startup cancellation could not retire worker publication",
            )
        })
    }
}

impl Drop for UpstreamStartupResourcesV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-upstream-upstreamstartupresources-drop|drop"]
    fn drop(&mut self) {
        if self.send.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(12));
        }
    }
}

pub(crate) fn assemble_upstream_startup_resources_v1(
    assembly: UpstreamStartupAssemblyV1,
) -> Result<(UpstreamStartupResourcesV1, WorkerSendPublicationControlV1), RuntimeFailure> {
    UpstreamStartupAssemblyCoreV1::new(assembly).execute()
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "upstream startup assembly must publish or explicitly retire every physical owner"]
pub(super) struct UpstreamStartupAssemblyCoreV1 {
    handles: Option<ManuallyDrop<WorkerSocketBundleV1>>,
    receiver: Option<ManuallyDrop<PacketReceiver>>,
    worker_id: usize,
    worker_pairs: usize,
    control_wake: Option<ManuallyDrop<PendingControlWakeProducerV1>>,
    sequences: Option<ManuallyDrop<[WorkerIcmpSequenceCapabilityV1; 2]>>,
    send_capability: Option<ManuallyDrop<WorkerSendCapabilityV1>>,
    armed: bool,
}

impl UpstreamStartupAssemblyCoreV1 {
    pub(super) fn new(assembly: UpstreamStartupAssemblyV1) -> Self {
        let UpstreamStartupAssemblyV1 {
            handles,
            receiver,
            worker_id,
            worker_pairs,
            control_wake,
            sequences,
        } = assembly;
        Self {
            handles: Some(ManuallyDrop::new(handles)),
            receiver: Some(ManuallyDrop::new(receiver)),
            worker_id,
            worker_pairs,
            control_wake: Some(ManuallyDrop::new(control_wake)),
            sequences: Some(ManuallyDrop::new(sequences)),
            send_capability: None,
            armed: true,
        }
    }

    fn execute(
        mut self,
    ) -> Result<(UpstreamStartupResourcesV1, WorkerSendPublicationControlV1), RuntimeFailure> {
        let send_capability = match WorkerSendCapabilityV1::new(
            false,
            self.worker_id,
            self.handles
                .as_deref()
                .unwrap_or_else(|| upstream_startup_owner_missing("socket bundle")),
        ) {
            Ok(capability) => capability,
            Err(error) => {
                acknowledge_unavailable_target_input(error);
                self.terminal_release();
                return Err(RuntimeFailure::fatal_static(
                    "could not initialize U2C descriptor send capability",
                ));
            }
        };
        self.send_capability = Some(ManuallyDrop::new(send_capability));
        let auxiliary_lane = match auxiliary_socket_io_owner_lane(self.worker_pairs, self.worker_id)
        {
            Some(lane) => lane,
            None => {
                self.terminal_release();
                return Err(RuntimeFailure::fatal_static(
                    "auxiliary worker-socket-I/O lane overflow",
                ));
            }
        };
        let c2u_send_capability = match WorkerSendCapabilityV1::new_with_descriptor_lane(
            true,
            auxiliary_lane,
            self.handles
                .as_deref()
                .unwrap_or_else(|| upstream_startup_owner_missing("socket bundle")),
        ) {
            Ok(capability) => capability,
            Err(error) => {
                acknowledge_unavailable_target_input(error);
                self.terminal_release();
                return Err(RuntimeFailure::fatal_static(
                    "could not initialize UPSTREAM_TO_CLIENT descriptor send capability",
                ));
            }
        };
        let handles = ManuallyDrop::into_inner(
            self.handles
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("socket bundle")),
        );
        let receiver = ManuallyDrop::into_inner(
            self.receiver
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("receiver")),
        );
        let control_wake = ManuallyDrop::into_inner(
            self.control_wake
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("control wake")),
        );
        let [client_sequence, upstream_sequence] = ManuallyDrop::into_inner(
            self.sequences
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("sequence capabilities")),
        );
        let send_capability = ManuallyDrop::into_inner(
            self.send_capability
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("send capability")),
        );
        self.armed = false;
        let (control, send) = worker_send_publication_v1(
            WorkerPublishedSendStateV1::new(
                receiver,
                handles,
                send_capability,
                Some(c2u_send_capability),
                client_sequence,
                upstream_sequence,
            ),
            control_wake,
        );
        Ok((
            UpstreamStartupResourcesV1 {
                send: Some(ManuallyDrop::new(send)),
            },
            control,
        ))
    }

    fn terminal_release(mut self) {
        let receiver = ManuallyDrop::into_inner(
            self.receiver
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("receiver")),
        );
        let (receiver_result, transport) = receiver.retire().into_parts();
        transport.retire();
        let send_result = self.send_capability.take().map_or(Ok(()), |capability| {
            ManuallyDrop::into_inner(capability).retire()
        });
        ManuallyDrop::into_inner(
            self.handles
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("socket bundle")),
        )
        .retire_control_plane();
        for sequence in ManuallyDrop::into_inner(
            self.sequences
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("sequence capabilities")),
        ) {
            sequence.retire_control_plane();
        }
        ManuallyDrop::into_inner(
            self.control_wake
                .take()
                .unwrap_or_else(|| upstream_startup_owner_missing("control wake")),
        )
        .terminal_release();
        self.armed = false;
        if receiver_result.and(send_result).is_err() {
            publish_process_fatal_static(
                "rejected upstream startup could not retire physical ownership",
            );
        }
    }
}

impl Drop for UpstreamStartupAssemblyCoreV1 {
    #[doc = "pkthere-allocation-owner|upstream-startup-assembly-core-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(14));
        }
    }
}

fn upstream_startup_owner_missing<T>(owner: &'static str) -> T {
    fatal_invariant_or_shutdown(format_args!(
        "upstream startup assembly lost its exact {owner} owner"
    ))
}
impl ReadinessResourceSealed for CompleteUpstreamWorkerV1<'_, '_> {}

impl InitializedWorkerResourcesV1 for CompleteUpstreamWorkerV1<'_, '_> {
    type Rejection = UpstreamRunTerminalV1;

    fn reject_initialization(
        self,
        cause: RuntimeFailure,
        readiness: WorkerBootstrapTokenV1,
    ) -> Self::Rejection {
        if self.finish().is_err() {
            publish_process_fatal_static(
                "upstream readiness failure could not retire worker send resources",
            );
        }
        UpstreamRunTerminalV1::Startup(
            UpstreamPacketRunFailureV1::from_runtime_failure(cause),
            readiness,
        )
    }

    fn readiness_identity(&self) -> WorkerAuditIdentity {
        self.resources
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
            })
            .state
            .identity
    }
}

#[doc = "pkthere-allocation-owner|allocation-hot-worker-support-upstream-free-run-upstream-to-client-thread-inner|hot"]
pub(in crate::net::packet_transaction) fn run_upstream_to_client_thread_inner(
    context: &mut UpstreamWorkerContext<'_>,
    startup: UpstreamStartupResourcesV1,
    readiness: WorkerBootstrapTokenV1,
    stale_association_transitions: WorkerStaleAssociationTransitionReadyV1,
    deferred_upstream_control: WorkerDeferredUpstreamControlProducerV1,
    tx_pool_control: WorkerTxPoolControlProducerV1,
) -> UpstreamRunTerminalV1 {
    let state = match initialize_upstream_loop(
        context,
        startup,
        stale_association_transitions,
        deferred_upstream_control,
        tx_pool_control,
    ) {
        Ok(state) => state,
        Err(error) => {
            return UpstreamRunTerminalV1::Startup(
                UpstreamPacketRunFailureV1::from_runtime_failure(error),
                readiness,
            );
        }
    };
    let stop = context.exit_code_set;
    let owner = CompleteUpstreamWorkerV1 {
        resources: Some(ManuallyDrop::new(UpstreamWorkerResourcesV1 {
            context,
            state,
        })),
    };
    let mut ready = match readiness.activate(owner, stop) {
        Ok(ready) => ready,
        Err(rejection) => return rejection,
    };
    let serving = 'worker: loop {
        flush_worker_diagnostics_v1();
        let owner = ready.resources_mut();
        let action = match owner.run_iteration() {
            Ok(action) => action,
            Err(failure) => break 'worker Err(failure),
        };
        let resources = owner.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let context = &mut *resources.context;
        let state = &mut resources.state;
        match action {
            UpstreamServingActionV1::Continue => continue,
            UpstreamServingActionV1::WaitForReply => {
                if let Err(error) =
                    pending_reply::wait_without_serving_authority(state, context.cfg)
                {
                    break 'worker Err(UpstreamPacketRunFailureV1::from_runtime_failure(error));
                }
            }
            UpstreamServingActionV1::WaitForReceive(deadline) => {
                let result = state
                    .send
                    .wait_for_receive(state.worker_command_wake.receiver(), deadline);
                state.receive_readiness_observed = true;
                if let Err(error) = result
                    && !descriptor_publication_is_transitioning(&error)
                {
                    break 'worker Err(super::handle_upstream_wake_error(context.stats, error));
                }
            }
            UpstreamServingActionV1::Stop(stop) => break 'worker Ok(stop),
        }
    };
    let cleanup = ready
        .into_resources()
        .finish()
        .map_err(UpstreamPacketRunFailureV1::from_runtime_failure);
    match (serving, cleanup) {
        (Ok(stop), Ok(())) => UpstreamRunTerminalV1::Stopped(stop),
        (Err(failure), _) | (Ok(_), Err(failure)) => UpstreamRunTerminalV1::Serving(failure),
    }
}
