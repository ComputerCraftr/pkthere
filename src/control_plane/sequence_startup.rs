use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::validate_installed_outbound_session;
use crate::net::sock_mgr::ReceiverRole::Listener;
use crate::net::sock_mgr::ReceiverRole::Upstream;
use crate::net::sock_mgr::SocketManager;
use crate::runtime_support::RuntimeFailure;
use crate::worker_support::ClientStartupResourcesV1;
use crate::worker_support::PacketReceiver;
use crate::worker_support::UpstreamStartupAssemblyV1;
use crate::worker_support::UpstreamStartupResourcesV1;
use crate::worker_support::WorkerSendPublicationControlV1;
use crate::worker_support::assemble_client_startup_resources_v1;
use crate::worker_support::assemble_upstream_startup_resources_v1;

#[must_use]
pub(crate) struct WorkerStartupPlanV1 {
    worker_id: usize,
    worker_pairs: usize,
    receive_dimension: ReceiveWorkspaceDimensionV1,
}

impl WorkerStartupPlanV1 {
    pub(crate) const fn new(
        worker_id: usize,
        worker_pairs: usize,
        receive_dimension: ReceiveWorkspaceDimensionV1,
    ) -> Self {
        Self {
            worker_id,
            worker_pairs,
            receive_dimension,
        }
    }
}

#[must_use = "bound worker sequence owners must enter one startup transaction"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct WorkerSequenceOwnersV1<'a> {
    flow: &'a FlowRuntimeStateV1,
    client: &'a IcmpSequenceArenaOwnerV1,
    upstream: &'a IcmpSequenceArenaOwnerV1,
    lane: FlowReaderLane,
}

impl<'a> WorkerSequenceOwnersV1<'a> {
    pub(crate) fn bind(
        flow: &'a FlowRuntimeStateV1,
        client: &'a IcmpSequenceArenaOwnerV1,
        upstream: &'a IcmpSequenceArenaOwnerV1,
        lane: FlowReaderLane,
    ) -> Result<Self, RuntimeFailure> {
        let flow_owner = flow.ownership_id();
        if client.flow_owner() != flow_owner || upstream.flow_owner() != flow_owner {
            return Err(RuntimeFailure::fatal_static(
                "worker sequence capabilities do not belong to the requested flow",
            ));
        }
        Ok(Self {
            flow,
            client,
            upstream,
            lane,
        })
    }

    pub(crate) fn bind_client_startup<'manager>(
        self,
        manager: &'manager mut SocketManager,
        plan: WorkerStartupPlanV1,
        control_wake: super::PendingControlWakeProducerV1,
    ) -> BoundClientWorkerStartupV1<'manager, 'a> {
        BoundClientWorkerStartupV1 {
            manager,
            sequence_owners: self,
            plan,
            control_wake: std::mem::ManuallyDrop::new(control_wake),
        }
    }

    pub(crate) fn bind_upstream_startup<'manager>(
        self,
        manager: &'manager mut SocketManager,
        plan: WorkerStartupPlanV1,
        control_wake: super::PendingControlWakeProducerV1,
    ) -> BoundUpstreamWorkerStartupV1<'manager, 'a> {
        BoundUpstreamWorkerStartupV1 {
            manager,
            sequence_owners: self,
            plan,
            control_wake: std::mem::ManuallyDrop::new(control_wake),
        }
    }
}

impl WorkerSequenceOwnersV1<'_> {
    fn prepare_worker_capabilities(
        self,
    ) -> Result<[WorkerIcmpSequenceCapabilityV1; 2], RuntimeFailure> {
        // Transfer refcounted physical capabilities before entering flow-read
        // authority. The read permit validates their session bindings, but must
        // never encompass clone/finalization work.
        let capabilities = [
            self.client.worker_capability(),
            self.upstream.worker_capability(),
        ];
        let permit = match self.flow.try_topology_read(self.lane) {
            Ok(permit) => permit,
            Err(error) => {
                release_unstarted_sequence_capabilities(capabilities);
                return Err(RuntimeFailure::fatal(format_args!(
                    "control-plane startup snapshot admission failed: {error}"
                )));
            }
        };
        let snapshot = match self.flow.admission_snapshot_with_read(&permit) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                permit.release();
                release_unstarted_sequence_capabilities(capabilities);
                return Err(RuntimeFailure::fatal(format_args!(
                    "control-plane startup snapshot publication failed: {error}"
                )));
            }
        };
        let validation = (|| {
            if let Some(session) = snapshot.client_transmit_session_id {
                validate_installed_outbound_session(&capabilities[0], session).map_err(
                    |error| {
                        RuntimeFailure::fatal(format_args!(
                            "control-plane client sequence publication is incomplete: {error}"
                        ))
                    },
                )?;
            }
            if let Some(session) = snapshot.upstream_transmit_session_id {
                validate_installed_outbound_session(&capabilities[1], session).map_err(
                    |error| {
                        RuntimeFailure::fatal(format_args!(
                            "control-plane upstream sequence publication is incomplete: {error}"
                        ))
                    },
                )?;
            }
            Ok(())
        })();
        permit.release();
        if let Err(error) = validation {
            release_unstarted_sequence_capabilities(capabilities);
            return Err(error);
        }
        Ok(capabilities)
    }
}

fn release_unstarted_sequence_capabilities(capabilities: [WorkerIcmpSequenceCapabilityV1; 2]) {
    for capability in capabilities {
        capability.retire_control_plane();
    }
}

fn release_unstarted_control_wake(
    control_wake: std::mem::ManuallyDrop<super::PendingControlWakeProducerV1>,
) {
    std::mem::ManuallyDrop::into_inner(control_wake).terminal_release();
}

#[must_use = "bound client startup must execute or retain its exact authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundClientWorkerStartupV1<'manager, 'sequence> {
    manager: &'manager mut SocketManager,
    sequence_owners: WorkerSequenceOwnersV1<'sequence>,
    plan: WorkerStartupPlanV1,
    control_wake: std::mem::ManuallyDrop<super::PendingControlWakeProducerV1>,
}

impl BoundClientWorkerStartupV1<'_, '_> {
    pub(crate) fn execute(
        self,
    ) -> std::io::Result<(ClientStartupResourcesV1, WorkerSendPublicationControlV1)> {
        let Self {
            manager,
            sequence_owners,
            plan,
            control_wake,
        } = self;
        let [client_sequence, upstream_sequence] =
            match sequence_owners.prepare_worker_capabilities() {
                Ok(capabilities) => capabilities,
                Err(error) => {
                    release_unstarted_control_wake(control_wake);
                    return Err(std::io::Error::other(error.to_string()));
                }
            };
        let handles = match manager.capture_startup_handles() {
            Ok(handles) => handles,
            Err(error) => {
                release_unstarted_sequence_capabilities([client_sequence, upstream_sequence]);
                release_unstarted_control_wake(control_wake);
                return Err(std::io::Error::other(error));
            }
        };
        let receiver = match manager
            .claim_receiver(Listener, plan.worker_id)
            .and_then(|socket| PacketReceiver::new(socket, plan.receive_dimension))
        {
            Ok(receiver) => receiver,
            Err(error) => {
                handles.retire_control_plane();
                release_unstarted_sequence_capabilities([client_sequence, upstream_sequence]);
                release_unstarted_control_wake(control_wake);
                return Err(error);
            }
        };
        assemble_client_startup_resources_v1(
            handles,
            receiver,
            plan.worker_id,
            std::mem::ManuallyDrop::into_inner(control_wake),
            client_sequence,
            upstream_sequence,
        )
    }
}

#[must_use = "bound upstream startup must execute or retain its exact authorities"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundUpstreamWorkerStartupV1<'manager, 'sequence> {
    manager: &'manager mut SocketManager,
    sequence_owners: WorkerSequenceOwnersV1<'sequence>,
    plan: WorkerStartupPlanV1,
    control_wake: std::mem::ManuallyDrop<super::PendingControlWakeProducerV1>,
}

impl BoundUpstreamWorkerStartupV1<'_, '_> {
    pub(crate) fn execute(
        self,
    ) -> Result<(UpstreamStartupResourcesV1, WorkerSendPublicationControlV1), RuntimeFailure> {
        let Self {
            manager,
            sequence_owners,
            plan,
            control_wake,
        } = self;
        let [client_sequence, upstream_sequence] =
            match sequence_owners.prepare_worker_capabilities() {
                Ok(capabilities) => capabilities,
                Err(error) => {
                    release_unstarted_control_wake(control_wake);
                    return Err(error);
                }
            };
        let handles = match manager.capture_startup_handles() {
            Ok(handles) => handles,
            Err(error) => {
                release_unstarted_sequence_capabilities([client_sequence, upstream_sequence]);
                release_unstarted_control_wake(control_wake);
                return Err(RuntimeFailure::fatal(format_args!(
                    "could not capture initial upstream handles: {error}"
                )));
            }
        };
        let receiver = match manager
            .claim_receiver(Upstream, plan.worker_id)
            .and_then(|socket| PacketReceiver::new(socket, plan.receive_dimension))
        {
            Ok(receiver) => receiver,
            Err(error) => {
                handles.retire_control_plane();
                release_unstarted_sequence_capabilities([client_sequence, upstream_sequence]);
                release_unstarted_control_wake(control_wake);
                return Err(RuntimeFailure::fatal(format_args!(
                    "could not claim upstream receive ownership: {error}"
                )));
            }
        };
        assemble_upstream_startup_resources_v1(UpstreamStartupAssemblyV1 {
            handles,
            receiver,
            worker_id: plan.worker_id,
            worker_pairs: plan.worker_pairs,
            control_wake: std::mem::ManuallyDrop::into_inner(control_wake),
            sequences: [client_sequence, upstream_sequence],
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests;
