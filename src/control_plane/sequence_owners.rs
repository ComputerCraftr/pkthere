//! Process-wide directional ICMP sequence ownership.

use crate::app_runtime::SequenceControlWorkspaceDimensionV1;
use crate::authority::clone_shared_owner;
use crate::cli::RuntimeConfig;
use crate::control_plane::deadline_updates::workspace_bytes_v1 as deadline_updates_workspace_bytes_v1;
use crate::control_plane::preparation::workspace_bytes_v1 as preparation_workspace_bytes_v1;
use crate::control_plane::recovery_payload::workspace_bytes_v1 as recovery_payload_workspace_bytes_v1;
use crate::control_plane::reply_payload::workspace_bytes_v1 as reply_payload_workspace_bytes_v1;
use crate::control_plane::rx_controls::workspace_bytes_v1 as rx_controls_workspace_bytes_v1;
use crate::control_plane::session_controls::rollover_workspace_bytes_v1;
use crate::control_plane::session_controls::workspace_bytes_v1 as session_controls_workspace_bytes_v1;
use crate::control_plane::sync_payload::workspace_bytes_v1 as sync_payload_workspace_bytes_v1;
use crate::control_plane::transitions::{
    client_flow_workspace_bytes_v1, stale_association_workspace_bytes_v1,
};
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::PreparedControlSessionInstallationV1;
use crate::flow_state::TxPoolMaintenanceAttemptV1;
use crate::flow_state::TxPoolMaintenanceErrorV1;
use crate::flow_state::TxPoolMaintenanceOutcomeV1;
use crate::flow_state::{ClientFlowTransactionV1, PreparedBufferedTxRolloverRequestV1};
/// Unique control-plane capability for allocating replacement Tx identities.
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct ControlPlaneTxIdentityAuthorityV1 {
    _private: (),
}

impl ControlPlaneTxIdentityAuthorityV1 {
    pub(super) const fn new() -> Self {
        Self { _private: () }
    }

    #[cfg(test)]
    pub(crate) const fn for_test() -> Self {
        Self::new()
    }
}

/// Complete pre-serving storage for the private control-plane transports.
pub(crate) fn workspace_bytes_v1(worker_pairs: usize, forwarding_threads: usize) -> usize {
    let per_pair = rollover_workspace_bytes_v1()
        .saturating_add(recovery_payload_workspace_bytes_v1())
        .saturating_add(reply_payload_workspace_bytes_v1())
        .saturating_add(sync_payload_workspace_bytes_v1());
    worker_pairs
        .saturating_mul(per_pair)
        .saturating_add(packet_control_lanes_workspace_bytes_v1(
            worker_pairs,
            forwarding_threads,
        ))
        .saturating_add(deadline_updates_workspace_bytes_v1(worker_pairs))
        .saturating_add(preparation_workspace_bytes_v1())
        .saturating_add(std::mem::size_of::<super::ManagerControlOwnerV1>())
}

/// These multiplicities match the separately constructed bootstrap arrays:
/// receive/client-flow lanes belong to a pair, session/stale lanes to a direction.
pub(super) fn packet_control_lanes_workspace_bytes_v1(
    worker_pairs: usize,
    forwarding_threads: usize,
) -> usize {
    worker_pairs
        .saturating_mul(
            rx_controls_workspace_bytes_v1().saturating_add(client_flow_workspace_bytes_v1()),
        )
        .saturating_add(
            forwarding_threads.saturating_mul(
                session_controls_workspace_bytes_v1()
                    .saturating_add(stale_association_workspace_bytes_v1()),
            ),
        )
}

use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceRxArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceRxLifecycleV1;
use crate::net::icmp_sequence::IcmpSequenceTxArenaOwnerV1;
use crate::net::icmp_sequence::IcmpSequenceTxLifecycleV1;
use crate::net::icmp_sequence::SequenceControlCoreV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceSharedV1;
use crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1;
use crate::net::icmp_sequence::{BoundReadyAckPublicationV1, PendingReadySessionAckV1};
use crate::net::icmp_sequence::{
    BoundReadyTxSequenceInstallationV1, PreparedMatchedTxActivationV1,
    UpstreamHandshakeCommitRequestV1,
};
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::SequencePairResetPublicationV1;
use crate::net::sock_mgr::SocketManager;
use crate::runtime_support::RuntimeFailure;

/// Unique process-wide owner of directional ICMP lifecycle state. Flow
/// mappings may refer to the same pair in shared-flow mode, but every physical
/// lifecycle owner occurs exactly once in `owners`.
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
#[must_use = "sequence control owners must remain bound to control-plane finality"]
pub(crate) struct IcmpSequenceControlOwnersV1 {
    core: SequenceControlCoreV1,
}

#[must_use = "a bound upstream transmit activation request must prepare exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct UpstreamTxActivationRequestV1<'owners, 'flow> {
    pub(in crate::control_plane) owners: &'owners mut IcmpSequenceControlOwnersV1,
    pub(in crate::control_plane) flow: usize,
    pub(in crate::control_plane) state: &'flow std::sync::Arc<FlowRuntimeStateV1>,
    pub(in crate::control_plane) request: UpstreamHandshakeCommitRequestV1,
}

#[must_use = "bound Tx maintenance execution must be consumed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundTxPoolMaintenanceExecutionV1<'owners, 'state, 'manager, 'config> {
    pub(crate) owners: &'owners mut SequenceControlCoreV1,
    pub(crate) upstream: usize,
    pub(crate) state: &'state FlowRuntimeStateV1,
    pub(crate) manager: &'manager SocketManager,
    pub(crate) config: &'config RuntimeConfig,
}

#[must_use = "bound Tx maintenance installation must consume its exact owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundTxPoolMaintenanceInstallationV1<'owners, 'state> {
    pub(crate) owners: &'owners mut SequenceControlCoreV1,
    pub(crate) state: &'state FlowRuntimeStateV1,
    pub(crate) upstream: usize,
    pub(crate) outcome: TxPoolMaintenanceOutcomeV1,
}

#[must_use = "maintenance installation must be applied or retained for retry"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum TxPoolMaintenanceInstallationOutcomeV1 {
    Installed {
        candidate_added: usize,
        packet_retired: bool,
    },
    CompletionWindowPending,
}

impl IcmpSequenceControlOwnersV1 {
    pub(crate) fn retire_control_plane(self) {
        self.core.retire_control_plane();
    }

    pub(super) fn bind_pending_ready_ack<'owners, 'flow>(
        &'owners mut self,
        flow_index: usize,
        receipt: PendingReadySessionAckV1,
        transaction: ClientFlowTransactionV1<'flow>,
    ) -> BoundReadyAckPublicationV1<'owners, 'flow> {
        self.core
            .bind_pending_ready_ack(flow_index, receipt, transaction)
    }

    pub(super) fn bind_ready_sequence_installation<'owners, 'state, 'config>(
        &'owners mut self,
        flow: usize,
        request: PreparedBufferedTxRolloverRequestV1,
        state: &'state FlowRuntimeStateV1,
        transition: ClientFlowTransactionV1<'state>,
        config: &'config RuntimeConfig,
    ) -> Result<BoundReadyTxSequenceInstallationV1<'state, 'owners, 'config>, RuntimeFailure> {
        self.core
            .bind_ready_sequence_installation(flow, request, state, transition, config)
    }

    pub(crate) fn from_workspace(
        dimension: SequenceControlWorkspaceDimensionV1,
        owners: Vec<IcmpSequenceArenaOwnerV1>,
        flow_pairs: Vec<[usize; 2]>,
    ) -> Result<Self, RuntimeFailure> {
        Ok(Self {
            core: SequenceControlCoreV1::from_workspace(dimension, owners, flow_pairs)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(
        owners: Vec<IcmpSequenceArenaOwnerV1>,
        flow_pairs: Vec<[usize; 2]>,
        flow_count: usize,
    ) -> Result<Self, RuntimeFailure> {
        let dimension = SequenceControlWorkspaceDimensionV1::for_test(owners.len(), flow_count);
        Self::from_workspace(dimension, owners, flow_pairs)
    }

    pub(crate) fn reserve_tx_maintenance<'owners, 'state, 'manager, 'config>(
        &'owners mut self,
        flow: usize,
        state: &'state FlowRuntimeStateV1,
        manager: &'manager SocketManager,
        config: &'config RuntimeConfig,
    ) -> Result<BoundTxPoolMaintenanceExecutionV1<'owners, 'state, 'manager, 'config>, RuntimeFailure>
    {
        self.core
            .reserve_tx_maintenance(flow, state, manager, config)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod retirement_tests {
    use super::IcmpSequenceControlOwnersV1;
    use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;

    #[test]
    fn consuming_control_terminal_releases_every_retained_physical_arena() {
        let client = IcmpSequenceArenaOwnerV1::new();
        let upstream = IcmpSequenceArenaOwnerV1::new();
        let client_liveness = client.liveness_probe_for_test();
        let upstream_liveness = upstream.liveness_probe_for_test();
        let owners = IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1)
            .expect("bounded exact sequence-control owner");

        assert_eq!(client_liveness.arenas_are_live(), [true, true]);
        assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
        owners.retire_control_plane();
        assert_eq!(client_liveness.arenas_are_live(), [false, false]);
        assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    }
}

/// Heap entries retained by the sequence-control owner, excluding the arenas
/// themselves, which are accounted in completion/replay workspace domains.
pub(crate) fn sequence_control_inventory_bytes_v1(
    arenas: usize,
    worker_pairs: usize,
) -> Option<usize> {
    let width = [
        size_of::<IcmpSequenceTxArenaOwnerV1>(),
        size_of::<IcmpSequenceRxArenaOwnerV1>(),
        size_of::<WorkerIcmpSequenceSharedV1>(),
        size_of::<WorkerIcmpSequenceCapabilityV1>(),
        size_of::<IcmpSequenceTxLifecycleV1>(),
        size_of::<IcmpSequenceRxLifecycleV1>(),
    ]
    .into_iter()
    .try_fold(0_usize, usize::checked_add)?;
    arenas
        .checked_mul(width)?
        .checked_add(worker_pairs.checked_mul(size_of::<[usize; 2]>())?)
}

impl<'owners, 'state> BoundTxPoolMaintenanceExecutionV1<'owners, 'state, '_, '_> {
    pub(crate) fn execute(
        self,
    ) -> Result<TxPoolMaintenanceAttemptV1<'owners, 'state>, TxPoolMaintenanceErrorV1> {
        FlowRuntimeStateV1::execute_bound_tx_pool_maintenance_control_plane(self)
    }
}

impl<'owners, 'flow> UpstreamTxActivationRequestV1<'owners, 'flow> {
    pub(super) fn prepare(
        self,
    ) -> Result<PreparedMatchedTxActivationV1<'owners, 'flow>, RuntimeFailure> {
        self.owners.core.prepare_matched(
            self.state.as_ref(),
            clone_shared_owner(self.state),
            self.flow,
            self.request,
        )
    }
}

impl IcmpSequenceControlOwnersV1 {
    pub(super) fn install_control_session(
        &mut self,
        flow: usize,
        prepared: PreparedControlSessionInstallationV1,
    ) -> Result<(), RuntimeFailure> {
        self.core.install_control_session(flow, prepared)
    }

    pub(super) fn prepare_client_flow_reset<'a>(
        &'a mut self,
        flow: usize,
        initial: Option<IcmpPayloadMeta>,
    ) -> Result<SequencePairResetPublicationV1<'a>, RuntimeFailure> {
        self.core.prepare_client_flow_reset(flow, initial)
    }

    pub(super) fn worker_capabilities(
        &self,
    ) -> Result<WorkerSequenceCapabilitySetV1, RuntimeFailure> {
        self.core
            .worker_capabilities()
            .map(WorkerSequenceCapabilitySetV1::new)
    }

    pub(super) fn worker_capability_pair(
        &self,
        flow: usize,
    ) -> Result<[WorkerIcmpSequenceCapabilityV1; 2], RuntimeFailure> {
        self.core.worker_capability_pair(flow)
    }

    pub(super) fn upstream_worker_capability(
        &self,
        flow: usize,
    ) -> Result<WorkerIcmpSequenceCapabilityV1, RuntimeFailure> {
        self.core.upstream_worker_capability(flow)
    }

    pub(super) fn upstream_worker_capability_ref(
        &self,
        flow: usize,
    ) -> Result<&WorkerIcmpSequenceCapabilityV1, RuntimeFailure> {
        self.core.upstream_worker_capability_ref(flow)
    }

    pub(super) fn client_receive_shared(
        &self,
        flow: usize,
    ) -> Result<&WorkerIcmpSequenceSharedV1, RuntimeFailure> {
        self.core.client_receive_shared(flow)
    }

    pub(super) fn flow_count(&self) -> usize {
        self.core.flow_count()
    }
}
