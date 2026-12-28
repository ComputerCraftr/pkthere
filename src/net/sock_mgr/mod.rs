//! Versioned listener and upstream socket management.

use crate::worker_support::WorkerPublishedSendStateV1;
mod client_flow_establishment;
mod debug_resolver;
mod error;
mod fifo_core;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use fifo_core::{
    FifoReservationCoreError, FifoReservationLeaseV1, FifoReservationPoll, FifoReservationV1,
};
mod group_publication;
mod manager;
mod manager_clear_publication;
mod manager_client_flow;
mod manager_helpers;
mod manager_init;
pub(crate) use manager_init::manager_listener_replacement;
mod manager_reresolve;
#[cfg(all(test, not(loom), not(miri)))]
mod manager_reresolve_allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::net::sock_mgr::manager_reresolve::{
        AppliedGroupTopology, GroupTopologyCommit, GroupTopologyReservationsV1,
        PreparingGroupTopology,
    };

    fn preparing() -> PreparingGroupTopology {
        PreparingGroupTopology::new(
            GroupTopologyReservationsV1 {
                listener: Vec::with_capacity(1),
                upstream: Vec::with_capacity(1),
                retired_listener: Vec::with_capacity(1),
                retired_upstream: Vec::with_capacity(1),
            },
            Vec::with_capacity(1),
            Vec::with_capacity(1),
            Vec::new(),
        )
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|preparing-group-topology|drop"]
    fn preparing_topology_abandonment_retains_resources_without_allocation() {
        let owner: PreparingGroupTopology = preparing();
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "preparing topology Drop allocated");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|applied-group-topology|drop"]
    fn applied_topology_abandonment_retains_resources_without_allocation() {
        let owner: AppliedGroupTopology = preparing().into_applied();
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "applied topology Drop allocated");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|group-topology-commit|drop"]
    fn topology_commit_abandonment_retains_resources_without_allocation() {
        let owner: GroupTopologyCommit = preparing()
            .into_applied()
            .into_commit(Vec::with_capacity(1), Vec::with_capacity(1));
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0, "topology commit Drop allocated");
    }
}
mod manager_reresolve_apply;
mod manager_types;
mod observation;
#[cfg(all(test, not(miri)))]
mod receiver_publication_test_support {
    use super::{PreparedReceiverPublicationV1, ReceiverRole, SocketManager};
    use crate::net::managed_socket::ManagedSocket;
    use std::io;

    pub(crate) fn prepare_receiver_publication_for_test(
        manager: &mut SocketManager,
        role: ReceiverRole,
        socket: &ManagedSocket,
    ) -> io::Result<PreparedReceiverPublicationV1> {
        manager
            .publish_receiver_socket(role, socket)
            .map_err(|error| io::Error::other(error.to_string()))?
            .retire_control_plane()?;
        let publication = match role {
            ReceiverRole::Listener => manager.listener_receiver.take_worker_publication(),
            ReceiverRole::Upstream => manager.upstream_receiver.take_worker_publication(),
        };
        publication.ok_or_else(|| {
            io::Error::other("test receiver replacement did not stage a worker publication")
        })
    }
}
mod receiver_slot;
#[cfg(all(test, not(miri)))]
pub(crate) use receiver_publication_test_support::prepare_receiver_publication_for_test;
mod state;
pub(crate) use state::SocketUpdateKind;
pub(crate) mod transaction_lock;
mod upstream_socket_plan;
pub(crate) use observation::version;
mod worker_bundle;
pub(crate) mod worker_publication;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod worker_publication_loom;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(crate) use worker_publication_loom::DropResource as ModeledPublicationResourceV1;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) mod worker_publication_test_support {
    use crate::net::sock_mgr::worker_publication::{
        RetainedWorkerPublicationControlForModelV1, WorkerPublicationResourceV1,
        WorkerPublicationTransactionV1,
    };
    use crate::net::sock_mgr::worker_publication_transaction::publish_worker_publication_transaction_abandonment_v1;
    use crate::runtime_support::fatal_invariant_or_shutdown_static;

    pub(in crate::net::sock_mgr) fn publish_abandonment_for_model<Resource>(
        mut transaction: WorkerPublicationTransactionV1<Resource>,
    ) -> RetainedWorkerPublicationControlForModelV1<Resource>
    where
        Resource: WorkerPublicationResourceV1,
    {
        publish_worker_publication_transaction_abandonment_v1();
        transaction.armed = false;
        RetainedWorkerPublicationControlForModelV1(transaction.control.take().unwrap_or_else(
            || {
                fatal_invariant_or_shutdown_static(
                    "modeled abandoned publication lost its retained control endpoint",
                )
            },
        ))
    }
}
mod worker_publication_transaction;

pub(crate) use debug_resolver::{DebugAddressResolver, DebugResolverDecision};
pub(crate) use error::{
    ManagerError, ManagerFailureCode, RecoveryOutcome, TransactionJournalEntry, TransactionLeg,
};
pub(crate) use manager_client_flow::ClientFlowClearPreflightV1;
pub(crate) use manager_reresolve::PreparedReresolveGroupV1;
#[cfg(test)]
pub(crate) use manager_types::PreparedClientFlowGroup;
pub(crate) use manager_types::{
    ClientFlowUpdate, ClientFlowWorkspaceV1, PublishedClientFlowGroupV1,
    PublishedUpstreamPeerIdsV1, ReresolveSummary, SequencePairResetPublicationV1, SocketManager,
};
pub(crate) use observation::{
    SocketObservationConsumerV1, SocketObservationCoreOwnerV1, SocketObservationLaneV1,
    SocketObservationProducerV1, socket_observation_lane_v1,
};
pub(crate) use pkthere_socket_policy::v1::SocketEvidenceKey;
#[cfg(all(test, not(miri)))]
pub(crate) use receiver_slot::ReceiverRegistryV1;
pub(crate) use receiver_slot::{
    ActivatedReceiverClaimV1, PreparedReceiverClaimV1, PreparedReceiverPublicationV1,
    ReceiverClaimV1, ReceiverRole, RetiredReceiverPublicationV1,
};
#[cfg(all(test, not(miri)))]
pub(crate) use state::{ListenerMetadata, UpstreamMetadata};
pub(crate) use upstream_socket_plan::ResolvedUpstreamSocketPlanV1;
pub(crate) use version::StateVersion;
pub(crate) use worker_bundle::{
    ClearedClientFlow, PublishedUpdate, SharedUpstreamIdentity, SocketManagerInit,
    SocketStateSnapshot, WorkerSocketBundleV1,
};
pub(crate) use worker_publication::WorkerPublicationServingPermitV1;

pub(crate) const fn runtime_workspace_bytes_v1(
    worker_pairs: usize,
    forwarding_threads: usize,
) -> usize {
    manager_types::runtime_workspace_bytes_v1(worker_pairs)
        .saturating_add(observation::workspace_bytes_v1(worker_pairs))
        .saturating_add(forwarding_threads.saturating_mul(
            worker_publication::workspace_bytes_v1::<WorkerPublishedSendStateV1>(),
        ))
        .saturating_add(
            forwarding_threads.saturating_mul(std::mem::size_of::<WorkerSocketBundleV1>()),
        )
}

#[cfg(all(test, not(miri)))]
mod tests;
#[cfg(test)]
mod workspace_tests {
    use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
    use crate::app_runtime::ControlManagerWorkspaceDimensionV1;
    use crate::net::sock_mgr::SocketManager;
    use crate::net::sock_mgr::manager_types::ClientFlowWorkspaceV1;
    use crate::net::sock_mgr::manager_types::runtime_workspace_bytes_v1;

    #[test]
    #[doc = "pkthere-allocation-supplement|issued-client-flow-workspace-bytes-v1"]
    fn issued_client_flow_dimension_allocates_exactly_its_accounted_storage() {
        for capacity in [1, 3, 8] {
            let (dimension, retries) = ControlManagerWorkspaceDimensionV1::for_test(capacity)
                .allocate_retries(capacity)
                .unwrap();
            let (workspace, bytes) = count_allocation_bytes(|| {
                ClientFlowWorkspaceV1::from_workspace(dimension).unwrap()
            });
            assert_eq!(workspace.manager_capacity_for_test(), capacity);
            let (ready, allocations) =
                count_allocations(|| workspace.can_prepare_client_flow_group(capacity));
            assert!(ready);
            assert_eq!(allocations, 0, "admission may not grow the planned storage");
            assert_eq!(
                bytes,
                runtime_workspace_bytes_v1(capacity)
                    - capacity * size_of::<SocketManager>()
                    - size_of::<ClientFlowWorkspaceV1>(),
            );
            assert_eq!(retries.len(), capacity);
        }
    }

    #[test]
    fn socket_manager_workspace_accounts_for_every_reserved_vector() {
        let capacity = 3;
        let workspace = ClientFlowWorkspaceV1::new(capacity).expect("workspace");
        assert_eq!(workspace.manager_capacity_for_test(), capacity);
        assert!(!workspace.can_prepare_client_flow_group(0));
        assert!(workspace.can_prepare_client_flow_group(capacity));
        assert!(!workspace.can_prepare_client_flow_group(capacity + 1));
        assert!(
            workspace
                .reserved_capacities_for_test()
                .into_iter()
                .all(|reserved| reserved >= capacity)
        );
        let bytes = runtime_workspace_bytes_v1(capacity);
        assert!(bytes >= std::mem::size_of::<super::manager_types::ClientFlowWorkspaceV1>());
    }
}
