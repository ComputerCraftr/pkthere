use super::{
    PendingPublicationActivationV1, WorkerPublicationGenerationIdentityV1,
    WorkerPublicationRetiredPermitV1, WorkerSendPublicationCoordinatorV1,
};
use crate::allocation_test_support::count_allocations;
use crate::control_plane::publication::FatalRetainedPeerPublicationsV1;
use crate::control_plane::publication::PreparedWorkerPublicationResourcesV1;

fn identity() -> WorkerPublicationGenerationIdentityV1 {
    WorkerPublicationGenerationIdentityV1 {
        coordinator: 41,
        generation: 7,
    }
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-fatal-retained-peer-generation|drop"]
fn fatal_peer_generation_abandonment_retains_sequence_arenas_and_allocation() {
    let flow = std::sync::Arc::new(crate::flow_state::FlowRuntimeStateV1::new());
    let client = crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let upstream =
        crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(&flow);
    let client_liveness = client.liveness_probe_for_test();
    let upstream_liveness = upstream.liveness_probe_for_test();
    let owners = crate::control_plane::IcmpSequenceControlOwnersV1::new(
        vec![client, upstream],
        vec![[0, 1]],
        1,
    )
    .unwrap();
    let workers = owners.worker_capabilities().unwrap();
    owners.retire_control_plane();
    let owner: super::FatalRetainedPeerGenerationV1 =
        super::FatalRetainedPeerGenerationV1::new(Vec::with_capacity(4), workers);
    let (((), allocations), deallocations) =
        crate::allocation_test_support::count_deallocations(|| count_allocations(|| drop(owner)));
    assert_eq!(allocations, 0);
    assert_eq!(deallocations, 0);
    assert_eq!(client_liveness.arenas_are_live(), [true, true]);
    assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-publication-drainedworkerpublicationworkspace-drop|drop"]
fn activation_and_drained_workspace_abandonment_are_allocation_free_and_retain_exact_owners() {
    let anchor = std::sync::Arc::new(());
    let pending: PendingPublicationActivationV1<std::sync::Arc<()>> =
        PendingPublicationActivationV1::new(anchor.clone(), identity());
    let authorized: super::AuthorizedPublicationActivationV1<std::sync::Arc<()>> =
        PendingPublicationActivationV1::new(anchor.clone(), identity()).authorize_after_retirement(
            WorkerPublicationRetiredPermitV1 {
                identity: identity(),
            },
        );
    let _coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let workspace = super::DrainedWorkerPublicationWorkspaceV1 {
        publications: Some(std::mem::ManuallyDrop::new(Vec::with_capacity(4))),
    };

    let ((), allocations) = count_allocations(|| {
        drop(pending);
        drop(authorized);
        drop(workspace);
    });

    assert_eq!(allocations, 0);
    assert_eq!(std::sync::Arc::strong_count(&anchor), 3);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-publication-preparedworkerpublicationgeneration-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-publication-boundworkerpublicationgeneration-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-publication-fatalretainedpeerpublications-drop|drop"]
fn prepared_and_bound_generation_abandonment_is_fixed_and_allocation_free() {
    let fatal_retained = FatalRetainedPeerPublicationsV1::new(Vec::with_capacity(4));
    let ((), fatal_retained_allocations) = count_allocations(|| drop(fatal_retained));
    assert_eq!(fatal_retained_allocations, 0);

    let mut prepared_coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let prepared: super::PreparedWorkerPublicationGenerationV1<'_> = prepared_coordinator
        .prepare_peer_generation(
            Vec::new(),
            crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1::new(Vec::new()),
        )
        .expect("prepare generation without worker publication");
    let ((), prepared_allocations) = count_allocations(|| drop(prepared));
    assert_eq!(prepared_allocations, 0);

    let mut bound_coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let bound: super::BoundWorkerPublicationGenerationV1<'_> =
        super::BoundWorkerPublicationGenerationV1 {
            coordinator: Some(&mut bound_coordinator),
            lifecycle: None,
            binding: Some(super::WorkerPublicationGenerationBindingV1 {
                identity: identity(),
            }),
            resources: Some(std::mem::ManuallyDrop::new(
                PreparedWorkerPublicationResourcesV1::Peer {
                    publications: Vec::with_capacity(4),
                    sequences: std::mem::ManuallyDrop::new(
                        crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1::new(Vec::new()),
                    ),
                },
            )),
            handshake_staged: None,
            terminal: false,
        };
    let ((), bound_allocations) = count_allocations(|| drop(bound));
    assert_eq!(bound_allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|worker-publication-fatal-retention-v1"]
fn bound_generation_fatal_precondition_retains_without_allocation_or_drop_cleanup() {
    let mut activation_coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let missing_resources = super::BoundWorkerPublicationGenerationV1 {
        coordinator: Some(&mut activation_coordinator),
        lifecycle: None,
        binding: Some(super::WorkerPublicationGenerationBindingV1 {
            identity: identity(),
        }),
        resources: None,
        handshake_staged: None,
        terminal: false,
    };
    let (activation_result, activation_allocations) =
        count_allocations(|| missing_resources.activate());
    assert!(activation_result.is_err());
    assert_eq!(activation_allocations, 0);
}

#[test]
#[doc = "pkthere-evidence|worker-publication-service-no-allocation|HOTPATH-ALLOC-001|production-core|native|control_plane::publication::activation_abandonment_tests::worker_publication_service_allocates_nothing_after_workspace_construction"]
#[doc = "pkthere-allocation-supplement|worker-publication-service-v1"]
fn worker_publication_service_allocates_nothing_after_workspace_construction() {
    let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
    let (result, allocations) = count_allocations(|| coordinator.service());
    assert_eq!(result.expect("service empty publication workspace"), 0);
    assert_eq!(allocations, 0);
}
