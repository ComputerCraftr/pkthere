use super::{ReresolveFlowVisibility, ReresolvePublicationV1};
use crate::allocation_test_support::count_allocations;
use crate::net::sock_mgr::SocketManager;
use crate::worker_support::test_support::unused_manager;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-reresolve-publication-reresolveflowvisibility-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-control-plane-reresolve-publication-reresolvepublication-drop|drop"]
fn armed_reresolve_visibility_and_publication_drop_are_allocation_free_and_retain_resources() {
    let direct: ReresolveFlowVisibility<'_, '_> =
        ReresolveFlowVisibility::new(Vec::with_capacity(4));

    let peer = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("bind reresolve peer")
        .local_addr()
        .expect("reresolve peer address");
    let mut manager = unused_manager(peer);
    let preflight = SocketManager::preflight_reresolve_group_with_addresses(
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        false,
        false,
        None,
        None,
    )
    .expect("preflight production reresolve transaction");
    let prepared = SocketManager::begin_reresolve_group_with_preflight(
        std::slice::from_mut(&mut manager),
        preflight,
    )
    .expect("begin production reresolve transaction");
    let publication: ReresolvePublicationV1<'_, '_, '_> = ReresolvePublicationV1::production(
        prepared,
        ReresolveFlowVisibility::new(Vec::with_capacity(4)),
    );

    let ((), allocations) = count_allocations(|| {
        drop(direct);
        drop(publication);
    });

    assert_eq!(allocations, 0);
    std::mem::forget(manager);
}

#[test]
#[doc = "pkthere-allocation-supplement|reresolve-publication-fatal-retention-v1"]
fn missing_manager_publication_retains_flow_owner_without_allocation_or_rich_drop() {
    let publication = ReresolvePublicationV1 {
        resource: Some(std::mem::ManuallyDrop::new(
            super::ProductionReresolvePublicationResourceV1 {
                manager: None,
                flow: Some(ReresolveFlowVisibility::new(Vec::with_capacity(4))),
            },
        )),
        terminal: false,
    };

    let (result, allocations) = count_allocations(|| publication.publish());

    assert!(result.is_err());
    assert_eq!(allocations, 0);
}
