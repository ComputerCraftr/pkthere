use super::FlowClaimTableV1;
use crate::allocation_test_support::count_allocations;
use crate::authority::AuthorityId;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityScope;
use crate::authority::tags::ManagerTransaction;
use crate::endpoint::LogicalEndpoint;
use crate::flow_claim::FlowClaimManagerTransactionV1;
use crate::flow_claim::test_support::bind_installation;
use crate::flow_claim::test_support::cancel;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::sock_mgr::transaction_lock::ManagerTransactionV1;
use crate::test_timing::TOPOLOGY_RESERVATION_WAIT;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn distinct_flows_can_be_claimed_by_distinct_workers() {
    let mut claims = FlowClaimTableV1::new();
    let a = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1000,
    )));
    let b = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1001,
    )));
    cancel(claims.try_claim(a, 0).expect("first flow"));
    cancel(claims.try_claim(b, 1).expect("second flow"));
}

#[test]
fn same_flow_is_claimed_by_only_one_worker() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1000,
    )));
    let first = claims.try_claim(flow, 0).expect("first claim");
    assert!(claims.try_claim(flow, 1).is_err());
    cancel(first);
    assert!(claims.try_claim(flow, 1).is_ok());
}

#[test]
fn control_owner_serializes_claims_for_the_same_tuple() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1002,
    )));
    let first = claims.try_claim(flow, 0).expect("first claim");
    assert!(claims.try_claim(flow, 1).is_err());
    cancel(first);
    assert!(claims.try_claim(flow, 1).is_ok());
}

#[test]
fn flow_claim_is_a_distinct_authority_inside_a_flow_writer() {
    let state = FlowRuntimeStateV1::new();
    let _flow_writer = state.reserve_client_flow();
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1003,
    )));

    cancel(claims.try_claim(flow, 0).expect("flow claim"));
}

#[test]
fn released_claim_generation_is_never_reused() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1004,
    )));
    let first = claims.try_claim(flow, 0).expect("first claim");
    let first_generation = first.generation();
    cancel(first);

    let second = claims.try_claim(flow, 1).expect("second claim");
    let second_generation = second.generation();
    assert_ne!(first_generation, second_generation);
    assert_eq!(second.generation(), second_generation);
    cancel(second);
}

#[test]
fn manager_held_terminal_attempt_abandons_without_recursive_cleanup() {
    let mut claims = FlowClaimTableV1::new();
    let first_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1006,
    )));
    let second_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1007,
    )));
    let claim = claims.try_claim(first_flow, 0).expect("prepare claim");
    let manager = AuthorityScope::<ManagerTransaction>::enter(AuthorityInstance::singleton(
        AuthorityId::ManagerTransaction,
    ));

    let result = std::panic::catch_unwind(|| {
        let _claim = claim;
        panic!("exercise armed claim abandonment");
    });
    assert!(
        result.is_err(),
        "manager-to-claim inversion must be rejected"
    );
    assert!(
        crate::authority::is_held_for_test(crate::authority::AuthorityId::ManagerTransaction),
        "emergency claim cleanup must not disturb the manager authority stack",
    );
    assert_eq!(
        claims.emergency_failure(),
        (
            crate::authority::flow_claim_emergency_failure_code(super::FLOW_CLAIM_ABANDONED_REASON,),
            0,
        ),
        "the exact first numeric failure must survive emergency cleanup",
    );
    drop(manager);
    assert!(
        claims.try_claim(first_flow, 1).is_err(),
        "abandoned ownership must remain fail-closed",
    );

    cancel(claims.try_claim(second_flow, 1).expect("second claim"));
    assert_eq!(
        claims.emergency_failure(),
        (
            crate::authority::flow_claim_emergency_failure_code(super::FLOW_CLAIM_ABANDONED_REASON,),
            0,
        ),
        "normal uncommitted claim cancellation must not publish a second fatal failure",
    );
}

#[test]
fn manager_unwind_poison_closes_fifo_before_claim_emergency_disposition() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1008,
    )));
    let manager = ManagerTransactionV1::new(88);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _claim_transaction = FlowClaimManagerTransactionV1::new(Some(
            claims.try_claim(flow, 0).expect("prepare unwind claim"),
        ));
        let _manager_guard = manager
            .reserve_until(std::time::Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("acquire real manager guard");
        panic!("inject unwind inside manager phase");
    }));
    assert!(result.is_err(), "injected manager unwind must be observed");
    assert!(matches!(
        manager.reserve_until(
            std::time::Instant::now() + crate::test_timing::TOPOLOGY_RESERVATION_WAIT,
        ),
        Err(crate::net::sock_mgr::transaction_lock::ReservationError::CancellationCorrupted)
    ));
    assert_eq!(
        claims.emergency_failure(),
        (
            crate::authority::flow_claim_emergency_failure_code(super::FLOW_CLAIM_ABANDONED_REASON,),
            0,
        ),
        "the owning transaction must publish exactly one bounded failure without recursive cleanup",
    );
    assert!(
        claims.try_claim(flow, 1).is_err(),
        "unwound claim remains abandoned and fail-closed"
    );
}

#[test]
#[doc = "pkthere-evidence|flow-claim-manager-armed-drop-no-allocation|FLOW-CLAIM-OWNERSHIP-001|production-core|native|flow_claim::tests::manager_claim_transaction_armed_drop_is_fixed_evidence_only"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-flowclaimmanagertransaction-drop|drop"]
fn manager_claim_transaction_armed_drop_is_fixed_evidence_only() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1009,
    )));
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        claims.try_claim(flow, 0).expect("prepare armed claim"),
    ));

    let ((), allocations) = count_allocations(|| drop(transaction));
    assert_eq!(allocations, 0, "armed claim Drop allocated");
    assert_eq!(
        claims.emergency_failure(),
        (
            crate::authority::flow_claim_emergency_failure_code(super::FLOW_CLAIM_ABANDONED_REASON,),
            0,
        ),
    );
    assert!(
        claims.try_claim(flow, 1).is_err(),
        "armed Drop must retain the exact claim and exclude successors",
    );
}

#[test]
#[doc = "pkthere-evidence|flow-claim-publication-permit-armed-drop-no-allocation|FLOW-CLAIM-OWNERSHIP-001|production-core|native|flow_claim::tests::publication_permit_and_published_evidence_drop_without_cleanup"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-flowclaimpublicationpermit-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-flowclaimpublicationbundle-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-publishedflowclaimmanagertransaction-drop|drop"]
fn publication_permit_and_published_evidence_drop_without_cleanup() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1010,
    )));
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        claims.try_claim(flow, 0).expect("prepare permit claim"),
    ));
    let permit: super::FlowClaimPublicationPermitV1 = transaction.into_publication_permit();
    let ((), permit_drop_allocations) = count_allocations(|| drop(permit));
    assert_eq!(permit_drop_allocations, 0, "armed permit Drop allocated");
    assert!(claims.try_claim(flow, 1).is_err());

    let bundled_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1014,
    )));
    let mut bundled_claims = FlowClaimTableV1::new();
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        bundled_claims
            .try_claim(bundled_flow, 1)
            .expect("prepare bundled claim"),
    ));
    let bundle: super::FlowClaimPublicationBundleV1 =
        transaction.into_publication_permit().publish();
    let ((), bundle_drop_allocations) = count_allocations(|| drop(bundle));
    assert_eq!(
        bundle_drop_allocations, 0,
        "armed publication bundle Drop allocated"
    );
    assert!(
        bundled_claims.try_claim(bundled_flow, 0).is_err(),
        "bundle abandonment must retain and poison its exact claim"
    );

    let other_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1011,
    )));
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        claims
            .try_claim(other_flow, 1)
            .expect("prepare published claim"),
    ));
    let publication = transaction.into_publication_permit().publish();
    let mut installed = None;
    let published: super::PublishedFlowClaimManagerTransactionV1 =
        publication.install_into(bind_installation(&mut installed, other_flow));
    let retained_claim = std::mem::ManuallyDrop::new(installed);
    let ((), published_drop_allocations) = count_allocations(|| drop(published));
    assert_eq!(
        published_drop_allocations, 0,
        "published evidence Drop allocated"
    );
    assert!(claims.try_claim(other_flow, 0).is_err());
    std::mem::forget(std::mem::ManuallyDrop::into_inner(retained_claim));

    let exact_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1012,
    )));
    let wrong_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1013,
    )));
    let mut mismatch_claims = FlowClaimTableV1::new();
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        mismatch_claims
            .try_claim(exact_flow, 0)
            .expect("prepare wrong-destination claim"),
    ));
    let publication = transaction.into_publication_permit().publish();
    let mut wrong_destination = None;
    let rejected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let published =
            publication.install_into(bind_installation(&mut wrong_destination, wrong_flow));
        published.finish();
    }));
    assert!(rejected.is_err(), "foreign flow slot accepted exact claim");
    assert!(wrong_destination.is_none());
    assert!(mismatch_claims.try_claim(exact_flow, 1).is_err());
}

#[test]
#[doc = "pkthere-miri|Flow-claim ManuallyDrop publication custody transfers and releases exactly once|pkthere|--bin|pkthere|flow_claim::tests::flow_claim_publication_custody_transfers_and_releases_exactly_once"]
fn flow_claim_publication_custody_transfers_and_releases_exactly_once() {
    let mut claims = FlowClaimTableV1::new();
    let flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1017,
    )));
    let transaction = FlowClaimManagerTransactionV1::new(Some(
        claims
            .try_claim(flow, 0)
            .expect("prepare exact publication claim"),
    ));
    let bundle = transaction.into_publication_permit().publish();
    let mut installed = None;
    let published = bundle.install_into(bind_installation(&mut installed, flow));
    published.finish();
    let installed = installed.expect("exact claim installed once");
    assert_eq!(installed.bound_flow(), flow);
    installed.release_after_reset();

    cancel(
        claims
            .try_claim(flow, 1)
            .expect("normal terminal release admits one successor"),
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-flowclaim-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-claim-committedflowclaim-drop|drop"]
fn prepared_and_committed_claim_abandonment_allocate_nothing_and_retain_exact_owners() {
    let mut prepared_claims = FlowClaimTableV1::new();
    let prepared_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1015,
    )));
    let prepared: super::FlowClaimV1 = prepared_claims
        .try_claim(prepared_flow, 0)
        .expect("prepare direct claim abandonment");
    let ((), prepared_allocations) = count_allocations(|| drop(prepared));
    assert_eq!(prepared_allocations, 0, "prepared claim Drop allocated");
    assert!(
        prepared_claims.try_claim(prepared_flow, 1).is_err(),
        "prepared claim Drop must retain the exact generation"
    );

    let mut committed_claims = FlowClaimTableV1::new();
    let committed_flow = ClientFlowKey::Udp(LogicalEndpoint::from_socket_addr(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1016,
    )));
    let mut transaction = FlowClaimManagerTransactionV1::new(Some(
        committed_claims
            .try_claim(committed_flow, 0)
            .expect("prepare committed claim abandonment"),
    ));
    let committed: super::CommittedFlowClaimV1 = transaction
        .take_active_claim()
        .expect("manager transaction owns committed claim");
    let _retained_transaction = std::mem::ManuallyDrop::new(transaction);
    let ((), committed_allocations) = count_allocations(|| drop(committed));
    assert_eq!(committed_allocations, 0, "committed claim Drop allocated");
    assert!(
        committed_claims.try_claim(committed_flow, 1).is_err(),
        "committed claim Drop must retain the exact generation"
    );
}
