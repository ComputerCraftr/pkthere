#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{StableFlowProjection, StableForwardPermitV1};
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1, FlowTopologyError, FlowTopologyV1};
use crate::net::packet_transaction::ReceiveMutationAuthority;
use crate::net::sock_mgr::StateVersion;
use loom::sync::Arc;
use loom::thread;
use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
use std::net::{Ipv4Addr, SocketAddr};

const MODELED_STABLE_PERMIT_STACK_BYTES: usize = 64 * 1024;

fn projection(epoch: u64) -> StableFlowProjection {
    StableFlowProjection {
        flow_epoch: epoch,
        client_transmit_session_id: None,
        upstream_transmit_session_id: None,
        upstream_reply_id_acked: false,
    }
}

fn evidence() -> SocketEvidenceKey {
    SocketEvidenceKey::initial(
        SocketRole::Upstream,
        0,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
    )
}

#[test]
#[doc = "pkthere-evidence|receive-mutation-authority-exact-consumption|LIFECYCLE-API-SURFACE-001|production-core|loom|net::packet_transaction::context::loom_tests::production_receive_mutation_authority_consumes_and_releases_its_exact_read_lane"]
fn production_receive_mutation_authority_consumes_and_releases_its_exact_read_lane() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = FlowTopologyV1::with_reader_lanes(1);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire receive mutation read permit");
                let authority = ReceiveMutationAuthority::new(read);

                authority.into_flow().release();

                topology
                    .try_read_lane(lane)
                    .expect("consuming terminal reopens the exact receive lane")
                    .release();
            })
            .expect("spawn sized receive-mutation actor")
            .join()
            .expect("join sized receive-mutation actor");
    });
}

#[test]
#[doc = "pkthere-evidence|receive-mutation-authority-abandonment-retains-lane|LIFECYCLE-API-SURFACE-001|production-core|loom|net::packet_transaction::context::loom_tests::production_receive_mutation_authority_abandonment_retains_its_exact_read_lane"]
fn production_receive_mutation_authority_abandonment_retains_its_exact_read_lane() {
    loom::model(|| {
        let topology = Arc::new(FlowTopologyV1::with_reader_lanes(1));
        let actor_topology = Arc::clone(&topology);
        let lane = FlowReaderLane::new(0);
        let actor = thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(move || {
                let read = actor_topology
                    .try_read_lane(lane)
                    .expect("acquire receive mutation read permit");
                let authority = ReceiveMutationAuthority::new(read);
                drop(authority);
            })
            .expect("spawn sized receive-mutation actor");
        actor.join().expect("abandonment actor");
        assert!(
            topology.try_read_lane(lane).is_err(),
            "abandonment must retain the exact receive mutation lane",
        );
    });
}

#[test]
#[should_panic(expected = "armed receive mutation authority reopened its retained lane")]
#[doc = "pkthere-evidence|receive-mutation-authority-abandonment-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom|net::packet_transaction::context::loom_tests::weakened_receive_mutation_authority_drop_cannot_reopen_its_read_lane"]
fn weakened_receive_mutation_authority_drop_cannot_reopen_its_read_lane() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = FlowTopologyV1::with_reader_lanes(1);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire receive mutation read permit");
                let authority = ReceiveMutationAuthority::new(read);

                drop(authority);

                assert!(
                    topology.try_read_lane(lane).is_ok(),
                    "armed receive mutation authority reopened its retained lane",
                );
            })
            .expect("spawn sized weakened receive-mutation actor")
            .join()
            .expect("join sized weakened receive-mutation actor");
    });
}

#[test]
#[doc = "pkthere-evidence|stable-forward-permit-exact-release|LIFECYCLE-API-SURFACE-001|production-core|loom|net::packet_transaction::context::loom_tests::production_stable_forward_permit_releases_only_its_exact_read_lane"]
fn production_stable_forward_permit_releases_only_its_exact_read_lane() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = FlowTopologyV1::with_reader_lanes(1);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire production topology read permit");
                let epoch = read.transaction_epoch();
                let permit = StableForwardPermitV1::bind(
                    read,
                    projection(epoch),
                    StateVersion::INITIAL,
                    evidence(),
                    true,
                );

                permit.release();

                let successor = topology
                    .try_read_lane(lane)
                    .expect("normal terminal reopens the exact read lane");
                successor.release();
            })
            .expect("spawn sized stable-permit actor")
            .join()
            .expect("join sized stable-permit actor");
    });
}

#[test]
#[should_panic(expected = "weakened armed Drop reopened the retained read lane")]
#[doc = "pkthere-evidence|stable-forward-permit-drop-release-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom|net::packet_transaction::context::loom_tests::weakened_stable_forward_permit_drop_releases_its_armed_read_lane"]
fn weakened_stable_forward_permit_drop_releases_its_armed_read_lane() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = FlowTopologyV1::with_reader_lanes(1);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire production topology read permit");
                let epoch = read.transaction_epoch();
                let permit = StableForwardPermitV1::bind(
                    read,
                    projection(epoch),
                    StateVersion::INITIAL,
                    evidence(),
                    true,
                );

                drop(permit);

                assert!(
                    topology.try_read_lane(lane).is_ok(),
                    "weakened armed Drop reopened the retained read lane",
                );
            })
            .expect("spawn sized weakened stable-permit actor")
            .join()
            .expect("join sized weakened stable-permit actor");
    });
}

#[test]
#[doc = "pkthere-evidence|stable-forward-permit-writer-exclusion|LIFECYCLE-API-SURFACE-001|production-core|loom|net::packet_transaction::context::loom_tests::production_stable_forward_permit_excludes_topology_publication_until_terminal_release"]
fn production_stable_forward_permit_excludes_topology_publication_until_terminal_release() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = Arc::new(FlowTopologyV1::with_reader_lanes(1));
                let writer_topology = Arc::clone(&topology);
                let runtime =
                    Arc::new(FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1));
                let writer_runtime = Arc::clone(&runtime);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire production topology read permit");
                let epoch = read.transaction_epoch();
                let permit = StableForwardPermitV1::bind(
                    read,
                    projection(epoch),
                    StateVersion::INITIAL,
                    evidence(),
                    true,
                );

                let writer = thread::Builder::new()
                    .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
                    .spawn(move || {
                        assert!(matches!(
                            writer_topology.try_reserve_with_runtime_wake(&writer_runtime),
                            Err(FlowTopologyError::Busy)
                        ));
                    })
                    .expect("spawn topology writer contender");
                writer.join().expect("join topology writer contender");
                assert_eq!(
                    permit.snapshot().flow_epoch,
                    epoch,
                    "the packet-bound projection remains paired with its live read authority",
                );

                permit.release();
                topology
                    .try_reserve_with_runtime_wake(&runtime)
                    .expect("writer proceeds only after exact permit terminalization")
                    .rollback()
                    .expect("writer publishes the successor topology epoch");
                let successor = topology
                    .try_read_lane(lane)
                    .expect("successor reader observes reopened topology");
                assert_eq!(successor.transaction_epoch(), epoch + 1);
                successor.release();
            })
            .expect("spawn sized stable-permit writer-exclusion actor")
            .join()
            .expect("join sized stable-permit writer-exclusion actor");
    });
}

#[test]
#[should_panic(expected = "copied projection incorrectly excluded the topology writer")]
#[doc = "pkthere-evidence|stable-forward-copied-snapshot-weakened|LIFECYCLE-API-SURFACE-001|negative-control|loom|net::packet_transaction::context::loom_tests::weakened_copied_projection_does_not_exclude_topology_publication"]
fn weakened_copied_projection_does_not_exclude_topology_publication() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(MODELED_STABLE_PERMIT_STACK_BYTES)
            .spawn(|| {
                let topology = Arc::new(FlowTopologyV1::with_reader_lanes(1));
                let runtime = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
                let lane = FlowReaderLane::new(0);
                let read = topology
                    .try_read_lane(lane)
                    .expect("acquire production topology read permit");
                let epoch = read.transaction_epoch();
                let permit = StableForwardPermitV1::bind(
                    read,
                    projection(epoch),
                    StateVersion::INITIAL,
                    evidence(),
                    true,
                );

                // Exact former weakening: retain the Copy projection but return
                // the only synchronization authority before the packet send.
                let copied_projection = permit.snapshot();
                permit.release();
                topology
                    .try_reserve_with_runtime_wake(&runtime)
                    .expect("a copied projection owns no reader lane")
                    .rollback()
                    .expect("publish underneath the authority-free copy");
                let successor = topology
                    .try_read_lane(lane)
                    .expect("read successor publication epoch");
                let successor_epoch = successor.transaction_epoch();
                successor.release();

                assert_eq!(
                    successor_epoch, copied_projection.flow_epoch,
                    "copied projection incorrectly excluded the topology writer",
                );
            })
            .expect("spawn sized copied-projection weakening actor")
            .join()
            .expect("join sized copied-projection weakening actor");
    });
}
