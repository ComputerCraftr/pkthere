use crate::allocation_test_support::count_allocations;
use crate::cli::SupportedProtocol::ICMP;
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::test_support::begin_due_attempt;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey::Udp;
use crate::net::packet_transaction::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::client_loop::sync_slot::{
    BoundDueSyncSendV1, bind_due_sync_send_for_allocation_test,
};
use crate::net::payload::BufferedPayload;
use crate::net::payload::PayloadEvent;

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-client-loop-sync-slot-boundduesyncsend-drop|drop"]
fn actual_bound_due_sync_send_armed_drop_retains_packet_task_without_allocation() {
    let mut bootstrap =
        sync_payload_lanes_v1(1, std::time::Duration::from_secs(1)).expect("sync lanes");
    let mut worker = bootstrap.take_worker(0).expect("worker owner");
    let _control = bootstrap.take_control_plane().expect("control owner");
    let event = PayloadEvent::user_payload_plain(ICMP, b"armed-bound-due");
    let payload = BufferedPayload::from_event_at_with_identity_for_test(
        &event,
        None,
        std::time::Instant::now(),
        Some(AdmittedPacketIdentityV1::for_test_exact(
            Udp(LogicalEndpoint::from_socket_addr(
                std::net::SocketAddr::from(([127, 0, 0, 1], 41077)),
            )),
            None,
            1,
            1,
        )),
    );
    assert!(
        worker
            .admit_or_supersede(payload)
            .expect_admitted("admit")
            .is_none()
    );
    let task = begin_due_attempt(&mut worker).expect("exact packet task");
    let owner: BoundDueSyncSendV1<'static, 'static, 'static> =
        bind_due_sync_send_for_allocation_test(task);
    let ((), allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    std::mem::forget(worker);
    std::mem::forget(bootstrap);
}
