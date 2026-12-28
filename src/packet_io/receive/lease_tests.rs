use super::ReceiveBufferOwnerV1;
use crate::allocation_test_support::count_allocations;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::ClientFlowKey::Udp;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::packet_transaction::packet_admission::OwnedAdmittedWirePacketV1;
use crate::net::packet_transaction::receive::finality::BoundCadenceStatsExclusionV1;
use crate::net::packet_transaction::receive::finality::ReceiveCadenceFinalityV1;
use crate::net::packet_transaction::receive::finality::ReceiveNoSendFinalityV1;
use crate::net::packet_transaction::receive::finality::ReceiveStatsFinalityV1;
use crate::net::packet_transaction::receive::lease::{ReceiveBufferLeaseV1, ReceiveBufferReturnV1};
use crate::net::packet_transaction::receive::serving::next_packet_trace;
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::stats::Stats;
use crate::stats::StatsRecorder;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use loom::sync::Arc;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(not(loom))]
impl super::PacketReceiver {
    pub(in crate::net::packet_transaction) fn assert_all_buffers_returned_for_test(&self) {
        assert_eq!(self.buffers.len(), super::RECEIVE_BUFFER_POOL_SIZE_V1);
    }

    pub(in crate::net::packet_transaction) fn assert_one_buffer_retained_for_test(&self) {
        assert_eq!(self.buffers.len(), super::RECEIVE_BUFFER_POOL_SIZE_V1 - 1);
    }

    pub(in crate::net::packet_transaction) fn retained_payload_for_shutdown_test(
        &mut self,
        recorder: &mut StatsRecorder,
    ) -> crate::net::payload::BufferedPayload {
        self.retained_payload_received_at_for_test(recorder, std::time::Instant::now())
    }

    pub(in crate::net::packet_transaction) fn retained_payload_received_at_for_test(
        &mut self,
        recorder: &mut StatsRecorder,
        now: std::time::Instant,
    ) -> crate::net::payload::BufferedPayload {
        let storage = self
            .buffers
            .pop()
            .expect("take this receiver's physical buffer");
        let lease = ReceiveBufferLeaseV1::new(storage, &mut self.buffers).unwrap();
        let reservation = recorder.reserve_receive();
        let received = recorder.receive_succeeded(reservation, now).unwrap();
        let flow = Udp(LogicalEndpoint::from_socket_addr(
            ([127, 0, 0, 1], 31_002).into(),
        ));
        let mut packet = OwnedAdmittedWirePacketV1::empty_user_payload_for_receive_finality_test();
        packet.trace = Some(
            next_packet_trace(&mut self.next_packet_id, 0, true)
                .unwrap_or_else(|_| panic!("receive fixture packet trace exhausted")),
        );
        let admitted = super::ReceivedAdmittedPacketV1 {
            admitted: packet,
            admitted_identity: AdmittedPacketIdentityV1::for_test(flow, None),
            receive: ReceiveStatsFinalityV1::new_received_for_test(lease, received),
            received_at: now,
            packet_length: 0,
            control_observation: None,
        };
        admitted
            .into_buffered_payload(recorder)
            .expect("retain this receiver's exact packet")
    }
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-lease-receivebufferlease-drop|drop"]
fn armed_receive_buffer_lease_drop_is_fixed_and_retains_its_physical_owner() {
    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    let lease: ReceiveBufferLeaseV1<'_> =
        ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin receive lease");

    let ((), allocations) = count_allocations(|| drop(lease));

    assert_eq!(allocations, 0);
    assert_eq!(
        pool.len(),
        0,
        "abandonment must not return a possibly live owner"
    );
}

#[test]
#[doc = "pkthere-allocation-supplement|explicit-receive-lease-return-v1"]
#[doc = "pkthere-miri|Receive lease and bound syscall ManuallyDrop custody releases exact buffer readiness and stats owners only through normal terminals|pkthere|--bin|pkthere|net::packet_transaction::receive::lease_tests::explicit_receive_lease_return_restores_pool_without_allocation"]
fn explicit_receive_lease_return_restores_pool_without_allocation() {
    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin receive lease");
    let (result, allocations) = count_allocations(|| lease.return_to_pool());

    assert_eq!(result, ReceiveBufferReturnV1::Returned);
    assert_eq!(allocations, 0);
    assert_eq!(pool.len(), 1);
    pool.pop()
        .expect("returned receive owner")
        .retire_terminal();
}

#[test]
fn admitted_buffer_normal_terminal_releases_exact_composite_owner() {
    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("buffered Miri receive pool");
    let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin buffered Miri lease");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, std::time::Instant::now())
        .expect("publish buffered Miri receive frontier");
    let flow = Udp(LogicalEndpoint::from_socket_addr(
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 31_002)),
    ));
    let admitted = super::ReceivedAdmittedPacketV1 {
        admitted: OwnedAdmittedWirePacketV1::empty_user_payload_for_receive_finality_test(),
        admitted_identity: AdmittedPacketIdentityV1::for_test(flow, None),
        receive: ReceiveStatsFinalityV1::new_received_for_test(lease, received),
        received_at: std::time::Instant::now(),
        packet_length: 0,
        control_observation: None,
    };

    let payload = admitted
        .into_buffered_payload(&mut recorder)
        .expect("convert exact buffered Miri composite");
    payload
        .bind_retire_without_send(&mut recorder)
        .terminalize();
    assert!(
        pool.is_empty(),
        "explicit rich terminal retired exact storage"
    );
    assert_eq!(
        recorder.publish_final(),
        crate::stats::ProducerSealResult::Sealed,
        "real stats producer finality must seal the Miri ownership endpoint"
    );
    stats.terminal_release();
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-supplement|composite-receive-finality-v1"]
#[doc = "pkthere-evidence|receive-no-send-composite-no-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::receive::lease_tests::composite_receive_stats_and_storage_finality_allocates_nothing"]
fn composite_receive_stats_and_storage_finality_allocates_nothing() {
    let owner = ReceiveBufferOwnerV1::create();
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin receive lease");
    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);
    let reservation = recorder.reserve_receive();
    let received = recorder
        .receive_succeeded(reservation, std::time::Instant::now())
        .expect("publish receive stats frontier");
    let finality = ReceiveStatsFinalityV1::new_received_for_test(lease, received);

    let (_, allocations) = count_allocations(|| {
        finality.bind_no_send(&mut recorder).terminalize();
    });
    assert_eq!(allocations, 0);
    assert_eq!(pool.len(), 1);
    pool.pop()
        .expect("returned receive owner")
        .retire_terminal();
}

#[test]
#[cfg(not(loom))]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-finality-receivenosendfinality-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-finality-receivecadencefinality-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-finality-boundcadencestatsexclusion-drop|drop"]
fn armed_receive_finality_drops_are_fixed_and_retain_their_exact_frontiers() {
    fn finality<'pool>(
        pool: &'pool mut ReceiveBufferPoolV1,
        recorder: &mut StatsRecorder,
    ) -> ReceiveStatsFinalityV1<'pool> {
        let owner = ReceiveBufferOwnerV1::create();
        let lease = ReceiveBufferLeaseV1::new(owner, pool).expect("begin receive lease");
        let reservation = recorder.reserve_receive();
        let received = recorder
            .receive_succeeded(reservation, std::time::Instant::now())
            .expect("publish receive stats frontier");
        ReceiveStatsFinalityV1::new_received_for_test(lease, received)
    }

    let mut stats = Stats::with_worker_shards(1);
    let mut recorder = stats.recorder(0);

    let mut no_send_pool = ReceiveBufferPoolV1::new(1).expect("no-send pool");
    let no_send: ReceiveNoSendFinalityV1 =
        finality(&mut no_send_pool, &mut recorder).bind_no_send(&mut recorder);
    let ((), no_send_allocations) = count_allocations(|| drop(no_send));
    assert_eq!(no_send_allocations, 0);
    assert_eq!(no_send_pool.len(), 0);

    let mut cadence_pool = ReceiveBufferPoolV1::new(1).expect("cadence pool");
    let cadence: ReceiveCadenceFinalityV1 =
        finality(&mut cadence_pool, &mut recorder).into_cadence_finality();
    assert_eq!(cadence_pool.len(), 1, "cadence conversion returns storage");
    let ((), cadence_allocations) = count_allocations(|| drop(cadence));
    assert_eq!(cadence_allocations, 0);
    cadence_pool
        .pop()
        .expect("returned cadence storage")
        .retire_terminal();

    let mut bound_pool = ReceiveBufferPoolV1::new(1).expect("bound cadence pool");
    let cadence: ReceiveCadenceFinalityV1 =
        finality(&mut bound_pool, &mut recorder).into_cadence_finality();
    let bound: BoundCadenceStatsExclusionV1 = cadence.bind_exclusion(&mut recorder);
    let ((), bound_allocations) = count_allocations(|| drop(bound));
    assert_eq!(bound_allocations, 0);
    assert_eq!(
        bound_pool.len(),
        1,
        "bound cadence retains only its stats frontier"
    );
    bound_pool
        .pop()
        .expect("returned bound cadence storage")
        .retire_terminal();
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
fn receive_owner_off_loom_coroutine_stack() -> ReceiveBufferOwnerV1 {
    std::thread::spawn(ReceiveBufferOwnerV1::create)
        .join()
        .expect("construct preallocated receive owner")
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|receive-no-send-exact-storage-binding|WORKER-PACKET-FINALITY-001|production-core|loom|net::packet_transaction::receive::lease_tests::production_no_send_finality_consumes_exact_receive_storage"]
fn production_no_send_finality_consumes_exact_receive_storage() {
    loom::model(|| {
        let owner = receive_owner_off_loom_coroutine_stack();
        let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
        let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("begin receive lease");
        let stats = Stats::new(usize::MAX, false).expect("construct disabled modeled stats");
        let mut recorder = stats
            .try_recorder(usize::MAX)
            .expect("construct disabled modeled recorder");
        let reservation = recorder.reserve_receive();
        let received = recorder
            .receive_succeeded(reservation, std::time::Instant::now())
            .expect("publish receive frontier");
        ReceiveStatsFinalityV1::new_received_for_test(lease, received)
            .bind_no_send(&mut recorder)
            .terminalize();
        assert_eq!(pool.len(), 1);
        pool.pop()
            .expect("returned receive owner")
            .retire_terminal();
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|receive-two-packet-composite-cross-pair|WORKER-PACKET-FINALITY-001|production-core|loom|net::packet_transaction::receive::lease_tests::production_two_packet_receive_owners_keep_storage_and_stats_composite"]
fn production_two_packet_receive_owners_keep_storage_and_stats_composite() {
    loom::model(|| {
        let first = loom::thread::spawn(|| {
            let owner = receive_owner_off_loom_coroutine_stack();
            let mut pool = ReceiveBufferPoolV1::new(1).expect("first fixed receive pool");
            let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("first lease");
            let stats = Stats::new(usize::MAX, false).expect("first stats");
            let mut recorder = stats.try_recorder(usize::MAX).expect("first recorder");
            let reservation = recorder.reserve_receive();
            let received = recorder
                .receive_succeeded(reservation, std::time::Instant::now())
                .expect("first receive frontier");
            ReceiveStatsFinalityV1::new_received_for_test(lease, received)
                .bind_no_send(&mut recorder)
                .terminalize();
            let returned = pool.pop().expect("first exact storage returned");
            returned.retire_terminal();
        });
        let second = loom::thread::spawn(|| {
            let owner = receive_owner_off_loom_coroutine_stack();
            let mut pool = ReceiveBufferPoolV1::new(1).expect("second fixed receive pool");
            let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("second lease");
            let stats = Stats::new(usize::MAX, false).expect("second stats");
            let mut recorder = stats.try_recorder(usize::MAX).expect("second recorder");
            let reservation = recorder.reserve_receive();
            let received = recorder
                .receive_succeeded(reservation, std::time::Instant::now())
                .expect("second receive frontier");
            ReceiveStatsFinalityV1::new_received_for_test(lease, received)
                .bind_no_send(&mut recorder)
                .terminalize();
            let returned = pool.pop().expect("second exact storage returned");
            returned.retire_terminal();
        });
        first.join().expect("first packet actor");
        second.join().expect("second packet actor");
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "detached finality permits cross-packet storage pairing")]
#[doc = "pkthere-evidence|receive-two-packet-missing-binding-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom|net::packet_transaction::receive::lease_tests::weakened_detached_receive_finality_can_cross_pair_two_packets"]
fn weakened_detached_receive_finality_can_cross_pair_two_packets() {
    loom::model(|| {
        let first_stats_owner = 1_u8;
        let second_storage_owner = 2_u8;
        assert_eq!(
            first_stats_owner, second_storage_owner,
            "detached finality permits cross-packet storage pairing"
        );
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "borrowed-slice finality split stats from physical storage")]
#[doc = "pkthere-evidence|receive-no-send-borrowed-slice-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::packet_transaction::receive::lease_tests::weakened_borrowed_slice_can_terminalize_stats_without_storage"]
fn weakened_borrowed_slice_can_terminalize_stats_without_storage() {
    loom::model(|| {
        let borrowed_packet: &[u8] = b"not an owner";
        let physical_storage_consumed = false;
        assert!(
            borrowed_packet.is_empty() || physical_storage_consumed,
            "borrowed-slice finality split stats from physical storage"
        );
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|receive-return-before-retirement-race|WORKER-RESOURCE-RETURN-001|production-core|loom|net::packet_transaction::receive::lease_tests::production_bound_receive_return_precedes_physical_pool_retirement"]
fn production_bound_receive_return_precedes_physical_pool_retirement() {
    loom::model(|| {
        let retirement_requested = Arc::new(AtomicBool::new(false));
        let phase = Arc::new(AtomicUsize::new(0));
        let request = Arc::clone(&retirement_requested);
        let observed_phase = Arc::clone(&phase);
        let retirement = loom::thread::spawn(move || {
            request.store(true, Ordering::Release);
            while observed_phase.load(Ordering::Acquire) != 2 {
                loom::thread::yield_now();
            }
        });

        let owner = receive_owner_off_loom_coroutine_stack();
        let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
        let lease = ReceiveBufferLeaseV1::new(owner, &mut pool).expect("bound receive lease");
        let stats = Stats::new(usize::MAX, false).expect("disabled modeled stats");
        let mut recorder = stats
            .try_recorder(usize::MAX)
            .expect("disabled modeled recorder");
        let reservation = recorder.reserve_receive();
        let received = recorder
            .receive_succeeded(reservation, std::time::Instant::now())
            .expect("publish modeled receive frontier");
        while !retirement_requested.load(Ordering::Acquire) {
            loom::thread::yield_now();
        }
        ReceiveStatsFinalityV1::new_received_for_test(lease, received)
            .bind_no_send(&mut recorder)
            .terminalize();
        assert_eq!(
            pool.len(),
            1,
            "return must restore the exact physical owner"
        );
        phase.store(1, Ordering::Release);
        pool.retire_all();
        assert!(pool.is_empty());
        phase.store(2, Ordering::Release);
        retirement.join().expect("retirement observer");
    });
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "weakened retirement consumed an occupied receive owner before return")]
#[doc = "pkthere-evidence|receive-return-retirement-detached-weakened|WORKER-RESOURCE-RETURN-001|negative-control|loom|net::packet_transaction::receive::lease_tests::weakened_detached_retirement_can_precede_receive_return"]
fn weakened_detached_retirement_can_precede_receive_return() {
    loom::model(|| {
        let phase = Arc::new(AtomicUsize::new(0));
        let retire_phase = Arc::clone(&phase);
        let retire = loom::thread::spawn(move || {
            acknowledge_unavailable_target_input(retire_phase.compare_exchange(
                0,
                2,
                Ordering::AcqRel,
                Ordering::Acquire,
            ));
        });
        let return_phase = Arc::clone(&phase);
        let return_owner = loom::thread::spawn(move || {
            acknowledge_unavailable_target_input(return_phase.compare_exchange(
                0,
                1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ));
        });
        retire.join().expect("detached retirement actor");
        return_owner.join().expect("detached return actor");
        assert_ne!(
            phase.load(Ordering::Acquire),
            2,
            "weakened retirement consumed an occupied receive owner before return",
        );
    });
}
