use super::{
    AssociationOperation, AssociationStale, AssociationState, IoKind, ManagedSocket,
    ManagedSocketError, PreparedWorkerSocketIoOwnerV1, SockAddr, Socket, SocketAuthorityIdentity,
    SocketIoLane, TopologyReservationV1, peer_absent_error,
};
use crate::allocation_test_support::count_allocations;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::managed_socket::receive::ReceiveBuffer;
use pkthere_socket_policy::v1::PeerVerification;
use pkthere_socket_policy::v1::SocketRole;
use socket2::{Domain, Protocol, Type};
use std::collections::BTreeSet;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Barrier;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{WSAEINVAL, WSAENOTCONN};

#[test]
fn concurrent_plan_identities_are_unique_across_slots_directions_and_generations() {
    let handles = (0..16_u32)
        .flat_map(|slot| {
            [SocketRole::Listener, SocketRole::Upstream]
                .into_iter()
                .flat_map(move |role| {
                    [1_u64, 2].into_iter().map(move |generation| {
                        thread::spawn(move || {
                            SocketAuthorityIdentity::for_role(role, slot, generation)
                        })
                    })
                })
        })
        .collect::<Vec<_>>();
    let identities = handles
        .into_iter()
        .map(|handle| handle.join().expect("socket construction identity thread"))
        .collect::<BTreeSet<_>>();
    assert_eq!(identities.len(), 64);
}

#[test]
fn connect_success_verification_accepts_missing_peer_addr_evidence() {
    let backend = Arc::new(FakeBackend::default());
    let socket =
        fake_socket_with_verification(Arc::clone(&backend), PeerVerification::ConnectSuccess);
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    backend.state.lock().expect("fake state").report_peer = false;

    socket.connect_unconnected(peer).expect("opaque connect");
    assert_eq!(
        socket.association(),
        AssociationState::Connected { peer, epoch: 1 }
    );
}

#[test]
fn network_address_verification_accepts_raw_peer_with_zero_kernel_id() {
    let backend = Arc::new(FakeBackend::default());
    let requested = SocketAddr::from((Ipv4Addr::LOCALHOST, 4141));
    let socket = fake_socket_with_verification(
        Arc::clone(&backend),
        PeerVerification::RequirePeerNetworkAddress,
    );
    backend
        .state
        .lock()
        .expect("fake state")
        .reported_peer_override = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));

    socket
        .connect_unconnected(requested)
        .expect("RAW peer network address");
    assert_eq!(
        socket.association(),
        AssociationState::Connected {
            peer: requested,
            epoch: 1
        }
    );
}

#[test]
fn network_address_verification_rejects_a_different_kernel_peer_ip() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket_with_verification(
        Arc::clone(&backend),
        PeerVerification::RequirePeerNetworkAddress,
    );
    backend
        .state
        .lock()
        .expect("fake state")
        .reported_peer_override = Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));

    assert!(matches!(
        socket.connect_unconnected(SocketAddr::from((Ipv4Addr::LOCALHOST, 4141))),
        Err(ManagedSocketError::Syscall {
            operation: AssociationOperation::Connect,
            ..
        })
    ));
}

use crate::net::managed_socket::test_support::{
    FakeBackend, FakeState, ProductionIoTestExt, fake_socket, fake_socket_with_verification,
    unconfigured_fake_socket,
};

#[test]
fn topology_reservation_batch_parks_ranked_instances_in_lifo_order() {
    let first = unconfigured_fake_socket(Arc::new(FakeBackend::default()));
    let second = unconfigured_fake_socket(Arc::new(FakeBackend::default()));
    first
        .configure_worker_io_lanes(1)
        .expect("configure first topology lanes");
    second
        .configure_worker_io_lanes(1)
        .expect("configure second topology lanes");
    first
        .bind_authority_identity(SocketRole::Listener, 0, 1, false)
        .expect("bind first topology identity");
    second
        .bind_authority_identity(SocketRole::Listener, 1, 1, false)
        .expect("bind second topology identity");
    let mut reservations = vec![
        Some(
            first
                .reserve_topology(AssociationOperation::PublishMetadata)
                .expect("reserve first topology"),
        ),
        Some(
            second
                .reserve_topology(AssociationOperation::PublishMetadata)
                .expect("reserve second topology"),
        ),
    ];

    super::park_topology_reservation_batch(&mut reservations)
        .expect("park complete topology batch");
    assert!(!crate::authority::is_held_for_test(
        crate::authority::AuthorityId::SocketTopology
    ));
    for reservation in reservations.into_iter().rev().flatten() {
        reservation.rollback().expect("rollback parked topology");
    }
}

#[test]
fn socket_authority_identity_rejects_rebinding_to_another_slot() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    socket
        .bind_authority_identity(SocketRole::Listener, 0, 1, false)
        .expect("bind old socket authority identity");
    assert!(matches!(
        socket.bind_authority_identity(SocketRole::Listener, 1, 1, false),
        Err(ManagedSocketError::AuthorityIdentityConflict {
            expected_flow: 2,
            observed_flow: 1,
            ..
        })
    ));
}

#[test]
fn unconnected_peer_inspection_accepts_platform_absence_errors() {
    for kind in [
        io::ErrorKind::NotConnected,
        io::ErrorKind::InvalidInput,
        io::ErrorKind::AddrNotAvailable,
    ] {
        assert!(
            peer_absent_error(&io::Error::from(kind)),
            "{kind:?} must represent an absent kernel peer association"
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_unconnected_peer_inspection_accepts_winsock_absence_codes() {
    for code in [WSAEINVAL, WSAENOTCONN] {
        assert!(
            peer_absent_error(&io::Error::from_raw_os_error(code)),
            "Winsock error {code} must represent an absent kernel peer association"
        );
    }
}

#[test]
fn connect_disconnect_and_reconnect_have_authoritative_ordering() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let first = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    let second = SocketAddr::from((Ipv4Addr::LOCALHOST, 2002));

    socket.connect_unconnected(first).expect("connect");
    assert_eq!(
        socket.association(),
        AssociationState::Connected {
            peer: first,
            epoch: 1
        }
    );
    socket.reconnect_connected(second).expect("reconnect");
    assert_eq!(
        socket.association(),
        AssociationState::Connected {
            peer: second,
            epoch: 2
        }
    );
    socket.disconnect_connected().expect("disconnect");
    assert_eq!(
        socket.association(),
        AssociationState::Unconnected { epoch: 3 }
    );
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "disconnect", "connect", "disconnect"]
    );
}

#[test]
fn socket_backend_syscalls_do_not_hold_the_flow_implementation_mutex() {
    let flow_state = Arc::new(FlowRuntimeStateV1::new());
    let backend = Arc::new(FakeBackend {
        state: Mutex::new(FakeState::default()),
        flow_state: Some(Arc::clone(&flow_state)),
    });
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 2112));

    socket.connect_unconnected(peer).expect("connect");
    socket
        .send_packet(&[IoSlice::new(b"connected")], &SockAddr::from(peer))
        .expect("connected send");
    socket.disconnect_connected().expect("disconnect");
    socket
        .send_packet(&[IoSlice::new(b"unconnected")], &SockAddr::from(peer))
        .expect("unconnected send");

    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "send", "disconnect", "send_to"]
    );
}

#[test]
fn staged_connect_rollback_observes_disconnect_and_retires_on_bind_change() {
    let backend = Arc::new(FakeBackend::default());
    backend.state.lock().expect("fake state").local =
        SocketAddr::from((Ipv4Addr::LOCALHOST, 31_001));
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 2113));
    let reservation = socket
        .reserve_replacement()
        .expect("reserve staged connection")
        .attempt_connect(peer)
        .expect("stage connection");
    {
        let mut state = backend.state.lock().expect("fake state");
        state.fail_disconnect = true;
        state.disconnect_mutates_on_error = true;
        state.disconnect_local_after = Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    }

    let error = reservation
        .terminate_after_group_failure()
        .expect_err("irreversible rollback disconnect must fail closed");

    assert!(matches!(
        error,
        ManagedSocketError::DisconnectChangedUnexpectedly { .. }
    ));
    assert!(matches!(
        socket.association(),
        AssociationState::Retired { .. }
    ));
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "disconnect"]
    );
}

#[test]
fn staged_reconnect_rollback_after_disconnect_is_fail_closed() {
    let backend = Arc::new(FakeBackend::default());
    backend.state.lock().expect("fake state").local =
        SocketAddr::from((Ipv4Addr::LOCALHOST, 31_002));
    let socket = fake_socket(Arc::clone(&backend));
    let first = SocketAddr::from((Ipv4Addr::LOCALHOST, 2114));
    let second = SocketAddr::from((Ipv4Addr::LOCALHOST, 2115));
    socket
        .connect_unconnected(first)
        .expect("connect first peer");
    let reservation = socket
        .reserve_replacement()
        .expect("reserve staged reconnect")
        .attempt_reconnect(second)
        .expect("stage reconnect");
    reservation
        .terminate_after_group_failure()
        .expect("post-disconnect reconnect abandonment must publish retired topology");
    assert!(matches!(
        socket.association(),
        AssociationState::Retired { .. }
    ));
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "disconnect", "connect"],
        "rollback after the irreversible point must retire without a second disconnect"
    );
}

#[test]
fn clones_share_one_association_state() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(backend);
    let clone = socket.clone();
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    socket.connect_unconnected(peer).expect("connect");
    assert_eq!(clone.association(), socket.association());
}

#[test]
fn retirement_advances_epoch_and_rejects_every_stale_clone() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(backend);
    let stale = socket.clone();
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002)));

    socket.retire().expect("retire managed socket");

    assert_eq!(socket.association(), AssociationState::Retired { epoch: 1 });
    let send_error = stale
        .send_packet(&[IoSlice::new(b"stale")], &destination)
        .expect_err("retired stale clone cannot send");
    assert_eq!(send_error.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        stale.connect_unconnected(
            destination
                .as_socket()
                .expect("test destination is an internet address")
        ),
        Err(ManagedSocketError::Retired {
            operation: AssociationOperation::Connect,
            epoch: 1,
        })
    ));
}

#[test]
fn replacement_reservation_closes_io_and_rollback_advances_epoch() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002)));
    let initial_epoch = socket.topology_epoch();
    let reservation = socket
        .reserve_replacement()
        .expect("reserve replacement topology");

    let error = socket
        .send_packet(&[IoSlice::new(b"closed")], &destination)
        .expect_err("closed topology must reject a new send");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

    reservation.rollback().expect("rollback replacement");
    assert_eq!(socket.topology_epoch(), initial_epoch + 1);
    assert!(matches!(
        socket.association(),
        AssociationState::Unconnected {
            epoch
        } if epoch == initial_epoch + 1
    ));
}

#[test]
fn topology_park_permit_consumes_and_returns_the_exact_closed_reservation() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let initial_epoch = socket.topology_epoch();
    let reservation = socket
        .reserve_replacement()
        .expect("reserve replacement topology")
        .into_park_permit()
        .park()
        .expect("consume the unique park permit");

    assert!(socket.topology_transitioning_for_test());
    reservation.rollback().expect("explicit parked rollback");
    assert_eq!(socket.topology_epoch(), initial_epoch + 1);
}

#[test]
fn unwind_after_irreversible_boundary_never_runs_normal_rollback() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9123));
    socket
        .connect_unconnected(peer)
        .expect("connect before panic");
    backend.state.lock().expect("fake state").panic_disconnect = true;
    let initial_calls = backend.state.lock().expect("fake state").calls.len();

    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(socket.disconnect_connected());
    }));

    assert!(unwind.is_err());
    assert_eq!(
        backend.state.lock().expect("fake state").calls.len(),
        initial_calls + 1,
        "only the panicking disconnect may run; Drop must not add rollback socket operations"
    );
    assert!(
        socket.topology_transitioning_for_test(),
        "fatal abandonment must leave packet admission closed"
    );
}

#[test]
#[doc = "pkthere-evidence|topology-reservation-abandonment-retains-physical-owners|ASSOCIATION-UNWIND-FINALITY-001|production-core|native|net::managed_socket::tests::lexical_abandonment_never_runs_rich_drop_cleanup"]
#[doc = "pkthere-allocation-evidence|managed-topology-reservation-abandonment-v1|drop"]
fn lexical_abandonment_never_runs_rich_drop_cleanup() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let initial_calls = backend.state.lock().expect("fake state").calls.len();
    let reservation: TopologyReservationV1 = socket
        .reserve_replacement()
        .expect("reserve replacement topology");
    let armed_socket_owners = Arc::strong_count(&socket.inner);

    let ((), allocations) = count_allocations(|| drop(reservation));

    assert_eq!(allocations, 0, "armed Drop must allocate nothing");
    assert_eq!(
        Arc::strong_count(&socket.inner),
        armed_socket_owners,
        "armed Drop must retain every nested physical socket owner"
    );
    assert_eq!(
        backend.state.lock().expect("fake state").calls.len(),
        initial_calls,
        "Drop must not perform rollback socket operations"
    );
    assert!(
        socket.topology_transitioning_for_test(),
        "abandonment must fail closed until supervisor termination"
    );
}

#[test]
fn replacement_reservation_commits_terminal_retirement() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let stale = socket.clone();
    socket
        .reserve_replacement()
        .expect("reserve replacement topology")
        .into_retired_for_replacement()
        .expect("retire descriptor")
        .publish_retired()
        .expect("commit retirement");

    assert!(matches!(
        stale.association(),
        AssociationState::Retired { .. }
    ));
    assert!(matches!(
        stale.reserve_replacement(),
        Err(ManagedSocketError::Retired {
            operation: AssociationOperation::Replace,
            ..
        })
    ));
}

#[test]
fn retired_socket_io_owner_reconciliation_is_retryable_until_receiver_publication() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    socket
        .reserve_replacement()
        .expect("reserve replacement topology")
        .into_retired_for_replacement()
        .expect("retire descriptor")
        .publish_retired()
        .expect("commit retirement");

    let error = match PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0) {
        Ok(_) => panic!("a retired pre-publication socket populated a worker cache"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(super::descriptor_publication_is_transitioning(&error));
}

#[test]
fn pre_retired_replacement_commits_without_a_second_descriptor_revocation() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let stale = socket.clone();
    let retired = socket
        .reserve_replacement()
        .expect("reserve replacement topology")
        .into_retired_for_replacement()
        .expect("retire descriptor exactly once");

    retired
        .publish_retired()
        .expect("publish the already-retired topology");

    assert!(matches!(
        stale.association(),
        AssociationState::Retired { .. }
    ));
}

#[test]
fn replacement_failure_after_retirement_never_republishes_old_topology() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    socket
        .bind_authority_identity(SocketRole::Listener, 0, 1, false)
        .expect("bind old socket authority identity");
    let stale = socket.clone();
    let reservation = socket
        .reserve_replacement()
        .expect("reserve replacement topology");
    let replacement = unconfigured_fake_socket(Arc::new(FakeBackend::default()));
    replacement
        .bind_authority_identity(SocketRole::Listener, 1, 1, false)
        .expect("bind replacement authority identity");
    let replacement_gate = replacement
        .reserve_replacement_publication()
        .expect("reserve unpublished replacement topology");
    reservation
        .into_retired_for_replacement()
        .expect("retire descriptor before replacement bind")
        .record_replacement_bound(&replacement_gate)
        .expect("record replacement bind phase")
        .publish_retired()
        .expect("publish retired topology after replacement failure");
    replacement_gate
        .cancel_before_publication()
        .expect("cancel unpublished replacement explicitly");
    assert!(matches!(
        stale.association(),
        AssociationState::Retired { .. }
    ));
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002)));
    assert_eq!(
        stale
            .send_packet(&[IoSlice::new(b"retired")], &destination)
            .expect_err("retired topology cannot be republished")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[test]
fn active_io_aborts_control_transition_without_blocking_and_retry_succeeds() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let initial_epoch = socket.topology_epoch();
    let error = std::thread::scope(|scope| {
        let (admitted, wait_for_admission) = std::sync::mpsc::sync_channel(0);
        let (release, wait_for_release) = std::sync::mpsc::sync_channel(0);
        let held_socket = &socket;
        let holder = scope.spawn(move || {
            let lease = held_socket
                .acquire_io_lease(IoKind::Receive, SocketIoLane::Control, None)
                .expect("claim production I/O permit");
            admitted.send(()).expect("publish I/O admission");
            wait_for_release.recv().expect("release I/O admission");
            lease.release();
        });
        wait_for_admission.recv().expect("wait for I/O admission");
        let started = std::time::Instant::now();
        let error = socket
            .reserve_replacement()
            .expect_err("active I/O must defer the control-plane reservation");
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the control plane must not wait for a serving I/O owner"
        );
        release.send(()).expect("release held I/O permit");
        holder.join().expect("I/O permit holder");
        error
    });

    assert!(matches!(
        error,
        ManagedSocketError::TopologyBusy {
            operation: AssociationOperation::Replace,
            epoch,
        }
        if epoch == initial_epoch + 1
    ));
    assert!(!socket.topology_poisoned_for_test());
    assert_eq!(socket.topology_epoch(), initial_epoch + 1);
    socket
        .reserve_replacement()
        .expect("retry after the I/O owner releases")
        .rollback()
        .expect("restore the stable association after retry");
}

#[test]
#[doc = "pkthere-allocation-supplement|managed-occupied-io-lane-rejection-v1"]
fn occupied_io_lane_fails_before_a_syscall() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let lease = socket
        .acquire_io_lease(IoKind::Receive, SocketIoLane::Control, None)
        .expect("claim control I/O lane");
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002)));

    let (result, allocations) =
        count_allocations(|| socket.send_packet(&[IoSlice::new(b"overflow")], &destination));
    let error = result.expect_err("an occupied lane must fail closed");

    lease.release();
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    assert_eq!(allocations, 0, "occupied-lane rejection must not allocate");
    assert!(backend.state.lock().expect("fake state").calls.is_empty());
}

#[test]
#[doc = "pkthere-allocation-supplement|managed-receive-buffer-bounds-rejection-v1"]
fn receive_buffer_bounds_rejection_does_not_allocate() {
    let buffer = ReceiveBuffer::<8>::new();
    let (result, allocations) = count_allocations(|| buffer.initialized_prefix(9));
    assert_eq!(
        result
            .expect_err("oversized initialized prefix must fail")
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(allocations, 0, "receive bounds rejection must not allocate");
}

#[test]
fn failed_transition_poisons_socket_and_rejects_later_transitions() {
    let backend = Arc::new(FakeBackend::default());
    backend.state.lock().expect("fake state").fail_connect = true;
    let socket = fake_socket(backend);
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    assert!(matches!(
        socket.connect_unconnected(peer),
        Err(ManagedSocketError::Syscall { .. })
    ));
    assert!(matches!(
        socket.connect_unconnected(peer),
        Err(ManagedSocketError::Poisoned { .. })
    ));
}

#[test]
fn double_connect_returns_typed_error_before_a_second_syscall() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    socket.connect_unconnected(peer).expect("first connect");
    assert!(matches!(
        socket.connect_unconnected(peer),
        Err(ManagedSocketError::InvalidTransition {
            operation: AssociationOperation::Connect,
            ..
        })
    ));
    assert_eq!(backend.state.lock().expect("fake state").calls, ["connect"]);
}

#[test]
fn double_disconnect_returns_typed_error_before_a_second_syscall() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    socket.connect_unconnected(peer).expect("connect");
    socket.disconnect_connected().expect("first disconnect");
    assert!(matches!(
        socket.disconnect_connected(),
        Err(ManagedSocketError::InvalidTransition {
            operation: AssociationOperation::Disconnect,
            ..
        })
    ));
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "disconnect"]
    );
}

#[test]
fn reconnect_failure_after_verified_disconnect_retires_the_descriptor() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let first = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    let second = SocketAddr::from((Ipv4Addr::LOCALHOST, 2002));
    socket.connect_unconnected(first).expect("connect");
    backend.state.lock().expect("fake state").fail_connect = true;

    assert!(matches!(
        socket.reconnect_connected(second),
        Err(ManagedSocketError::Syscall {
            operation: AssociationOperation::Reconnect,
            ..
        })
    ));
    assert_eq!(socket.association(), AssociationState::Retired { epoch: 2 });
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "disconnect", "connect"]
    );
    assert!(matches!(
        socket.disconnect_connected(),
        Err(ManagedSocketError::Retired { .. })
    ));
}

#[test]
fn disconnect_noop_reopens_connected_state_at_a_fresh_epoch() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    socket.connect_unconnected(peer).expect("connect");
    backend.state.lock().expect("fake state").fail_disconnect = true;

    assert!(matches!(
        socket.disconnect_connected(),
        Err(ManagedSocketError::DisconnectUnchanged { .. })
    ));
    assert_eq!(
        socket.association(),
        AssociationState::Connected { peer, epoch: 2 }
    );
}

#[test]
fn disconnect_error_that_clears_peer_and_widens_bind_retires_socket() {
    let concrete = SocketAddr::from((Ipv4Addr::LOCALHOST, 31_001));
    let wildcard = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 31_001));
    let backend = Arc::new(FakeBackend::default());
    {
        let mut state = backend.state.lock().expect("fake state");
        state.local = concrete;
        state.fail_disconnect = true;
        state.disconnect_mutates_on_error = true;
        state.disconnect_local_after = Some(wildcard);
    }
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 31_002));
    socket.connect_unconnected(peer).expect("connect");

    assert!(matches!(
        socket.disconnect_connected(),
        Err(ManagedSocketError::DisconnectChangedUnexpectedly {
            local,
            peer: None,
            ..
        }) if local == wildcard
    ));
    assert_eq!(socket.association(), AssociationState::Retired { epoch: 2 });
    assert!(matches!(
        socket.send_packet(&[IoSlice::new(b"stale")], &SockAddr::from(peer)),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn indeterminate_disconnect_postcondition_retires_socket() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 31_003));
    socket.connect_unconnected(peer).expect("connect");
    backend
        .state
        .lock()
        .expect("fake state")
        .fail_peer_inspection_after_disconnect = true;

    assert!(matches!(
        socket.disconnect_connected(),
        Err(ManagedSocketError::DisconnectIndeterminate { .. })
    ));
    assert_eq!(socket.association(), AssociationState::Retired { epoch: 2 });
}

#[test]
fn stale_logical_handles_do_not_retain_retired_bind() {
    for local in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        for _ in 0..256 {
            let domain = Domain::for_address(SocketAddr::new(local, 0));
            let raw =
                Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).expect("create bound socket");
            raw.bind(&SockAddr::from(SocketAddr::new(local, 0)))
                .expect("bind managed socket");
            let address = raw
                .local_addr()
                .expect("managed local address")
                .as_socket()
                .expect("INET managed address");
            let socket =
                ManagedSocket::from_unconnected(raw, PeerVerification::RequirePeerAddr, address)
                    .expect("adopt managed socket");
            let stale = socket.clone();

            socket
                .reserve_replacement()
                .expect("reserve retirement")
                .into_retired_for_replacement()
                .expect("retire descriptor")
                .publish_retired()
                .expect("retire descriptor");

            let replacement = UdpSocket::bind(address).expect("rebind after retirement");
            assert_eq!(
                replacement.local_addr().expect("replacement address"),
                address
            );
            assert!(matches!(
                stale.send_packet(
                    &[IoSlice::new(b"retired")],
                    &SockAddr::from(SocketAddr::new(local, 9))
                ),
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe
            ));
        }
    }
}

#[test]
fn concurrent_connect_attempts_execute_one_syscall_and_return_retryable_contention() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let barrier = Arc::new(Barrier::new(3));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    let threads = (0..2)
        .map(|_| {
            let socket = socket.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                socket.connect_unconnected(peer)
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();
    let outcomes = threads
        .into_iter()
        .map(|thread| thread.join().expect("join connect contender"))
        .collect::<Vec<_>>();
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
        1,
        "concurrent connect outcomes: {outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(
                outcome,
                Err(ManagedSocketError::TopologyBusy {
                    operation: AssociationOperation::Connect,
                    ..
                }) | Err(ManagedSocketError::InvalidTransition {
                    operation: AssociationOperation::Connect,
                    ..
                })
            ))
            .count(),
        1
    );
    assert_eq!(backend.state.lock().expect("fake state").calls, ["connect"]);
    assert!(matches!(
        socket.connect_unconnected(peer),
        Err(ManagedSocketError::InvalidTransition {
            operation: AssociationOperation::Connect,
            ..
        })
    ));
}

#[test]
fn destination_required_returns_typed_stale_without_mutating_association() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
    socket.connect_unconnected(peer).expect("connect");
    backend
        .state
        .lock()
        .expect("fake state")
        .destination_required_on_send = true;

    let error = socket
        .send_packet(
            &[IoSlice::new(b"retry")],
            &SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2002))),
        )
        .expect_err("socket wrapper must not mutate topology inline");

    assert_eq!(
        AssociationStale::from_io(&error).map(AssociationStale::expected_epoch),
        Some(1)
    );
    assert_eq!(
        socket.association(),
        AssociationState::Connected { peer, epoch: 1 }
    );
    assert_eq!(
        backend.state.lock().expect("fake state").calls,
        ["connect", "send"]
    );
}
