use super::{
    IcmpPayloadMeta, IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1,
    IcmpSequenceTxLifecycleV1, OutboundRequestSequence, RekeyRequired,
    WorkerIcmpSequenceCapabilityV1, claim_prepared_outbound_session, publish_outbound_request_seq,
};
use crate::authority::AuditDirection::ClientToUpstream;
use crate::authority::WorkerAuditIdentity;
use crate::authority::WorkerAuditRegistry;
use crate::cli::MAX_FORWARDING_THREADS;
use crate::cli::default_icmp_ready_session_target;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::DEFAULT_FLOW_READER_LANES;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::SequenceResetDirectionV1;
use crate::net::icmp_sequence::TransmitSequenceWindow;
use crate::net::icmp_sequence::TxSequenceReservationErrorV1::CompletionCapacity;
use crate::net::icmp_sequence::TxSequenceReservationErrorV1::Rekey;
use crate::net::icmp_sequence::reset::LockedSequenceDirection;
use crate::net::icmp_sequence::reset::reset_sequence_windows;
use crate::net::icmp_sequence::reset::seed_receive_window;
use crate::net::icmp_sequence::send_completion::TransmitSessionStatus::Active;
use crate::worker_support::StableProtocolReservationV1;
use std::io;
use std::sync::atomic::Ordering;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod weakened_loom_controls {
    use crate::net::icmp_sequence::SessionId;
    use crate::net::icmp_sequence::replay_core::{ReceiveReplayCoreV1, ReplayAdmissionV1};
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use loom::thread;

    fn replay(session: SessionId) -> ReceiveReplayCoreV1<AtomicU64, AtomicU64> {
        ReceiveReplayCoreV1::new(
            1,
            AtomicU64::new(session.get()),
            AtomicU64::new(0),
            vec![AtomicU64::new(0)].into_boxed_slice(),
        )
    }

    #[test]
    #[should_panic(expected = "weakened replay drain accepted a foreign flow owner")]
    #[doc = "pkthere-evidence|receive-replay-flow-owner-weakened|LIFECYCLE-RESOURCE-OWNERSHIP-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_replay_drain_without_flow_owner_binding_clears_foreign_storage"]
    fn weakened_replay_drain_without_flow_owner_binding_clears_foreign_storage() {
        loom::model(|| {
            let session = SessionId::new(9).expect("session");
            let replay = Arc::new(replay(session));
            let foreign = Arc::clone(&replay);
            thread::spawn(move || {
                foreign.weaken_clear_identity_without_owner_binding_for_loom();
            })
            .join()
            .expect("foreign drain actor");
            assert_eq!(
                replay.session_id(),
                Some(session),
                "weakened replay drain accepted a foreign flow owner"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened directional replay owners shared one bitmap slot")]
    #[doc = "pkthere-evidence|receive-replay-independent-weakened|HOTPATH-DIRECTION-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_directional_replay_aliases_one_physical_bitmap"]
    fn weakened_directional_replay_aliases_one_physical_bitmap() {
        loom::model(|| {
            let session = SessionId::new(13).expect("session");
            let shared = Arc::new(replay(session));
            let client_replay = Arc::clone(&shared);
            let client = thread::spawn(move || client_replay.admit(session, 13));
            let upstream_replay = Arc::clone(&shared);
            let upstream = thread::spawn(move || upstream_replay.admit(session, 13));
            assert_eq!(
                (
                    client.join().expect("client"),
                    upstream.join().expect("upstream")
                ),
                (ReplayAdmissionV1::Admitted, ReplayAdmissionV1::Admitted),
                "weakened directional replay owners shared one bitmap slot"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened transmit reservation admitted two concurrent owners")]
    #[doc = "pkthere-evidence|tx-sequence-single-attempt-contention-weakened|ICMP-TX-SEQUENCE-CONTENTION-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_transmit_reservation_uses_split_load_and_store"]
    fn weakened_transmit_reservation_uses_split_load_and_store() {
        loom::model(|| {
            let occupied = Arc::new(AtomicBool::new(false));
            let owners = Arc::new(AtomicUsize::new(0));
            let first_occupied = Arc::clone(&occupied);
            let first_owners = Arc::clone(&owners);
            let first = thread::spawn(move || {
                if !first_occupied.load(Ordering::Acquire) {
                    thread::yield_now();
                    first_occupied.store(true, Ordering::Release);
                    first_owners.fetch_add(1, Ordering::Relaxed);
                }
            });
            let second_occupied = Arc::clone(&occupied);
            let second_owners = Arc::clone(&owners);
            let second = thread::spawn(move || {
                if !second_occupied.load(Ordering::Acquire) {
                    thread::yield_now();
                    second_occupied.store(true, Ordering::Release);
                    second_owners.fetch_add(1, Ordering::Relaxed);
                }
            });
            first.join().expect("first reservation actor");
            second.join().expect("second reservation actor");
            assert_eq!(
                owners.load(Ordering::Acquire),
                1,
                "weakened transmit reservation admitted two concurrent owners"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened completion publication stranded an accepted control")]
    #[doc = "pkthere-evidence|send-completion-success-weakened|SEND-COMPLETION-CORE-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_completion_publishes_terminal_before_draining_control"]
    fn weakened_completion_publishes_terminal_before_draining_control() {
        loom::model(|| {
            let pending = Arc::new(AtomicBool::new(true));
            let completed = Arc::new(AtomicBool::new(false));
            let terminal = Arc::clone(&completed);
            let complete = thread::spawn(move || terminal.store(true, Ordering::Release));
            let observed_pending = Arc::clone(&pending);
            let observed_completed = Arc::clone(&completed);
            let observer = thread::spawn(move || {
                while !observed_completed.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                assert!(
                    !observed_pending.load(Ordering::Acquire),
                    "weakened completion publication stranded an accepted control"
                );
            });
            complete.join().expect("completion actor");
            observer.join().expect("completion observer");
            pending.store(false, Ordering::Release);
        });
    }

    #[test]
    #[should_panic(expected = "weakened reservation abandonment retained the occupied slot")]
    #[doc = "pkthere-evidence|send-reservation-abandonment-weakened|SEND-RESERVATION-CLEANUP-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_reservation_drop_omits_explicit_cancellation"]
    fn weakened_reservation_drop_omits_explicit_cancellation() {
        loom::model(|| {
            let occupied = Arc::new(AtomicBool::new(true));
            let abandoned = Arc::clone(&occupied);
            thread::spawn(move || drop(abandoned))
                .join()
                .expect("abandonment actor");
            assert!(
                !occupied.load(Ordering::Acquire),
                "weakened reservation abandonment retained the occupied slot"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened deferred storage aliased two sequence owners")]
    #[doc = "pkthere-evidence|send-completion-two-sequence-slot-weakened|SEND-DEFERRED-SLOTS-001|negative-control|loom|net::flow_state::icmp_sequence::test_support::weakened_loom_controls::weakened_deferred_storage_uses_one_untagged_physical_slot"]
    fn weakened_deferred_storage_uses_one_untagged_physical_slot() {
        loom::model(|| {
            let slot = Arc::new(AtomicU64::new(0));
            let first_slot = Arc::clone(&slot);
            let first = thread::spawn(move || first_slot.store(11, Ordering::Release));
            let second_slot = Arc::clone(&slot);
            let second = thread::spawn(move || second_slot.store(12, Ordering::Release));
            first.join().expect("first deferred owner");
            second.join().expect("second deferred owner");
            let retained = slot.load(Ordering::Acquire);
            assert!(
                retained == 11 && retained == 12,
                "weakened deferred storage aliased two sequence owners"
            );
        });
    }
}

pub(crate) fn assert_receive_publication_atomics_use_registered_protocol() {
    let registry = std::sync::Arc::new(WorkerAuditRegistry::new(1).expect("worker audit registry"));
    let identity = WorkerAuditIdentity {
        worker: 0,
        direction: ClientToUpstream,
    };
    let registration = registry.register(0, identity).expect("register worker");

    std::thread::spawn(move || {
        let audit_worker = registration.begin().expect("begin worker");
        let state = IcmpSequenceArenaOwnerV1::new();
        assert_eq!(state.rx.generation.load(Ordering::Acquire), 1);
        assert_eq!(state.rx.active_session.load(Ordering::Acquire), 0);
        // These observations are not replay ownership. Exercise both the
        // packet-side update and the consumer load: a paused worker can resume
        // with stale replies even when the ordinary happy path sees none.
        for counter in [
            &state.rx.future_rejections,
            &state.rx.stale_rejections,
            &state.rx.duplicate_rejections,
        ] {
            assert_eq!(
                counter.checked_add(1, Ordering::Relaxed, Ordering::Relaxed),
                Ok(0)
            );
            assert_eq!(counter.load(Ordering::Relaxed), 1);
        }
        audit_worker.seal_completed_for_test().expect("seal worker");
    })
    .join()
    .expect("worker audit thread");

    let records = registry.records().expect("terminal worker record");
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].violation_code, 0,
        "receive publication atomics must match their registered protocol"
    );
}

/// Test setup for protocol storage that production receives only through a
/// control-plane worker publication bundle.
pub(crate) fn install_outbound_request_session(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
) -> Result<(), RekeyRequired> {
    if shared
        .tx
        .transmit_windows
        .iter()
        .any(|session| session.session_id() == Some(session_id) && session.is_published())
    {
        return Ok(());
    }
    if shared
        .tx
        .transmit_windows
        .iter()
        .any(|window| window.session_id() == Some(session_id))
    {
        // Already installed in the fixed arena.
    } else {
        let mut installed = false;
        for session in &shared.tx.transmit_windows {
            if session.session_id().is_some() && session.status() == Active {
                continue;
            }
            let result = if session.session_id().is_some() {
                session.prepare_rebind(session_id)
            } else {
                session.bind(session_id)
            };
            if result.is_ok() {
                installed = true;
                break;
            }
        }
        if !installed {
            return Err(RekeyRequired::for_authority(
                shared.tx.authority_id,
                session_id,
            ));
        }
    }
    if let Some(session) = shared
        .tx
        .transmit_windows
        .iter()
        .find(|session| session.session_id() == Some(session_id))
    {
        session.publish_activation();
    }
    Ok(())
}

pub(crate) fn replay_owner_pair_for_test() -> (FlowRuntimeStateV1, IcmpSequenceArenaOwnerV1) {
    let ownership = FlowOwnershipIdV1::allocate_for_test();
    let flow = FlowRuntimeStateV1::with_replay_owner_for_test(
        default_icmp_ready_session_target(),
        DEFAULT_FLOW_READER_LANES,
        ownership,
    );
    let sequences = IcmpSequenceArenaOwnerV1::new_client_prepared_for_flow(
        super::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
        MAX_FORWARDING_THREADS,
        ownership,
    );
    (flow, sequences)
}

pub(crate) fn directional_replay_owners_for_test()
-> (IcmpSequenceArenaOwnerV1, IcmpSequenceArenaOwnerV1) {
    let ownership = FlowOwnershipIdV1::allocate_for_test();
    (
        IcmpSequenceArenaOwnerV1::new_client_prepared_for_flow(
            super::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
            MAX_FORWARDING_THREADS,
            ownership,
        ),
        IcmpSequenceArenaOwnerV1::new_upstream_prepared_for_flow(
            super::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
            MAX_FORWARDING_THREADS,
            ownership,
        ),
    )
}

pub(crate) fn activate_receive_session_for_test(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
) {
    let flow = shared.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = shared.worker_shared();
    super::activate_receive_session(&transition, &worker, session_id);
    transition
        .cancel_unpublished()
        .expect("release test replay mutation writer");
}

pub(crate) fn register_receive_candidate_for_test(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
) -> io::Result<bool> {
    let flow = shared.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = shared.worker_shared();
    let existed = worker
        .rx
        .receive_windows
        .iter()
        .any(|window| window.session_id() == Some(session_id));
    super::prepare_receive_candidate_registration(&transition, &worker, session_id)?.commit();
    let inserted = !existed;
    transition.cancel_unpublished().map_err(io::Error::other)?;
    Ok(inserted)
}

pub(crate) fn unregister_receive_candidate_for_test(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
) -> bool {
    let flow = shared.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = shared.worker_shared();
    let removed = super::unregister_receive_candidate_under(&transition, &worker, session_id);
    transition
        .cancel_unpublished()
        .expect("release test replay mutation writer");
    removed
}

pub(crate) fn retain_admitted_receive_sessions_for_test(
    shared: &IcmpSequenceArenaOwnerV1,
    admission: super::SessionAdmissionSnapshot,
) {
    let flow = shared.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    let worker = shared.worker_shared();
    super::retain_admitted_receive_sessions(&transition, &worker, admission);
    transition
        .cancel_unpublished()
        .expect("release test replay mutation writer");
}

pub(crate) fn reset_sequence_pair_for_test(
    client_shared: &mut IcmpSequenceArenaOwnerV1,
    initial: Option<&IcmpPayloadMeta>,
    upstream_shared: &mut IcmpSequenceArenaOwnerV1,
) -> io::Result<()> {
    let flow = client_shared.flow_owner_for_test();
    if flow.ownership_id() != upstream_shared.flow_owner() {
        return Err(io::Error::other(
            "test sequence pair does not share one flow owner",
        ));
    }
    let transition = flow.reserve_client_flow();
    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
    let (client_tx_arena, client_rx_arena) = client_shared.directional_owners_for_test();
    let (upstream_tx_arena, upstream_rx_arena) = upstream_shared.directional_owners_for_test();
    let result = super::execute_sequence_pair_reset_v1(
        &transition,
        SequenceResetDirectionV1::new(
            &client_tx_arena,
            &client_rx_arena,
            &mut client_tx,
            &mut client_rx,
        ),
        initial,
        SequenceResetDirectionV1::new(
            &upstream_tx_arena,
            &upstream_rx_arena,
            &mut upstream_tx,
            &mut upstream_rx,
        ),
    );
    transition.cancel_unpublished().map_err(io::Error::other)?;
    result
}

impl IcmpSequenceArenaOwnerV1 {
    pub(crate) fn latest_for_tests(&self) -> Option<u16> {
        self.tx
            .transmit_windows
            .iter()
            .filter_map(TransmitSequenceWindow::latest_published)
            .max()
    }

    pub(crate) fn tracked_receive_session_count_for_tests(&self) -> usize {
        self.rx
            .receive_windows
            .iter()
            .filter(|window| window.session_id().is_some())
            .count()
    }

    pub(crate) fn receive_session_id_for_tests(&self) -> Option<SessionId> {
        SessionId::new(self.rx.active_session.load(Ordering::Acquire))
    }
}

pub(crate) fn reset_sequence_state(
    shared: &IcmpSequenceArenaOwnerV1,
    transmit: &mut IcmpSequenceTxLifecycleV1,
    receive: &mut IcmpSequenceRxLifecycleV1,
) -> io::Result<u64> {
    let flow = shared.flow_owner_for_test();
    let transition = flow.reserve_client_flow();
    reset_sequence_windows(
        &transition,
        LockedSequenceDirection {
            transmit_generation: &shared.tx.generation,
            receive_generation: &shared.rx.generation,
            active_receive_session: &shared.rx.active_session,
            transmit_windows: &shared.tx.transmit_windows,
            receive_windows: &shared.rx.receive_windows,
            transmit: &mut transmit.state,
            receive: &mut receive.state,
        },
    )
    .and_then(|generation| {
        transition.cancel_unpublished().map_err(io::Error::other)?;
        Ok(generation)
    })
}

pub(crate) fn reset_sequence_state_and_seed_receive(
    transition: &ClientFlowTransactionV1<'_>,
    shared: &IcmpSequenceArenaOwnerV1,
    transmit: &mut IcmpSequenceTxLifecycleV1,
    receive: &mut IcmpSequenceRxLifecycleV1,
    initial: Option<&IcmpPayloadMeta>,
) -> io::Result<u64> {
    let generation = reset_sequence_windows(
        transition,
        LockedSequenceDirection {
            transmit_generation: &shared.tx.generation,
            receive_generation: &shared.rx.generation,
            active_receive_session: &shared.rx.active_session,
            transmit_windows: &shared.tx.transmit_windows,
            receive_windows: &shared.rx.receive_windows,
            transmit: &mut transmit.state,
            receive: &mut receive.state,
        },
    )?;
    seed_receive_window(
        transition,
        &shared.rx.active_session,
        &shared.rx.receive_windows,
        initial,
    )?;
    Ok(generation)
}

pub(crate) fn reserve_outbound_request_seq<'capability>(
    shared: &'capability IcmpSequenceArenaOwnerV1,
    capability: &'capability mut WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Result<OutboundRequestSequence<'capability>, RekeyRequired> {
    install_outbound_request_session(shared, session_id)?;
    StableProtocolReservationV1::acquire_protocol(
        claim_prepared_outbound_session(capability, session_id)
            .map_err(|_| RekeyRequired::for_authority(shared.tx.authority_id, session_id))?,
    )
    .map_err(|error| match error {
        Rekey(error) => error,
        CompletionCapacity(_) => RekeyRequired::for_authority(shared.tx.authority_id, session_id),
    })
}

pub(crate) fn reserve_and_publish_outbound_request_seq(
    shared: &IcmpSequenceArenaOwnerV1,
    capability: &mut WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Result<u16, RekeyRequired> {
    let reservation = reserve_outbound_request_seq(shared, capability, session_id)?;
    let sequence = reservation.sequence();
    publish_outbound_request_seq(&reservation);
    // A reply fixture must exercise the actual completion core's successful
    // terminal. Advancing a watermark and cancelling would authorize a reply
    // for a request that was never sent.
    reservation
        .arm_data_evidence()?
        .complete_success_for_test()?;
    Ok(sequence)
}

#[cfg(any(loom, miri))]
pub(crate) fn allocator_exhaustion_in_for_loom(
    shared: &IcmpSequenceArenaOwnerV1,
    capability: &mut WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> RekeyRequired {
    install_outbound_request_session(shared, session_id)
        .expect("modeled session installs through the production allocator");
    let prepared = claim_prepared_outbound_session(capability, session_id)
        .expect("modeled session is prepared before generation invalidation");
    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let mut rx = IcmpSequenceRxLifecycleV1::new();
    reset_sequence_state(shared, &mut tx, &mut rx).expect("modeled generation reset remains valid");
    StableProtocolReservationV1::acquire_protocol(prepared)
        .expect_err("stale prepared generation returns genuine allocator exhaustion")
        .into_rekey_for_test()
}

#[cfg(loom)]
pub(crate) fn allocator_exhaustion_pair_for_loom(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
) -> (
    (WorkerIcmpSequenceCapabilityV1, RekeyRequired),
    (WorkerIcmpSequenceCapabilityV1, RekeyRequired),
) {
    let first_cache = shared.worker_capability();
    let second_cache = shared.worker_capability();
    install_outbound_request_session(shared, session_id)
        .expect("install first modeled active-session capability");
    install_outbound_request_session(shared, session_id)
        .expect("install second modeled active-session capability");
    let first_prepared = claim_prepared_outbound_session(&first_cache, session_id)
        .expect("prepare first modeled exhaustion owner");
    let second_prepared = claim_prepared_outbound_session(&second_cache, session_id)
        .expect("prepare second modeled exhaustion owner");
    let mut tx = IcmpSequenceTxLifecycleV1::new();
    let mut rx = IcmpSequenceRxLifecycleV1::new();
    reset_sequence_state(shared, &mut tx, &mut rx).expect("advance modeled sequence generation");
    let first_exhaustion = StableProtocolReservationV1::acquire_protocol(first_prepared)
        .expect_err("first stale prepared session yields allocator exhaustion")
        .into_rekey_for_test();
    let second_exhaustion = StableProtocolReservationV1::acquire_protocol(second_prepared)
        .expect_err("second stale prepared session yields allocator exhaustion")
        .into_rekey_for_test();
    (
        (first_cache, first_exhaustion),
        (second_cache, second_exhaustion),
    )
}

#[cfg(any(loom, miri))]
trait TxSequenceReservationErrorTestExtV1 {
    fn into_rekey_for_test(self) -> RekeyRequired;
}

#[cfg(any(loom, miri))]
impl TxSequenceReservationErrorTestExtV1 for super::TxSequenceReservationErrorV1 {
    fn into_rekey_for_test(self) -> RekeyRequired {
        match self {
            Rekey(error) => error,
            CompletionCapacity(error) => {
                panic!("stale modeled session was misclassified as capacity miss: {error}")
            }
        }
    }
}

pub(crate) fn publish_outbound_request_through(
    shared: &IcmpSequenceArenaOwnerV1,
    session_id: SessionId,
    final_sequence: u16,
) {
    let mut capability = shared.worker_capability();
    loop {
        let sequence =
            reserve_and_publish_outbound_request_seq(shared, &mut capability, session_id)
                .expect("test sequence remains allocatable");
        assert!(
            sequence <= final_sequence,
            "test setup cannot move a session's sequence backward"
        );
        if sequence == final_sequence {
            capability.retire_control_plane();
            return;
        }
    }
}
