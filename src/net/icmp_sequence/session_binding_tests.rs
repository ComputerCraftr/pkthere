use crate::net::icmp_sequence::session_binding::send_completion::OwnedArmSendDispositionV1::Armed;

use super::{
    ArmedOutboundDataSequenceV1, SessionBindingLeaseV1, SessionRebindV1, TransmitSequenceWindow,
};
use crate::allocation_test_support::count_allocations;
use crate::authority::AuthorityId::ProtocolTransmit;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityScope;
use crate::flow_state::DeferredPeerControl;
use crate::net::framing_shim::SessionId;
use crate::net::framing_shim::{SessionActivated, SessionKey};
use crate::net::icmp_sequence::send_completion::ControlObservation;
use crate::net::icmp_sequence::{IcmpSequenceArenaOwnerV1, install_outbound_request_session};
use std::time::Instant;

fn installed_arena() -> IcmpSequenceArenaOwnerV1 {
    #[cfg(not(miri))]
    let arena = IcmpSequenceArenaOwnerV1::new_prepared(2, 1);
    #[cfg(miri)]
    let arena = IcmpSequenceArenaOwnerV1::new_bounded_for_miri();
    install_outbound_request_session(&arena, SessionId::for_tests()).unwrap();
    arena
}

fn armed_data_evidence(arena: &IcmpSequenceArenaOwnerV1) -> ArmedOutboundDataSequenceV1<'_> {
    let window = &arena.tx.transmit_windows[0];
    let reserved = window
        .completion_window
        .reserve_slot()
        .expect("reserve sequence");
    let sequence = reserved.sequence();
    let binding = window
        .completion_window
        .binding()
        .acquire()
        .expect("bind reservation setup");
    let Armed(completion) = reserved.arm().expect("arm data evidence") else {
        panic!("test completion core retired before arming");
    };
    ArmedOutboundDataSequenceV1 {
        sequence,
        arena: &arena.tx,
        window_index: 0,
        session: window,
        binding: Some(std::mem::ManuallyDrop::new(binding)),
        completion: Some(std::mem::ManuallyDrop::new(completion)),
        authority: Some(std::mem::ManuallyDrop::new(
            AuthorityScope::enter(AuthorityInstance {
                id: ProtocolTransmit,
                flow: window.authority_id,
                direction: 1,
                kind: 0,
                session: u64::from(sequence),
            })
            .expect("test protocol-transmit authority"),
        )),
    }
}

#[test]
fn armed_data_completion_physically_prevents_session_storage_rebind() {
    let arena = installed_arena();
    let window = &arena.tx.transmit_windows[0];
    let evidence = armed_data_evidence(&arena);

    assert_eq!(
        window.completion_window.binding().begin_rebind().err(),
        Some(super::session_binding::SessionBindingErrorV1::Busy),
        "the physical completion token must retain its session-binding lease",
    );
    evidence
        .complete_success_for_test()
        .expect("consume send completion");
    window
        .completion_window
        .binding()
        .begin_rebind()
        .expect("storage may be rebound only after completion consumption")
        .commit()
        .expect("publish rebound storage");
}

#[test]
#[should_panic(expected = "completed activation does not match its armed sequence")]
fn deferred_terminal_rejects_control_for_a_different_armed_sequence() {
    let arena = installed_arena();
    let armed = armed_data_evidence(&arena);
    let key = SessionKey::new(1, 1, SessionId::for_tests()).unwrap();
    let control = DeferredPeerControl::SessionActivated {
        control: SessionActivated::new(key, 1),
        observed_at: Instant::now(),
    };
    // Exact deliberately malformed private-core input. Production packet
    // binding derives the slot from the control; this negative verifies the
    // armed owner independently rejects a mismatched terminal payload.
    assert!(matches!(
        arena.tx.transmit_windows[0]
            .completion_window
            .bind_control(SessionId::for_tests(), 0, control)
            .unwrap()
            .execute()
            .unwrap(),
        ControlObservation::Deferred
    ));
    let _completed = armed.complete_success_with_control_for_test();
}

#[test]
#[doc = "pkthere-allocation-supplement|armed-data-normal-terminal-v1"]
#[doc = "pkthere-miri|Armed outbound data normal terminal releases the exact completion binding and protocol owners once|pkthere|--bin|pkthere|net::flow_state::icmp_sequence::session_binding::session_binding_tests::armed_data_normal_terminal_is_allocation_free_and_releases_exact_owners"]
fn armed_data_normal_terminal_is_allocation_free_and_releases_exact_owners() {
    let arena = installed_arena();
    let window = &arena.tx.transmit_windows[0];
    armed_data_evidence(&arena)
        .complete_success_for_test()
        .expect("warm normal terminal");
    let evidence = armed_data_evidence(&arena);

    let (terminal, allocations) = count_allocations(|| evidence.complete_success_for_test());
    assert_eq!(allocations, 0);
    assert!(terminal.expect("consume send completion").is_none());
    window
        .completion_window
        .binding()
        .begin_rebind()
        .expect("normal terminal must release the exact session reader")
        .commit()
        .expect("publish rebound storage");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-session-binding-sessionbindinglease-drop|drop"]
fn abandoned_session_binding_lease_allocates_nothing_and_blocks_rebind() {
    let window = TransmitSequenceWindow::new(SessionId::for_tests(), 0);
    let lease: SessionBindingLeaseV1<'_, _> = window
        .completion_window
        .binding()
        .acquire()
        .expect("claim session binding");
    let ((), allocations) = count_allocations(|| drop(lease));
    assert_eq!(allocations, 0);
    assert_eq!(
        window.completion_window.binding().begin_rebind().err(),
        Some(super::session_binding::SessionBindingErrorV1::Busy),
        "armed Drop must retain the exact generation reader"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-session-binding-sessionrebind-drop|drop"]
fn abandoned_session_rebind_allocates_nothing_and_retains_closed_generation() {
    let window = TransmitSequenceWindow::new(SessionId::for_tests(), 0);
    let rebind: SessionRebindV1<'_, _> = window
        .completion_window
        .binding()
        .begin_rebind()
        .expect("close session generation");
    let ((), allocations) = count_allocations(|| drop(rebind));
    assert_eq!(allocations, 0);
    assert_eq!(
        window.completion_window.binding().acquire().err(),
        Some(super::session_binding::SessionBindingErrorV1::Closed),
        "armed Drop must not reopen a partially rebound generation"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-icmp-sequence-armed-data-armedoutbounddatasequence-drop|drop"]
fn abandoned_armed_data_sequence_allocates_nothing_and_retains_physical_owners() {
    std::thread::spawn(|| {
        let arena = installed_arena();
        let window = &arena.tx.transmit_windows[0];
        let evidence: ArmedOutboundDataSequenceV1<'_> = armed_data_evidence(&arena);
        let ((), allocations) = count_allocations(|| drop(evidence));
        assert_eq!(allocations, 0);
        assert_eq!(
            window.completion_window.binding().begin_rebind().err(),
            Some(super::session_binding::SessionBindingErrorV1::Busy)
        );
        assert_eq!(
            window
                .completion_window
                .allocated()
                .expect("retained allocation"),
            1,
            "armed Drop must retain the occupied sequence generation"
        );
    })
    .join()
    .expect("join armed-data allocation actor");
}
