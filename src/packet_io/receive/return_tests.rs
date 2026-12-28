use crate::allocation_test_support::count_allocations;
use crate::net::packet_transaction::receive_return::{
    ReceiveBufferLocalReturnsV1, ReceiveBufferOwnerV1, ReceiveBufferPoolV1,
    receive_buffer_owner_abandonments_v1, reset_receive_buffer_owner_abandonments_v1,
};

#[test]
#[doc = "pkthere-miri|Receive-buffer physical-owner return without self-reference|pkthere|--bin|pkthere|net::packet_transaction::receive::return_tests::physical_owner_returns_without_owning_its_transport"]
fn physical_owner_returns_without_owning_its_transport() {
    let mut owner = ReceiveBufferOwnerV1::create();
    owner.begin_receive().expect("begin receive");
    let mut returns = ReceiveBufferLocalReturnsV1::new(1).expect("local return owner");
    returns.return_owner(owner, 1).expect("return owner");
    let mut buffers = ReceiveBufferPoolV1::new(1).expect("fixed receive pool");
    returns.drain_into(&mut buffers, 1).expect("drain owner");
    assert!(returns.is_empty());
    let owner = buffers.pop().expect("drained receive owner");
    assert!(owner.buffer().initialized_prefix(0).is_ok());
    owner.retire_terminal();
}

#[test]
fn terminal_payload_return_uses_the_local_owner_capacity() {
    let mut owner = ReceiveBufferOwnerV1::create();
    owner.begin_receive().expect("begin terminal receive");
    let mut returns = ReceiveBufferLocalReturnsV1::new(1).expect("single local return slot");

    returns
        .return_terminal_payload_owner(owner)
        .expect("terminal return uses configured local capacity");

    let mut buffers = ReceiveBufferPoolV1::new(1).expect("single destination slot");
    returns
        .drain_into(&mut buffers, 1)
        .expect("drain terminal return");
    buffers
        .pop()
        .expect("terminal owner returned exactly once")
        .retire_terminal();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-receive-return-receivebufferowner-drop|drop"]
fn armed_abandonment_has_no_transport_cycle_or_unsafe_cleanup() {
    reset_receive_buffer_owner_abandonments_v1();
    let mut owner = ReceiveBufferOwnerV1::create();
    owner.begin_receive().expect("begin receive");
    let (_, allocations) = count_allocations(|| drop(owner));
    assert_eq!(allocations, 0);
    assert_eq!(receive_buffer_owner_abandonments_v1(), 1);
}

#[test]
#[doc = "pkthere-allocation-supplement|explicit-receive-owner-retirement-v1"]
fn explicit_receive_owner_retirement_allocates_nothing() {
    let owner = ReceiveBufferOwnerV1::create();
    let (_, allocations) = count_allocations(|| owner.retire_terminal());
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|full-receive-return-pool-rejection-v1"]
fn full_return_pool_rejects_duplicate_owner_before_push_without_allocation() {
    let mut returns = ReceiveBufferLocalReturnsV1::new(1).expect("local return owner");
    let mut first = ReceiveBufferOwnerV1::create();
    first.begin_receive().expect("first receive owner");
    returns.return_owner(first, 1).expect("fill return pool");

    let mut duplicate = ReceiveBufferOwnerV1::create();
    duplicate.begin_receive().expect("duplicate receive owner");
    let (result, allocations) = count_allocations(|| returns.return_owner(duplicate, 1));
    assert!(result.is_err());
    assert_eq!(allocations, 0);

    let mut retired = ReceiveBufferPoolV1::new(1).expect("fixed retirement pool");
    returns
        .drain_into(&mut retired, 1)
        .expect("drain retained owner");
    retired.pop().expect("retained owner").retire_terminal();
}

#[test]
#[doc = "pkthere-allocation-supplement|fixed-receive-pool-paths-v1"]
fn fixed_pool_full_empty_and_return_paths_allocate_nothing() {
    let mut pool = ReceiveBufferPoolV1::new(1).expect("fixed pool");
    let first = ReceiveBufferOwnerV1::create();
    let second = ReceiveBufferOwnerV1::create();
    let ((first_result, second_result, popped), allocations) = count_allocations(|| {
        let first_result = pool.push_local(first);
        let second_result = pool.push_local(second);
        let popped = pool.pop();
        (first_result, second_result, popped)
    });
    assert!(first_result.is_ok());
    let rejected = second_result.expect_err("full fixed pool must reject owner");
    rejected.retire_terminal();
    popped.expect("filled owner must pop").retire_terminal();
    assert!(pool.pop().is_none());
    assert_eq!(allocations, 0);
}

#[test]
fn configured_capacity_larger_than_physical_pool_is_rejected() {
    assert!(ReceiveBufferPoolV1::new(super::RECEIVE_BUFFER_POOL_SIZE_V1 + 1).is_err());
    assert!(ReceiveBufferLocalReturnsV1::new(super::RECEIVE_BUFFER_POOL_SIZE_V1 + 1).is_err());
}
