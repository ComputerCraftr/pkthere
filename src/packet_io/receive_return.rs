//! Worker-local receive-buffer ownership and return finality.

use crate::app_runtime::ReceiveBufferDimensionV1;
#[cfg(test)]
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::net::managed_socket::ReceiveBuffer;
#[cfg(not(test))]
use crate::net::packet_transaction::receive_retirement::latch_receive_transport_failure_v1;
use crate::net::params::MAX_RECEIVE_CAPTURE;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::io;
use std::mem::ManuallyDrop;

pub(super) const RECEIVE_BUFFER_POOL_SIZE_V1: usize = 4;
type ReceiveBufferV1 = ReceiveBuffer<{ MAX_RECEIVE_CAPTURE }>;

#[cfg(test)]
std::thread_local! {
    static RECEIVE_BUFFER_OWNER_ABANDONMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static RECEIVE_BUFFER_OWNER_TERMINAL_RETIREMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn reset_receive_buffer_owner_abandonments_v1() {
    RECEIVE_BUFFER_OWNER_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn receive_buffer_owner_abandonments_v1() -> u64 {
    RECEIVE_BUFFER_OWNER_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn reset_receive_buffer_owner_terminal_retirements_v1() {
    RECEIVE_BUFFER_OWNER_TERMINAL_RETIREMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
pub(in crate::net::packet_transaction) fn receive_buffer_owner_terminal_retirements_v1() -> u64 {
    RECEIVE_BUFFER_OWNER_TERMINAL_RETIREMENTS_V1.with(std::cell::Cell::get)
}

fn record_receive_buffer_owner_abandonment_v1() {
    #[cfg(test)]
    RECEIVE_BUFFER_OWNER_ABANDONMENTS_V1.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_receive_transport_failure_v1(5);
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReceiveBufferOwnershipStateV1 {
    Local,
    InFlight,
}

/// Unique physical receive-buffer ownership. The owner never contains a
/// transport reference: returned buffers move through the worker-local return
/// owner below, so teardown cannot form a self-owning `Arc` cycle.
#[must_use = "receive-buffer ownership must be returned or retired exactly once"]
#[doc = "pkthere-semantic-classification|physical-receive-owner"]
pub(crate) struct ReceiveBufferOwnerV1 {
    buffer: ManuallyDrop<Box<ReceiveBufferV1>>,
    state: ReceiveBufferOwnershipStateV1,
}

impl ReceiveBufferOwnerV1 {
    pub(super) fn from_workspace(dimension: ReceiveBufferDimensionV1) -> Self {
        Self {
            buffer: ManuallyDrop::new(dimension.allocate()),
            state: ReceiveBufferOwnershipStateV1::Local,
        }
    }

    #[cfg(test)]
    pub(super) fn create() -> Self {
        let dimension = ReceiveWorkspaceDimensionV1::for_test(1)
            .into_buffers()
            .next()
            .expect("one fixture receive buffer dimension");
        Self::from_workspace(dimension)
    }

    #[cfg(test)]
    pub(crate) fn create_for_test() -> Self {
        Self::create()
    }

    pub(super) fn begin_receive(&mut self) -> io::Result<()> {
        if self.state != ReceiveBufferOwnershipStateV1::Local {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = ReceiveBufferOwnershipStateV1::InFlight;
        Ok(())
    }

    pub(super) fn return_local(&mut self) -> io::Result<()> {
        if self.state != ReceiveBufferOwnershipStateV1::InFlight {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.state = ReceiveBufferOwnershipStateV1::Local;
        Ok(())
    }

    /// Terminally retires storage when a fatal publication failure makes a
    /// normal worker-local pool return impossible.
    pub(crate) fn retire_terminal(mut self) {
        self.state = ReceiveBufferOwnershipStateV1::Local;
        let mut terminal = ManuallyDrop::new(self);
        // SAFETY: `terminal` suppresses `ReceiveBufferOwnerV1::drop`, and this
        // consuming terminal is the sole path that destroys the preallocated
        // physical buffer. Armed abandonment leaves this field retained.
        unsafe { ManuallyDrop::drop(&mut terminal.buffer) };
        #[cfg(test)]
        RECEIVE_BUFFER_OWNER_TERMINAL_RETIREMENTS_V1
            .with(|count| count.set(count.get().saturating_add(1)));
    }

    pub(crate) fn buffer(&self) -> &ReceiveBufferV1 {
        &self.buffer
    }

    pub(super) fn buffer_mut(&mut self) -> &mut ReceiveBufferV1 {
        &mut self.buffer
    }
}

impl Drop for ReceiveBufferOwnerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-return-receivebufferowner-drop|drop"]
    fn drop(&mut self) {
        record_receive_buffer_owner_abandonment_v1();
    }
}

#[cfg(all(test, not(loom)))]
pub(crate) mod prepared_owner_test_support {
    use super::{
        ReceiveBufferLocalReturnsV1, ReceiveBufferOwnerV1, ReceiveBufferPoolV1,
        receive_buffer_owner_abandonments_v1,
    };
    use crate::net::managed_socket::initialized_receive_buffer_for_owner_test;

    pub(crate) fn initialized_in_flight_owner(bytes: &[u8]) -> ReceiveBufferOwnerV1 {
        let mut owner = ReceiveBufferOwnerV1::create_for_test();
        owner.begin_receive().expect("physical receive owner");
        *owner.buffer_mut() = initialized_receive_buffer_for_owner_test(bytes);
        owner
    }

    pub(crate) fn reclaim_and_retire(mut returns: ReceiveBufferLocalReturnsV1) {
        let abandonment_before = receive_buffer_owner_abandonments_v1();
        let mut destination = ReceiveBufferPoolV1::new(1).expect("one receive-pool slot");
        returns
            .drain_into(&mut destination, 1)
            .expect("worker-local return reaches receive pool");
        assert!(returns.is_empty(), "worker-local return owner drains once");
        destination.retire_all();
        assert_eq!(
            receive_buffer_owner_abandonments_v1(),
            abandonment_before,
            "normal reclaim and retirement never enters armed abandonment"
        );
    }
}

/// Fixed-capacity physical-owner pool. Capacity is selected at construction,
/// but storage is embedded so packet-time return and drain paths cannot grow a
/// heap allocation.
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(super) struct ReceiveBufferPoolV1 {
    slots: [Option<ReceiveBufferOwnerV1>; RECEIVE_BUFFER_POOL_SIZE_V1],
    len: usize,
    capacity: usize,
}

impl ReceiveBufferPoolV1 {
    pub(super) fn new(capacity: usize) -> io::Result<Self> {
        if capacity > RECEIVE_BUFFER_POOL_SIZE_V1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            slots: std::array::from_fn(|_| None),
            len: 0,
            capacity,
        })
    }

    pub(super) fn push_local(
        &mut self,
        owner: ReceiveBufferOwnerV1,
    ) -> Result<(), ReceiveBufferOwnerV1> {
        if self.len >= self.capacity {
            return Err(owner);
        }
        let slot = self.slots.get_mut(self.len).unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "receive-buffer fixed pool index exceeded its storage",
            )
        });
        if slot.is_some() {
            fatal_invariant_or_shutdown_static("receive-buffer fixed pool slot was occupied");
        }
        *slot = Some(owner);
        self.len += 1;
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<ReceiveBufferOwnerV1> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.slots[self.len].take().or_else(|| {
            fatal_invariant_or_shutdown_static(
                "receive-buffer fixed pool occupied length had no owner",
            )
        })
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn retire_all(&mut self) {
        while let Some(owner) = self.pop() {
            owner.retire_terminal();
        }
    }
}

/// Preallocated, single-threaded return owner for packets retained beyond one
/// receive call. It is deliberately ordinary worker-local state: no atomic,
/// refcount, raw pointer, wake, or blocking synchronization is involved.
#[must_use = "worker-local returned buffers must be drained before worker retirement"]
pub(crate) struct ReceiveBufferLocalReturnsV1 {
    buffers: ReceiveBufferPoolV1,
}

impl ReceiveBufferLocalReturnsV1 {
    pub(crate) fn new(capacity: usize) -> io::Result<Self> {
        Ok(Self {
            buffers: ReceiveBufferPoolV1::new(capacity)?,
        })
    }

    pub(crate) fn return_owner(
        &mut self,
        mut owner: ReceiveBufferOwnerV1,
        capacity: usize,
    ) -> io::Result<()> {
        if capacity > self.buffers.capacity() || self.buffers.len() >= capacity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        owner.return_local()?;
        self.buffers
            .push_local(owner)
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }

    pub(crate) fn return_terminal_payload_owner(
        &mut self,
        owner: ReceiveBufferOwnerV1,
    ) -> io::Result<()> {
        let configured_capacity = self.buffers.capacity();
        self.return_owner(owner, configured_capacity)
    }

    pub(super) fn drain_into(
        &mut self,
        destination: &mut ReceiveBufferPoolV1,
        capacity: usize,
    ) -> io::Result<()> {
        if capacity > destination.capacity()
            || destination.len().saturating_add(self.buffers.len()) > capacity
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        while let Some(owner) = self.buffers.pop() {
            if destination.push_local(owner).is_err() {
                fatal_invariant_or_shutdown_static(
                    "prechecked receive-buffer fixed-pool drain failed",
                );
            }
        }
        Ok(())
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.buffers.is_empty()
    }
}
