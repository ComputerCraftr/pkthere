use super::{ManagedSocket, SocketIoLane};
use crate::atomic_core::epoch_gate_is_closed;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::socket_io_owner_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::io;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;

/// A lane-bound borrow minted only from the worker's uniquely owned physical
/// socket capability. The lifetime prevents callers from retaining a socket
/// descriptor after returning the publication resource to the control plane.
#[must_use]
pub(super) struct WorkerSocketIoBorrowV1<'owner> {
    lane: SocketIoLane,
    _owner: PhantomData<&'owner mut WorkerSocketIoOwnerV1>,
}

impl WorkerSocketIoBorrowV1<'_> {
    pub(crate) const fn lane(&self) -> SocketIoLane {
        self.lane
    }
}

/// Physical worker I/O ownership prepared before publication. All refcount
/// work happens on the control plane; activation is one consuming move.
#[must_use = "prepared socket I/O ownership must be activated or retired"]
pub(crate) struct PreparedWorkerSocketIoOwnerV1 {
    lane: SocketIoLane,
    socket: Option<ManuallyDrop<ManagedSocket>>,
    armed: bool,
}

impl PreparedWorkerSocketIoOwnerV1 {
    pub(crate) fn prepare(socket: &ManagedSocket, worker_id: usize) -> io::Result<Self> {
        Self::prepare_for_lane(socket, SocketIoLane::Worker(worker_id))
    }

    pub(crate) fn prepare_for_lane(socket: &ManagedSocket, lane: SocketIoLane) -> io::Result<Self> {
        let slot = socket
            .inner
            .io_lane(lane)
            .ok_or_else(|| io::Error::from(io::ErrorKind::Other))?;
        if epoch_gate_is_closed(
            socket
                .inner
                .io_gate
                .load(std::sync::atomic::Ordering::Acquire),
        ) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let owned_socket = socket.clone_for_socket_io_owner()?;
        if !slot.publication_owned.try_prepare() {
            owned_socket.terminal_release();
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        #[cfg(any(test, feature = "authority-audit"))]
        slot.descriptor_publications
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Self {
            lane,
            socket: Some(ManuallyDrop::new(owned_socket)),
            armed: true,
        })
    }

    pub(crate) fn activate(mut self) -> WorkerSocketIoOwnerV1 {
        let socket = self.socket.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "prepared worker socket I/O owner lost its physical resource",
            )
        });
        self.armed = false;
        WorkerSocketIoOwnerV1 {
            lane: self.lane,
            socket: Some(socket),
            armed: true,
        }
    }

    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        self.activate().into_retired_control_plane()
    }
}

impl Drop for PreparedWorkerSocketIoOwnerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-worker-io-owner-preparedworkersocketioowner-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(2));
        }
    }
}

/// Non-cloneable worker ownership of one published physical socket and lane.
/// Replacement returns this whole value through the publication ACK; there is
/// no serving-time refresh, registration, revocation, or refcount operation.
#[must_use = "worker socket I/O ownership must return to control-plane retirement"]
#[doc = "pkthere-semantic-classification|worker-socket-physical-owner"]
pub(crate) struct WorkerSocketIoOwnerV1 {
    lane: SocketIoLane,
    socket: Option<ManuallyDrop<ManagedSocket>>,
    armed: bool,
}

impl WorkerSocketIoOwnerV1 {
    pub(crate) const fn publication_lane(&self) -> SocketIoLane {
        self.lane
    }

    pub(super) const fn lane(&self) -> SocketIoLane {
        self.lane
    }

    fn same_socket(&self, socket: &ManagedSocket) -> bool {
        self.socket
            .as_ref()
            .is_some_and(|owned| owned.same_descriptor(socket))
    }

    #[doc = "pkthere-authority-operation|physical-send-lane-acquired"]
    pub(crate) fn acquire_send_lease(&mut self) -> io::Result<super::ManagedSendLeaseV1<'_>> {
        let lane = self.lane;
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::Other))?;
        socket.acquire_send_lease_from_owner(WorkerSocketIoBorrowV1 {
            lane,
            _owner: PhantomData,
        })
    }

    pub(crate) fn into_retired_control_plane(mut self) -> io::Result<()> {
        if !self
            .socket
            .as_ref()
            .is_some_and(|socket| socket.inner.io_lane(self.lane).is_some())
        {
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        let socket = self.socket.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "worker socket retirement lost its exact physical owner",
            )
        });
        let socket = ManuallyDrop::into_inner(socket);
        let slot = socket.inner.io_lane(self.lane).unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "validated worker socket retirement lost its exact lane",
            )
        });
        slot.publication_owned.retire_control_plane();
        self.armed = false;
        socket.terminal_release();
        Ok(())
    }

    pub(super) fn borrow_for<'owner>(
        &'owner mut self,
        socket: &ManagedSocket,
    ) -> io::Result<WorkerSocketIoBorrowV1<'owner>> {
        if !self.same_socket(socket) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(WorkerSocketIoBorrowV1 {
            lane: self.lane,
            _owner: PhantomData,
        })
    }
}

impl Drop for WorkerSocketIoOwnerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-worker-io-owner-workersocketioowner-drop|drop"]
    fn drop(&mut self) {
        #[cfg(not(test))]
        if self.armed && self.socket.is_some() {
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(1));
        }
    }
}
