use crate::atomic_core::WakePublicationV1::Owner;
use crate::atomic_core::clear_wake_pending;
use crate::atomic_core::publish_wake_generation;
use crate::atomic_core::wake_drain_is_stable;
use crate::authority::AtomicProtocolId::WakeCoalescing;
use crate::authority::AuthorityAtomic;
use crate::authority::OperationId::SocketBind;
use crate::authority::OperationId::SocketConfigure;
use crate::authority::OperationId::SocketConnect;
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::OperationId::WakeSocketReceive;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::audited_operation;
use crate::authority::tags::WakeGeneration;
use crate::runtime_support::publish_process_fatal_static;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::AtomicU64;

/// A coalescing, process-local wake channel owned by the socket authority.
///
/// The pair is deliberately implemented here so lifecycle code never performs
/// raw socket association or receive syscalls outside `managed_socket`.
pub(crate) struct ManagedWakePair {
    sender: UdpSocket,
    pub(super) receiver: UdpSocket,
    pub(super) wake_state: AuthorityAtomic<WakeGeneration, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for ManagedWakePair {}

impl ManagedWakePair {
    pub(crate) fn new() -> io::Result<Self> {
        let receiver = {
            let operation = audited_operation(SocketBind);
            let result = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            operation.terminal_release();
            result?
        };
        {
            let operation = audited_operation(SocketConfigure);
            let result = receiver.set_nonblocking(true);
            operation.terminal_release();
            result?;
        }
        let sender = {
            let operation = audited_operation(SocketBind);
            let result = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            operation.terminal_release();
            result?
        };
        let receiver_address = {
            let operation = audited_operation(SocketLocalInspection);
            let result = receiver.local_addr();
            operation.terminal_release();
            result?
        };
        {
            let operation = audited_operation(SocketConnect);
            let result = sender.connect(receiver_address);
            operation.terminal_release();
            result?;
        }
        {
            let operation = audited_operation(SocketConfigure);
            let result = sender.set_nonblocking(true);
            operation.terminal_release();
            result?;
        }
        Ok(Self {
            sender,
            receiver,
            wake_state: AuthorityAtomic::new_u64(0, WakeCoalescing),
        })
    }

    pub(crate) const fn receiver(&self) -> &UdpSocket {
        &self.receiver
    }

    pub(crate) fn notify(&self) -> io::Result<()> {
        let publication = publish_wake_generation(&self.wake_state).map_err(|_| {
            publish_process_fatal_static("managed wake generation exhausted");
            io::Error::from(io::ErrorKind::Other)
        })?;
        let Owner(publication) = publication else {
            return Ok(());
        };
        publication.bind_socket(&self.sender).execute()
    }

    pub(crate) fn drain(&self) -> io::Result<()> {
        let mut byte = [0_u8; 1];
        loop {
            loop {
                match self.receive_wake(&mut byte) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            // The queue is empty while the old pending generation is still
            // visible. Clear it, then recheck the queue. A producer before the
            // clear was coalesced into the maintenance pass already in
            // progress; a producer after the clear must enqueue a new byte.
            let cleared = clear_wake_pending(&self.wake_state);
            match self.receive_wake(&mut byte) {
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if wake_drain_is_stable(&self.wake_state, cleared) {
                        return Ok(());
                    }
                    std::thread::yield_now();
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn receive_wake(&self, byte: &mut [u8; 1]) -> io::Result<usize> {
        let operation = audited_operation(WakeSocketReceive);
        let result = self.receiver.recv(byte);
        operation.terminal_release();
        result
    }
}
#[cfg(test)]
mod wake_unit_tests {
    use super::ManagedWakePair;
    use crate::allocation_test_support::count_allocations;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    #[test]
    #[doc = "pkthere-evidence|managed-wake-notify-no-allocation|HOTPATH-ALLOC-001|production-core|native|net::managed_socket::wake::wake_unit_tests::serving_wake_notification_allocates_nothing"]
    #[doc = "pkthere-allocation-supplement|managed-wake-notification-v1"]
    fn serving_wake_notification_allocates_nothing() {
        let wake = ManagedWakePair::new().expect("create wake pair");
        let (result, allocations) = count_allocations(|| wake.notify());
        result.expect("publish wake without allocation");
        assert_eq!(allocations, 0, "serving wake notification allocated");
        wake.drain().expect("drain wake notification");
    }

    #[test]
    fn repeated_notifications_coalesce_to_one_drained_generation() {
        let wake = ManagedWakePair::new().expect("create wake pair");
        for _ in 0..1_000 {
            wake.notify().expect("coalesce notification");
        }
        wake.drain().expect("drain coalesced notification");
        assert_eq!(wake.wake_state.load(Ordering::Acquire), 4_000);
        let mut byte = [0_u8; 1];
        assert_eq!(
            wake.receiver
                .recv(&mut byte)
                .expect_err("wake queue is empty")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn concurrent_notify_and_drain_repairs_pending_state() {
        let wake = Arc::new(ManagedWakePair::new().expect("create wake pair"));
        let producer = {
            let wake = Arc::clone(&wake);
            std::thread::spawn(move || {
                for _ in 0..10_000 {
                    wake.notify().expect("publish wake");
                    std::thread::yield_now();
                }
            })
        };
        for _ in 0..1_000 {
            wake.drain().expect("drain wake race");
            std::thread::yield_now();
        }
        producer.join().expect("join wake producer");
        wake.drain().expect("repair final pending state");
        assert_eq!(wake.wake_state.load(Ordering::Acquire), 40_000);
        let mut byte = [0_u8; 1];
        assert_eq!(
            wake.receiver
                .recv(&mut byte)
                .expect_err("wake queue is empty")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
