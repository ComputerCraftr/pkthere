use crate::allocation_test_support::count_allocations;
use crate::cli::SupportedProtocol;
use crate::net::packet_transaction::test_support::forwarding_handles;
use crate::net::packet_transaction::worker_state_publication::{
    SendBackendRetirementV1, SendTransportRetirementTransactionV1,
};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[must_use]
struct BackendOwnerV1(Arc<AtomicUsize>);

impl Drop for BackendOwnerV1 {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl SendBackendRetirementV1 for BackendOwnerV1 {
    fn retire_backend(self) -> io::Result<()> {
        Ok(())
    }
}

fn worker_bundle() -> WorkerSocketBundleV1 {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind retirement client")
        .local_addr()
        .expect("retirement client address");
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind retirement peer")
        .local_addr()
        .expect("retirement peer address");
    forwarding_handles(SupportedProtocol::UDP, client, peer)
}

#[test]
#[doc = "pkthere-allocation-evidence|send-transport-retirement-transaction-v1|drop"]
fn armed_send_transport_retirement_retains_exact_owners_without_allocation() {
    let drops = Arc::new(AtomicUsize::new(0));
    let transaction: SendTransportRetirementTransactionV1<BackendOwnerV1> =
        SendTransportRetirementTransactionV1::new(
            worker_bundle(),
            BackendOwnerV1(Arc::clone(&drops)),
            None,
        );

    let ((), allocations) = count_allocations(|| drop(transaction));
    assert_eq!(allocations, 0, "send-retirement Drop allocated");
    assert_eq!(
        drops.load(Ordering::Relaxed),
        0,
        "backend owner was dropped"
    );
}
