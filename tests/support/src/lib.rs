#![deny(unused_must_use)]

pub mod app_bin;
pub mod authority_evidence;
pub mod cli;
pub mod fixtures {
    use crate::network::localhost_addr;
    use socket2::Domain;
    use std::net::IpAddr;

    pub const SINGLE_CLIENT_PAYLOAD_V4: &[u8] = b"hello-through-forwarder";
    pub const SINGLE_CLIENT_PAYLOAD_V6: &[u8] = b"hello-through-forwarder-v6";
    pub const LEGIT_PAYLOAD_1: &[u8] = b"legit-payload-1";
    pub const LEGIT_PAYLOAD_2: &[u8] = b"legit-payload-2";
    pub const WRONG_CLIENT_PEER_PAYLOAD: &[u8] = b"wrong-client-peer";
    pub const WRONG_UPSTREAM_PEER_PAYLOAD: &[u8] = b"wrong-upstream-peer";
    pub const RELOCK_PAYLOAD_A: &[u8] = b"first-client";
    pub const RELOCK_PAYLOAD_B: &[u8] = b"second-client";
    pub const FORWARD_ERROR_PAYLOAD_A: &[u8] = b"forward-error-client-a";
    pub const FORWARD_ERROR_PAYLOAD_B: &[u8] = b"forward-error-client-b";
    pub const ICMP_SYNC_PAYLOAD: &[u8] = b"x";
    pub const ICMP_CADENCE_PAYLOAD: &[u8] = b"sync-timeout-check";
    pub const ICMP_STRAY_PAYLOAD: &[u8] = b"stray-packet";
    pub const MULTIHOP_PAYLOAD: &[u8] = b"multihop-icmp-bridge";
    pub const INDEPENDENT_IDS_PAYLOAD: &[u8] = b"independent-icmp-ids";
    pub const MULTI_WORKER_SHARED_PAYLOAD: &[u8] = b"multi-worker-shared-flow";
    pub const MULTI_WORKER_FOLLOWUP_PAYLOAD: &[u8] = b"multi-worker-followup";
    pub const MULTI_WORKER_CANDIDATE_PREFIX: &[u8] = b"multi-worker-candidate-";
    pub const LIFECYCLE_ACCEPTED_PAYLOAD: &[u8] = b"hello";
    pub const LIFECYCLE_OVERSIZE_PAYLOAD: &[u8] = b"hello world this is long";
    pub const LIFECYCLE_PENDING_FOLLOWUP_PAYLOAD: &[u8] = b"world";
    pub const DEBUG_TRACE_LOGS: &[&str] = &["packets", "drops", "sockets", "packet-dump"];
    pub const WRONG_PEER_TARGET_PORT_ID: u16 = 4141;
    pub const WRONG_PEER_LEGIT_PORT_ID: u16 = 1111;
    pub const WRONG_PEER_STRAY_PORT_ID: u16 = 2222;

    pub fn localhost_ip(family: Domain) -> IpAddr {
        localhost_addr(family, 0).ip()
    }

    pub fn udp_loopback_arg(family: Domain, port: u16) -> String {
        format!("UDP:{}", localhost_addr(family, port))
    }
}
pub mod forwarder;
#[cfg(test)]
pub mod icmp_wildcard_cases;
pub mod lossy_icmp_peer;
pub mod managed_child;
pub mod matrix;
pub mod network;
pub mod packet_diagnostics;
pub mod raw_icmp;
pub mod release_contract {
    /// Release-only synchronized benchmark. Runtime protocol code consumes the
    /// user's requested cadence and has no machine-capability PPS authority.
    pub use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;

    /// Capability-owned worker tests exercise ownership semantics on every
    /// domain at the same rate as the measured release timing profile.
    pub const fn worker_mode_sync_pps() -> u32 {
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1
    }
}
pub mod runtime_asserts;
pub mod runtime_capability {
    /// Protocol candidates are attempted on every native execution domain.
    /// Availability is terminalized from the exact socket operation, never
    /// from an OS-name predicate.
    pub fn enabled_forward_protocols() -> &'static [&'static str] {
        &["UDP", "ICMP"]
    }

    /// This environment variable grants authority to attempt privileged RAW
    /// I/O; it is not evidence that the socket capability exists.
    pub fn raw_icmp_enabled() -> bool {
        std::env::var("PKTHERE_ALLOW_RAW_ICMP").is_ok_and(|value| value == "1")
    }

    pub fn raw_icmp_socket_io() -> bool {
        raw_icmp_enabled()
    }

    pub fn production_raw_icmp_forwarding() -> bool {
        raw_icmp_enabled()
    }
}
pub mod runtime_io;
pub mod socket_matrix;
pub mod socket_reality;
pub mod test_paths;
pub mod timing;
pub mod user_policy;
pub mod worker_flow;
