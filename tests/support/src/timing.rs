//! Canonical semantic deadlines for the native test harness.
//!
//! Fixtures own data only. Process, socket, observation, and forwarding
//! deadlines live here so tests cannot silently diverge by redeclaring the
//! same lifecycle timing in data modules.

#![doc = "pkthere-native-test-timing-owner-v1"]

use crate::release_contract::worker_mode_sync_pps;
use std::time::Duration;

pub const TEST_POLL_INTERVAL: Duration = Duration::from_millis(25);
pub const TEST_RETRY_INTERVAL: Duration = Duration::from_millis(50);
pub const HARNESS_EVENT_WAIT: Duration = Duration::from_secs(6);
pub const CHILD_TERMINATION_GRACE: Duration = Duration::from_millis(500);
pub const CHILD_FORCED_REAP_WAIT: Duration = Duration::from_secs(1);
pub const CAPTURE_DRAIN_WAIT: Duration = Duration::from_millis(500);
pub const CHILD_CLEANUP_WAIT: Duration = Duration::from_secs(2);
/// Bound for observing the terminal publication from one already-started
/// supervised role in focused production-core tests.
pub const SUPERVISED_ROLE_TERMINAL_PUBLICATION_WAIT: Duration = Duration::from_secs(1);

pub const CLI_OBSERVATION_WAIT: Duration = Duration::from_millis(500);
pub const CLI_COMPLETION_WAIT: Duration = Duration::from_secs(2);
/// Configuration inputs, not sleeps or permission to extend a harness deadline.
pub const SYNC_RESERVE_DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const SYNC_RESERVE_SHORT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);

pub const CLIENT_WAIT: Duration = Duration::from_secs(4);
/// A portable or certified cadence distributed across three C2U workers may
/// need a complete worker slot cycle after handshake publication before the
/// retained superseding payload is eligible to transmit.
pub const WORKER_PAIRS: usize = 3;
pub const MULTI_WORKER_SYNC_ROTATION: Duration = Duration::from_nanos(
    (WORKER_PAIRS as u64 * 1_000_000_000).div_ceil(worker_mode_sync_pps() as u64),
);
pub const MULTI_WORKER_ICMP_SYNC_CLIENT_WAIT: Duration = Duration::from_secs(10);
pub const MULTI_WORKER_PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);
/// The multihop reality case uses the one-second protocol profile below. Its
/// eight-second observation window covers both sequence-owning transmit pools
/// reaching their four-generation reserve without retransmitting the first
/// user datagram and changing byte evidence. Its 1,000-PPS cadence is semantic,
/// not Linux-musl timing certification.
pub const MULTIHOP_CLIENT_WAIT: Duration = Duration::from_secs(8);
/// The multihop certification keeps protocol replacement timing independent
/// from the longer process-idle deadline used to collect failure diagnostics.
/// One second plus the protocol-owned 250 ms successful-publication bound is
/// the shared ready-publication profile. Reserve sizing still consumes the
/// release contract's conservative per-owner ceiling independently of this
/// non-certifying test cadence.
pub const MULTIHOP_HANDSHAKE_TIMEOUT_SECS: u64 = 1;
/// The three-hop case requires a coherent locked topology snapshot after the
/// bounded ready-session publications on every node. Each publication keeps
/// its independent production acknowledgement deadline; this harness window
/// only bounds observation of the resulting all-new diagnostic snapshot.
pub const MULTIHOP_STATS_OBSERVATION_WAIT: Duration = Duration::from_secs(6);
pub const DRAIN_WAIT: Duration = Duration::from_millis(200);
pub const RETRY_RECEIVE_WAIT: Duration = Duration::from_millis(50);
pub const SOCKET_WITNESS_WAIT: Duration = Duration::from_secs(1);
pub const SOCKET_WITNESS_POLL: Duration = Duration::from_millis(50);
pub const SOCKET_REALITY_RECEIVE_WAIT: Duration = Duration::from_secs(1);
pub const SOCKET_DISCONNECT_OBSERVATION_WAIT: Duration = Duration::from_millis(25);

pub const ICMP_DGRAM_SESSION_QUIET_WAIT: Duration = Duration::from_millis(200);
pub const RAW_ICMP_LOCK_WAIT: Duration = Duration::from_secs(30);
pub const STATS_OBSERVATION_WAIT: Duration = Duration::from_secs(2);
pub const IDLE_TIMEOUT_GRACE: Duration = Duration::from_secs(1);

pub const STRESS_TEST_DURATION: Duration = Duration::from_secs(20);
/// Absolute safety deadline for the single-flow native ICMP authority owner.
/// The owner retains the ordinary stress-duration pressure floor, then stops
/// as soon as live stats prove a complete typed sequence-space handoff.
pub const ICMP_AUTHORITY_STRESS_ABSOLUTE_DEADLINE: Duration = Duration::from_secs(60);
pub const DISTRIBUTED_STRESS_DURATION: Duration = Duration::from_secs(10);
pub const DISTRIBUTED_ICMP_ROLLOVER_DURATION: Duration = Duration::from_secs(360);
pub const DISTRIBUTED_ICMP_SEND_PAUSE: Duration = Duration::from_millis(1);
pub const DISTRIBUTED_STRESS_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DISTRIBUTED_ICMP_LOSSY_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// Production handshake timeout selected by the lossy reserve stress profile.
/// Keeping it with the canonical harness timing owner prevents the stress case
/// from inventing an independent lifecycle deadline.
pub const DISTRIBUTED_ICMP_LOSSY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);
pub const STRESS_FORWARDER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
pub const STRESS_DRAIN_WAIT: Duration = Duration::from_secs(1);
pub const STRESS_SEND_PAUSE: Duration = Duration::from_micros(50);
/// Loss-tolerant pressure interval used after cumulative datagram loss fills
/// the stress harness's nominal in-flight window. The finite cadence is fast
/// enough to cross the complete ICMP sequence space during the bounded stress
/// interval; explicit supervised termination, rather than an idle-timeout
/// inference, owns shutdown after the load phase.
pub const STRESS_STALL_KEEPALIVE_INTERVAL: Duration = Duration::from_micros(200);
pub const STRESS_STALL_POLL_INTERVAL: Duration = Duration::from_millis(5);

pub const DEFAULT_TEST_IDLE_TIMEOUT: Duration = Duration::from_secs(3);
pub const QUICK_STATS_TIMEOUT_SECS: u64 = 1;
/// Cadence traffic must not renew user activity. This focused watchdog case
/// uses a short production idle deadline while the harness retains a separate
/// observation grace for process exit and final stats.
pub const ICMP_CADENCE_IDLE_TIMEOUT_SECS: u64 = 8;
pub const REALITY_RELOCK_TIMEOUT_SECS: u64 = 2;
/// Multihop forwarding is not a watchdog test. Its production idle deadline
/// must outlive the bounded client exchange and the three sequential node
/// evidence observations, otherwise the final observer can race an entirely
/// legitimate topology retirement after all payloads were forwarded.
pub const MULTIHOP_NODE_TIMEOUT_SECS: u64 = MULTIHOP_CLIENT_WAIT.as_secs()
    + MULTIHOP_STATS_OBSERVATION_WAIT.as_secs().saturating_mul(3)
    + IDLE_TIMEOUT_GRACE.as_secs();
pub const WRONG_SOURCE_TEST_TIMEOUT_SECS: u64 = MULTIHOP_NODE_TIMEOUT_SECS + 5;
/// The child idle deadline must outlive both one socket observation window and
/// the structured-stats evidence window. Otherwise the harness can race the
/// production watchdog and mistake an intentional idle exit for a forwarding
/// or handshake failure.
pub const MULTI_WORKER_TIMEOUT_SECS: u64 =
    CLIENT_WAIT.as_secs() + HARNESS_EVENT_WAIT.as_secs() + IDLE_TIMEOUT_GRACE.as_secs();
pub const LIFECYCLE_NODE_TIMEOUT_SECS: u64 = 3;
pub const LIFECYCLE_HANDSHAKE_TIMEOUT_SECS: u64 = 1;
pub const LIFECYCLE_DEFERRED_HANDSHAKE_TIMEOUT_SECS: u64 = 3;
