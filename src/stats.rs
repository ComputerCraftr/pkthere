use crate::app_runtime::StatsWorkspaceDimensionV1;
use crate::atomic_core::ReceiveFrontierReservationV1;
use crate::atomic_core::ReceivedFrontierPacketV1;
pub(crate) use crate::atomic_core::StatsLatencyCompletionEvidenceV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::ordered_latency_workspace_bytes_v1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::StatsOutputProducerV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::icmp_sequence::{IcmpSequenceObservationV1, SequenceRejectionCounters};
use crate::net::sock_mgr::SocketObservationConsumerV1;
#[cfg(test)]
use crate::runtime_support::acknowledge_unavailable_target_input;
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::{RuntimeFailure, ShutdownControllerV1};
use std::io;
use std::mem::ManuallyDrop;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const EWMA_LN_BETA: f64 = -std::f64::consts::LN_2 / 200_000.0;
pub(crate) const STATS_FINAL_FLUSH_DEADLINE: Duration = Duration::from_millis(500);
pub(crate) const STATS_LATENCY_QUEUE_CAPACITY_V1: usize = publication::STATS_LATENCY_QUEUE_CAPACITY;

/// Exact backend-derived facts for one forwarded packet. The record remains
/// opaque outside the statistics authority domain so its direction and timing
/// cannot be split into caller-recombinable terminal inputs.
#[must_use = "forwarded packet statistics must complete their exact receive frontier"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ForwardedPacketStatsEvidenceV1 {
    c2u: bool,
    payload_len: u64,
    attempted_at: Instant,
    completed_at: Instant,
}

impl ForwardedPacketStatsEvidenceV1 {
    pub(crate) const fn from_backend_send(
        c2u: bool,
        payload_len: u64,
        attempted_at: Instant,
        completed_at: Instant,
    ) -> Self {
        Self {
            c2u,
            payload_len,
            attempted_at,
            completed_at,
        }
    }

    #[cfg(test)]
    pub(crate) const fn modeled(
        c2u: bool,
        payload_len: u64,
        attempted_at: Instant,
        completed_at: Instant,
    ) -> Self {
        Self::from_backend_send(c2u, payload_len, attempted_at, completed_at)
    }
}

mod rejection {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum PacketRejectionCategory {
        IpMissingHeader,
        IpInvalidVersion,
        IpTruncatedHeader,
        IpDeclaredLengthInvalid,
        IpCaptureTruncated,
        IpFragmented,
        IpReservedFlag,
        IpExtensionChain,
        IpRoutingUnsupported,
        IpJumbogramUnsupported,
        IpSourceMismatch,
        IpDestinationMismatch,
        UnrelatedIpProtocol,
        IcmpMalformed,
    }

    #[derive(Clone, Copy)]
    pub(super) enum ErrorCategory {
        Receive,
        UserSend,
        ControlSend,
        Admission,
        Topology,
        MalformedPacket,
        WrongPeer,
        WrongSource,
        HandshakeInvalid,
        Replay,
        IcmpAbuseBudget,
        StaleSession,
        StaleAuthority,
        InvariantFailure,
    }
}
use rejection::ErrorCategory;
pub(crate) use rejection::PacketRejectionCategory;
mod render;
#[cfg(all(test, not(miri)))]
pub(crate) use render::diagnostic_sessions_for_test;
#[cfg(all(test, not(miri)))]
mod render_tests {
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::stats::render::capture_diagnostic_flow;
    use crate::worker_support::test_support::{udp_socket, unused_manager};

    #[test]
    fn production_diagnostic_capture_releases_flow_before_manager_revalidation() {
        let upstream = udp_socket()
            .local_addr()
            .expect("upstream test address")
            .as_socket()
            .expect("upstream test IP address");
        let manager = unused_manager(upstream);
        let flow = FlowRuntimeStateV1::new();

        let observation = manager
            .try_snapshot_state()
            .expect("initial manager snapshot");
        let snapshot = capture_diagnostic_flow(&observation, &flow)
            .expect("capture diagnostics through the production transaction");
        assert!(!snapshot.locked);
    }
}

mod publication;
use publication::{EnabledStats, StatsRuntime};
pub(crate) use publication::{StatsAggregatorBootstrap, StatsRecorderBootstrapV1};
mod finality_core;
use finality_core::StatsPublicationV1;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod finality_core_loom;

mod aggregator;
use aggregator::StatsAggregator;
mod deadline;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod deadline_loom {
    use crate::stats::deadline::StatsDeadlineOwnerV1;
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-evidence|stats-independent-render-deadline|STATS-DEADLINE-INDEPENDENCE-001|production-core|loom|stats::deadline_loom::production_stats_deadline_skips_late_periods_without_cadence_input"]
    fn production_stats_deadline_skips_late_periods_without_cadence_input() {
        loom::model(|| {
            loom::thread::spawn(|| {
                let start = Instant::now();
                let mut owner = StatsDeadlineOwnerV1::new(start, Duration::from_secs(10))
                    .expect("stats deadline owner");
                assert!(
                    owner
                        .observe(start + Duration::from_secs(35))
                        .expect("late render")
                );
                assert_eq!(owner.next_deadline(), Ok(start + Duration::from_secs(40)));
            })
            .join()
            .expect("stats deadline actor");
        });
    }

    #[test]
    #[should_panic(expected = "weakened stats deadline replayed a missed render period")]
    #[doc = "pkthere-evidence|stats-independent-render-deadline-weakened|STATS-DEADLINE-INDEPENDENCE-001|negative-control|loom|stats::deadline_loom::weakened_stats_deadline_without_skip_replays_a_missed_render_period"]
    fn weakened_stats_deadline_without_skip_replays_a_missed_render_period() {
        loom::model(|| {
            let start = Instant::now();
            let owner = StatsDeadlineOwnerV1::new(start, Duration::from_secs(10))
                .expect("stats deadline owner");
            let late = start + Duration::from_secs(35);
            assert!(owner.weakened_observe_without_skip_for_model(late).unwrap());
            assert!(
                !owner.weakened_observe_without_skip_for_model(late).unwrap(),
                "weakened stats deadline replayed a missed render period"
            );
        });
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod ordered_frontier_loom;
mod ordered_latency;

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct Stats {
    runtime: StatsRuntime,
}

pub(crate) const fn workspace_bytes_v1(producer_count: usize, enabled: bool) -> usize {
    if !enabled {
        return std::mem::size_of::<Stats>();
    }
    let publication = deferred_spsc_workspace_bytes_v1::<
        StatsPublicationV1<Snapshot>,
        { publication::STATS_PUBLICATION_QUEUE_CAPACITY },
    >(true);
    let latency = ordered_latency_workspace_bytes_v1::<
        Instant,
        { publication::STATS_LATENCY_QUEUE_CAPACITY },
    >();
    std::mem::size_of::<Stats>()
        .saturating_add(publication::workspace_outer_bytes_v1(producer_count))
        .saturating_add(
            producer_count.saturating_mul(
                publication
                    .saturating_add(latency)
                    .saturating_add(std::mem::size_of::<StatsRecorder>())
                    .saturating_add(std::mem::size_of::<EnabledRecorder>()),
            ),
        )
        .saturating_add(ordered_latency::collector_workspace_bytes_v1(
            producer_count,
        ))
}

#[must_use = "statistics runtime and its unique producer/consumer bootstrap endpoints must be installed"]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct StatsBootstrapV1 {
    pub(crate) stats: Stats,
    pub(crate) recorders: StatsRecorderBootstrapV1,
    pub(crate) aggregator: Option<StatsAggregatorBootstrap>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct StatsRecorder {
    runtime: Option<ManuallyDrop<RecorderRuntime>>,
    armed: bool,
}

#[must_use = "a receive reservation must be canceled or completed by the receiving worker"]
#[doc = "pkthere-semantic-classification|packet-finality-owner"]
pub(crate) enum StatsReceiveReservationV1 {
    Disabled,
    Tracked(ReceiveFrontierReservationV1<Instant, { publication::STATS_LATENCY_QUEUE_CAPACITY }>),
}

#[must_use = "a received packet must be completed by send accounting or explicitly excluded"]
#[doc = "pkthere-semantic-classification|packet-finality-owner"]
pub(crate) enum StatsReceivedPacketV1 {
    Disabled { received_at: Instant },
    Tracked(ReceivedFrontierPacketV1<Instant, { publication::STATS_LATENCY_QUEUE_CAPACITY }>),
}

#[must_use = "bound received-stats exclusion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundStatsPacketExclusionV1<'recorder> {
    received: ManuallyDrop<Option<StatsReceivedPacketV1>>,
    recorder: &'recorder mut StatsRecorder,
    armed: bool,
}

#[must_use = "latency completion permit must mint its exact packet-bound evidence"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct StatsLatencyCompletionPermitV1 {
    private: (),
}

impl StatsLatencyCompletionPermitV1 {
    fn mint() -> Self {
        Self { private: () }
    }

    pub(crate) fn consume(self) {
        let Self { private } = self;
        let () = private;
    }
}

enum StatsPacketCompletionErrorV1 {
    ClockRegression,
    FrontierCorrupted,
}

impl StatsReceivedPacketV1 {
    pub(crate) const fn received_at(&self) -> Instant {
        match self {
            Self::Disabled { received_at } => *received_at,
            Self::Tracked(received) => received.received_at(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn for_test(received_at: Instant) -> Self {
        Self::Disabled { received_at }
    }

    pub(crate) fn bind_exclusion(
        self,
        recorder: &mut StatsRecorder,
    ) -> BoundStatsPacketExclusionV1<'_> {
        BoundStatsPacketExclusionV1 {
            received: ManuallyDrop::new(Some(self)),
            recorder,
            armed: true,
        }
    }
}

fn record_bound_stats_exclusion_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(stats_emergency_failure_code(34));
}

#[cfg(test)]
#[must_use]
pub(crate) struct TestStatsRuntimeV1 {
    stats: Stats,
    recorders: StatsRecorderBootstrapV1,
    aggregator: StatsAggregatorBootstrap,
}

#[cfg(test)]
impl std::ops::Deref for TestStatsRuntimeV1 {
    type Target = Stats;

    fn deref(&self) -> &Self::Target {
        &self.stats
    }
}

#[cfg(test)]
impl TestStatsRuntimeV1 {
    pub(crate) fn recorder(&mut self, producer_index: usize) -> StatsRecorder {
        self.stats
            .take_recorder(&mut self.recorders, producer_index)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("test stats recorder index must be configured")
            })
    }

    /// Closes every modeled endpoint before releasing the shared cores. Tests
    /// that exercise normal finality must not rely on the production
    /// abandonment Drops, which intentionally retain physical queue owners.
    pub(crate) fn terminal_release(self) {
        let Self {
            stats,
            recorders,
            aggregator,
        } = self;
        recorders.terminal_release_for_test();
        for consumer in aggregator.consumers {
            consumer.close();
        }
        for consumer in aggregator.latency_consumers {
            consumer.terminal_release();
        }
        stats.terminal_release();
    }

    fn load_snapshot(&mut self) -> Snapshot {
        let StatsRuntime::Enabled(shared) = &self.stats.runtime else {
            return Snapshot::default();
        };
        let mut snapshot = Snapshot::default();
        let mut last_sequences = vec![0; shared.producers.len()];
        tests::drain_for_test(
            shared,
            &mut self.aggregator.consumers,
            &mut snapshot,
            &mut last_sequences,
        );
        snapshot
    }

    /// Authority-free test projection from the real drained stats lanes.
    /// This cannot mint protocol evidence or feed a runtime decision.
    pub(crate) fn invariant_failures_for_test(&mut self) -> u64 {
        self.load_snapshot().admission.invariant_failures
    }

    fn final_flush_incomplete(&self) -> bool {
        self.stats.final_flush_incomplete()
    }
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(crate) struct StatsPrinterInputs {
    pub(crate) socket_observations: SocketObservationConsumerV1,
    pub(crate) control_wake: PendingControlWakeProducerV1,
    pub(crate) flow_states: Vec<Arc<FlowRuntimeStateV1>>,
    pub(crate) sequence_states: Vec<IcmpSequenceObservationV1>,
    pub(crate) start: Instant,
    pub(crate) every_secs: u64,
    pub(crate) shutdown: Arc<ShutdownControllerV1>,
    pub(crate) output: StatsOutputProducerV1,
}

impl StatsPrinterInputs {
    pub(crate) fn terminal_release(self) {
        let Self {
            socket_observations,
            control_wake,
            flow_states,
            sequence_states,
            start: _,
            every_secs: _,
            shutdown,
            output,
        } = self;
        socket_observations.terminal_release();
        control_wake.terminal_release();
        drop(flow_states);
        drop(sequence_states);
        drop(shutdown);
        output.terminal_release();
    }
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
enum RecorderRuntime {
    Disabled,
    Enabled(Box<EnabledRecorder>),
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
struct EnabledRecorder {
    producer: publication::ClaimedStatsProducerV1,
    local: RecorderState,
}

#[doc = "pkthere-semantic-classification|registered-authority-owner"]
struct RecorderState {
    active: Snapshot,
    unpublished: Option<(u64, Snapshot)>,
    events: u16,
    last_merge: Instant,
    pending_flush_marker: Option<StatsPublicationV1<Snapshot>>,
    sequence_exhausted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProducerSealResult {
    Sealed,
    DeadlineExceeded,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DirectionSnapshot {
    pkts: u64,
    bytes: u128,
    bytes_max: u64,
    errs: u64,
    lat_sum_ns: u128,
    lat_max_ns: u64,
    queue_sum_ns: u128,
    queue_max_ns: u64,
    service_sum_ns: u128,
    service_max_ns: u64,
    zero_resolution_samples: u64,
    drops_oversize: u64,
    receive_errors: u64,
    user_send_errors: u64,
    control_send_errors: u64,
    admission_drops: u64,
    topology_errors: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ControlSnapshot {
    handshake_invalid_control: u64,
    handshake_stale_ack: u64,
    spurious_readiness_events: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AdmissionSnapshot {
    malformed_packets: u64,
    wrong_peer_drops: u64,
    wrong_source_drops: u64,
    handshake_invalid_drops: u64,
    replay_drops: u64,
    icmp_abuse_budget_drops: u64,
    stale_session_drops: u64,
    stale_authority_drops: u64,
    invariant_failures: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NetworkRejectionSnapshot {
    ip_missing_header: u64,
    ip_invalid_version: u64,
    ip_truncated_header: u64,
    ip_declared_length_invalid: u64,
    ip_capture_truncated: u64,
    ip_fragmented: u64,
    ip_reserved_flag: u64,
    ip_extension_chain: u64,
    ip_routing_unsupported: u64,
    ip_jumbogram_unsupported: u64,
    ip_source_mismatch: u64,
    ip_destination_mismatch: u64,
    unrelated_ip_protocol: u64,
    icmp_malformed: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Snapshot {
    c2u: DirectionSnapshot,
    u2c: DirectionSnapshot,
    control: ControlSnapshot,
    admission: AdmissionSnapshot,
    network: NetworkRejectionSnapshot,
    latency_reservation_drops: u64,
    accounting_overflowed: bool,
}

impl DirectionSnapshot {
    fn merge(&mut self, other: Self, overflowed: &mut bool) {
        Stats::add_u64(&mut self.pkts, other.pkts, overflowed);
        Stats::add_u128(&mut self.bytes, other.bytes, overflowed);
        self.bytes_max = self.bytes_max.max(other.bytes_max);
        Stats::add_u64(&mut self.errs, other.errs, overflowed);
        Stats::add_u128(&mut self.lat_sum_ns, other.lat_sum_ns, overflowed);
        self.lat_max_ns = self.lat_max_ns.max(other.lat_max_ns);
        Stats::add_u128(&mut self.queue_sum_ns, other.queue_sum_ns, overflowed);
        self.queue_max_ns = self.queue_max_ns.max(other.queue_max_ns);
        Stats::add_u128(&mut self.service_sum_ns, other.service_sum_ns, overflowed);
        self.service_max_ns = self.service_max_ns.max(other.service_max_ns);
        Stats::add_u64(
            &mut self.zero_resolution_samples,
            other.zero_resolution_samples,
            overflowed,
        );
        Stats::add_u64(&mut self.drops_oversize, other.drops_oversize, overflowed);
        Stats::add_u64(&mut self.receive_errors, other.receive_errors, overflowed);
        Stats::add_u64(
            &mut self.user_send_errors,
            other.user_send_errors,
            overflowed,
        );
        Stats::add_u64(
            &mut self.control_send_errors,
            other.control_send_errors,
            overflowed,
        );
        Stats::add_u64(&mut self.admission_drops, other.admission_drops, overflowed);
        Stats::add_u64(&mut self.topology_errors, other.topology_errors, overflowed);
    }
}

impl ControlSnapshot {
    fn merge(&mut self, other: Self, overflowed: &mut bool) {
        Stats::add_u64(
            &mut self.handshake_invalid_control,
            other.handshake_invalid_control,
            overflowed,
        );
        Stats::add_u64(
            &mut self.handshake_stale_ack,
            other.handshake_stale_ack,
            overflowed,
        );
        Stats::add_u64(
            &mut self.spurious_readiness_events,
            other.spurious_readiness_events,
            overflowed,
        );
    }
}

impl AdmissionSnapshot {
    fn merge(&mut self, other: Self, overflowed: &mut bool) {
        macro_rules! merge_counter {
            ($field:ident) => {
                Stats::add_u64(&mut self.$field, other.$field, overflowed)
            };
        }
        merge_counter!(malformed_packets);
        merge_counter!(wrong_peer_drops);
        merge_counter!(wrong_source_drops);
        merge_counter!(handshake_invalid_drops);
        merge_counter!(replay_drops);
        merge_counter!(icmp_abuse_budget_drops);
        merge_counter!(stale_session_drops);
        merge_counter!(stale_authority_drops);
        merge_counter!(invariant_failures);
    }
}

impl NetworkRejectionSnapshot {
    fn merge(&mut self, other: Self, overflowed: &mut bool) {
        macro_rules! merge_counter {
            ($field:ident) => {
                Stats::add_u64(&mut self.$field, other.$field, overflowed)
            };
        }
        merge_counter!(ip_missing_header);
        merge_counter!(ip_invalid_version);
        merge_counter!(ip_truncated_header);
        merge_counter!(ip_declared_length_invalid);
        merge_counter!(ip_capture_truncated);
        merge_counter!(ip_fragmented);
        merge_counter!(ip_reserved_flag);
        merge_counter!(ip_extension_chain);
        merge_counter!(ip_routing_unsupported);
        merge_counter!(ip_jumbogram_unsupported);
        merge_counter!(ip_source_mismatch);
        merge_counter!(ip_destination_mismatch);
        merge_counter!(unrelated_ip_protocol);
        merge_counter!(icmp_malformed);
    }
}

impl Stats {
    pub(crate) fn terminal_release(self) {
        match self.runtime {
            StatsRuntime::Disabled => {}
            StatsRuntime::Enabled(shared) => match Arc::try_unwrap(shared) {
                Ok(enabled) => enabled.terminal_release(),
                Err(shared) => {
                    std::mem::forget(shared);
                    #[cfg(not(test))]
                    latch_emergency_failure_code(stats_emergency_failure_code(4));
                }
            },
        }
    }

    #[inline]
    const fn average_ns(sum: u128, packets: u64) -> u64 {
        match sum.checked_div(packets as u128) {
            Some(average) if average <= u64::MAX as u128 => average as u64,
            Some(_) => u64::MAX,
            None => 0,
        }
    }

    #[inline]
    fn add_u64(total: &mut u64, value: u64, overflowed: &mut bool) {
        match total.checked_add(value) {
            Some(sum) => *total = sum,
            None => {
                *total = u64::MAX;
                *overflowed = true;
            }
        }
    }

    #[inline]
    fn add_u128(total: &mut u128, value: u128, overflowed: &mut bool) {
        match total.checked_add(value) {
            Some(sum) => *total = sum,
            None => {
                *total = u128::MAX;
                *overflowed = true;
            }
        }
    }

    #[inline]
    const fn project_u128(value: u128) -> (u64, bool) {
        if value > u64::MAX as u128 {
            (u64::MAX, true)
        } else {
            (value as u64, false)
        }
    }

    #[cfg(test)]
    fn bootstrap_inner(producer_count: usize, enabled: bool) -> io::Result<StatsBootstrapV1> {
        if enabled {
            let publication::EnabledStatsBootstrapV1 {
                shared,
                recorders,
                aggregator,
            } = EnabledStats::bootstrap(producer_count)?;
            Ok(StatsBootstrapV1 {
                stats: Self {
                    runtime: StatsRuntime::Enabled(shared),
                },
                recorders,
                aggregator: Some(aggregator),
            })
        } else {
            Ok(StatsBootstrapV1 {
                stats: Self {
                    runtime: StatsRuntime::Disabled,
                },
                recorders: StatsRecorderBootstrapV1::disabled(),
                aggregator: None,
            })
        }
    }

    pub(crate) fn bootstrap_from_workspace(
        producer_count: StatsWorkspaceDimensionV1,
        enabled: bool,
    ) -> io::Result<StatsBootstrapV1> {
        if enabled {
            let publication::EnabledStatsBootstrapV1 {
                shared,
                recorders,
                aggregator,
            } = EnabledStats::bootstrap_from_workspace(producer_count)?;
            Ok(StatsBootstrapV1 {
                stats: Self {
                    runtime: StatsRuntime::Enabled(shared),
                },
                recorders,
                aggregator: Some(aggregator),
            })
        } else {
            Ok(StatsBootstrapV1 {
                stats: Self {
                    runtime: StatsRuntime::Disabled,
                },
                recorders: StatsRecorderBootstrapV1::disabled(),
                aggregator: None,
            })
        }
    }

    #[cfg(test)]
    pub(crate) fn bootstrap(producer_count: usize, enabled: bool) -> io::Result<StatsBootstrapV1> {
        Self::bootstrap_inner(producer_count, enabled)
    }

    #[cfg(test)]
    pub(crate) fn new(producer_count: usize, enabled: bool) -> io::Result<Self> {
        if enabled {
            return Err(io::Error::other(
                "enabled test statistics require explicit recorder bootstrap ownership",
            ));
        }
        Self::bootstrap(producer_count, false).map(|bootstrap| bootstrap.stats)
    }

    #[cfg(test)]
    pub(crate) fn with_worker_shards(worker_threads: usize) -> TestStatsRuntimeV1 {
        let StatsBootstrapV1 {
            stats,
            recorders,
            aggregator,
        } = Self::bootstrap(worker_threads, true).expect("create test stats runtime");
        TestStatsRuntimeV1 {
            stats,
            recorders,
            aggregator: aggregator.expect("enabled test stats aggregator"),
        }
    }

    pub(crate) fn take_recorder(
        &self,
        bootstrap: &mut StatsRecorderBootstrapV1,
        producer_index: usize,
    ) -> Result<StatsRecorder, RuntimeFailure> {
        let runtime = match &self.runtime {
            StatsRuntime::Disabled => RecorderRuntime::Disabled,
            StatsRuntime::Enabled(_) => {
                let producer = bootstrap.take(producer_index)?;
                RecorderRuntime::Enabled(Box::new(EnabledRecorder {
                    producer,
                    local: RecorderState {
                        active: Snapshot::default(),
                        unpublished: None,
                        events: 0,
                        last_merge: Instant::now(),
                        pending_flush_marker: None,
                        sequence_exhausted: false,
                    },
                }))
            }
        };
        Ok(StatsRecorder {
            runtime: Some(ManuallyDrop::new(runtime)),
            armed: true,
        })
    }

    #[cfg(test)]
    pub(crate) fn try_recorder(
        &self,
        producer_index: usize,
    ) -> Result<StatsRecorder, RuntimeFailure> {
        acknowledge_unavailable_target_input(producer_index);
        match &self.runtime {
            StatsRuntime::Disabled => Ok(StatsRecorder {
                runtime: Some(ManuallyDrop::new(RecorderRuntime::Disabled)),
                armed: true,
            }),
            StatsRuntime::Enabled(_) => Err(RuntimeFailure::fatal_static(
                "enabled stats recorder requires its unique startup endpoint",
            )),
        }
    }

    #[cfg(test)]
    fn final_flush_incomplete(&self) -> bool {
        match &self.runtime {
            StatsRuntime::Disabled => false,
            StatsRuntime::Enabled(shared) => shared
                .lifecycle
                .final_flush_incomplete
                .load(Ordering::Acquire),
        }
    }

    #[cfg(test)]
    pub(crate) const fn is_enabled(&self) -> bool {
        matches!(&self.runtime, StatsRuntime::Enabled(_))
    }

    fn merge_snapshot(acc: &mut Snapshot, snap: Snapshot) {
        acc.accounting_overflowed |= snap.accounting_overflowed;
        Self::add_u64(
            &mut acc.latency_reservation_drops,
            snap.latency_reservation_drops,
            &mut acc.accounting_overflowed,
        );
        acc.c2u.merge(snap.c2u, &mut acc.accounting_overflowed);
        acc.u2c.merge(snap.u2c, &mut acc.accounting_overflowed);
        acc.control
            .merge(snap.control, &mut acc.accounting_overflowed);
        acc.admission
            .merge(snap.admission, &mut acc.accounting_overflowed);
        acc.network
            .merge(snap.network, &mut acc.accounting_overflowed);
    }

    fn sequence_rejection_snapshot(
        states: &[IcmpSequenceObservationV1],
    ) -> (SequenceRejectionCounters, bool) {
        let mut unique = Vec::<u64>::new();
        let mut overflowed = false;
        let counters = states
            .iter()
            .filter_map(|state| {
                let identity = state.identity();
                if unique.contains(&identity) {
                    None
                } else {
                    unique.push(identity);
                    Some(state.rejection_counters())
                }
            })
            .fold(
                SequenceRejectionCounters::default(),
                |mut total, counters| {
                    Self::add_u64(&mut total.future, counters.future, &mut overflowed);
                    Self::add_u64(&mut total.stale, counters.stale, &mut overflowed);
                    Self::add_u64(&mut total.duplicate, counters.duplicate, &mut overflowed);
                    total
                },
            );
        (counters, overflowed)
    }

    pub fn run_stats_printer(
        self: &Arc<Self>,
        aggregator: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> Result<(), RuntimeFailure> {
        let StatsRuntime::Enabled(shared) = &self.runtime else {
            return StatsAggregator::reject_prepared(
                aggregator,
                inputs,
                RuntimeFailure::fatal_static(
                    "stats aggregator started while statistics are disabled",
                ),
            )
            .and_then(crate::stats::aggregator::PreparedStatsServingV1::execute);
        };
        StatsAggregator::prepare(shared, aggregator, inputs)?.execute()
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn panic_during_stats_printer_initialization_for_test(
        self: &Arc<Self>,
        aggregator: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> ! {
        let StatsRuntime::Enabled(shared) = &self.runtime else {
            let _retained = ManuallyDrop::new((aggregator, inputs));
            panic!("populated statistics initialization requires enabled statistics");
        };
        StatsAggregator::panic_during_initialization_for_test(shared, aggregator, inputs)
    }

    #[cfg(all(test, not(loom)))]
    pub(crate) fn panic_after_stats_printer_initialization_for_test(
        self: &Arc<Self>,
        aggregator: ManuallyDrop<StatsAggregatorBootstrap>,
        inputs: ManuallyDrop<StatsPrinterInputs>,
    ) -> ! {
        let StatsRuntime::Enabled(shared) = &self.runtime else {
            let _retained = ManuallyDrop::new((aggregator, inputs));
            panic!("populated statistics initialization requires enabled statistics");
        };
        let prepared = StatsAggregator::prepare(shared, aggregator, inputs)
            .unwrap_or_else(|error| panic!("populated statistics initialization failed: {error}"));
        let _retained = ManuallyDrop::new(prepared);
        panic!("injected panic after populated statistics initialization");
    }
}

mod accounting;
use accounting::{
    record_categorical_error_snapshot, record_drop_oversize_snapshot, record_handshake_snapshot,
    record_packet_rejection_snapshot, record_send_snapshot, record_spurious_readiness_snapshot,
};

mod recorder;

#[cfg(test)]
mod test_support {
    use super::StatsRecorder;
    use crate::net::session::PacketSendFinalityV1;
    use crate::stats::StatsReceivedPacketV1;
    use std::time::Instant;

    pub(super) fn send_add(
        recorder: &mut StatsRecorder,
        c2u: bool,
        bytes: u64,
        received: super::StatsReceivedPacketV1,
        attempted_at: Instant,
        completed_at: Instant,
    ) {
        received
            .bind_send_completion(
                recorder,
                PacketSendFinalityV1::modeled_forwarded(c2u, bytes, attempted_at, completed_at),
            )
            .terminalize();
    }

    pub(super) fn record_send_at(
        recorder: &mut StatsRecorder,
        c2u: bool,
        bytes: u64,
        received_at: Instant,
        attempted_at: Instant,
        completed_at: Instant,
    ) {
        send_add(
            recorder,
            c2u,
            bytes,
            StatsReceivedPacketV1::for_test(received_at),
            attempted_at,
            completed_at,
        );
    }
}

#[cfg(test)]
mod tests;
