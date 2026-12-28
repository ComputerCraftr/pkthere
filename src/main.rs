#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::undocumented_unsafe_blocks,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
#![deny(unused_must_use)]

use crate::authority::validate_catalog;
use crate::deferred_observability::DiagnosticCodeV1;
use crate::deferred_observability::DiagnosticCodeV1::StartupIcmpUpstreamMode;
use crate::deferred_observability::DiagnosticCodeV1::StartupListenerMode;
use crate::deferred_observability::DiagnosticCodeV1::StartupListening;
use crate::deferred_observability::DiagnosticCodeV1::StartupRuntimeConfig;
use crate::deferred_observability::DiagnosticCodeV1::StartupSingleWorker;
use crate::deferred_observability::DiagnosticCodeV1::StartupSocketModes;
use crate::deferred_observability::DiagnosticCodeV1::StartupSyncPace;
use crate::deferred_observability::DiagnosticCodeV1::StartupUdpUpstream;
use crate::deferred_observability::DiagnosticCodeV1::StartupWorkerFlowMode;
use crate::deferred_observability::DiagnosticCodeV1::StartupWorkerSocketPolicy;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Info;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::SupervisorDiagnosticsV1;
use crate::net::sock_mgr::SocketStateSnapshot;
#[cfg(not(panic = "unwind"))]
compile_error!("pkthere production supervision requires panic=unwind");

macro_rules! format {
    ($($arguments:tt)*) => {{
        let formatting_scope = crate::authority::AuditedOperationScope::enter(
            crate::authority::OperationId::Formatting,
        )
        .unwrap_or_else(|error| {
            crate::runtime_support::fatal_invariant_or_shutdown(::std::format_args!(
                "formatting crossed an incompatible synchronization authority at {}:{}: {error}",
                file!(),
                line!(),
            ))
        });
        let value = ::std::format!($($arguments)*);
        formatting_scope.terminal_release();
        value
    }};
}

macro_rules! audited_json {
    ($($arguments:tt)*) => {{
        let json_scope = crate::authority::AuditedOperationScope::enter(
            crate::authority::OperationId::JsonSerialization,
        )
        .unwrap_or_else(|error| {
            crate::runtime_support::fatal_invariant_or_shutdown(::std::format_args!(
                "JSON serialization crossed an incompatible synchronization authority at {}:{}: {error}",
                file!(),
                line!(),
            ))
        });
        let value = ::serde_json::json!($($arguments)*);
        json_scope.terminal_release();
        value
    }};
}

mod api_v1;
mod app_runtime;
mod atomic_core;
mod authority;
mod control_plane;
mod deferred_observability;
mod diagnostics;
mod flow_claim;
mod flow_key;
pub(crate) use net::flow_state;
mod net;
mod runtime_support;
#[macro_use]
mod runtime_domains;
mod stats;
#[cfg(test)]
mod test_timing {
    //! Canonical timing values for crate-local production-core fixtures.
    #![doc = "pkthere-crate-test-timing-owner-v1"]

    use std::time::Duration;

    pub(crate) const ACTIVE_SESSION_FIXTURE_LIFETIME: Duration = Duration::from_secs(3_600);
    pub(crate) const TOPOLOGY_RESERVATION_WAIT: Duration = Duration::from_secs(1);
    pub(crate) const EXPIRED_DEADLINE_DELTA: Duration = Duration::from_nanos(1);
    pub(crate) const MANAGED_SOCKET_READINESS_WAIT: Duration = Duration::from_millis(50);
    pub(crate) const STATS_WAKE_DELIVERY_WAIT: Duration = Duration::from_secs(2);
    pub(crate) const EXACT_DATAGRAM_DELIVERY_WAIT: Duration = Duration::from_secs(2);
    pub(crate) const RUNTIME_READINESS_WAIT: Duration = Duration::from_secs(1);
    pub(crate) const SOCKET_IO_TEST_WAIT: Duration = Duration::from_secs(1);
    pub(crate) const TEST_THREAD_COMPLETION_WAIT: Duration = Duration::from_secs(5);
    pub(crate) const CHILD_PROCESS_COMPLETION_WAIT: Duration = Duration::from_secs(8);
    pub(crate) const CHILD_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(10);
    pub(crate) const BLOCKED_OPERATION_OBSERVATION_WAIT: Duration = Duration::from_millis(100);
    pub(crate) const CONDITION_TIMEOUT_PROBE: Duration = Duration::from_millis(1);
    pub(crate) const SHORT_CONTENTION_WAIT: Duration = Duration::from_millis(10);
    pub(crate) const NO_PROGRESS_OBSERVATION_WAIT: Duration = Duration::from_millis(20);
    pub(crate) const CANCELLATION_COMPLETION_BOUND: Duration = Duration::from_millis(200);
    pub(crate) const CONTROL_WAKE_PUBLICATION_DELAY: Duration = Duration::from_millis(20);
    pub(crate) const CONTROL_WAKE_DELIVERY_BOUND: Duration = Duration::from_millis(500);
    pub(crate) const SHUTDOWN_WAKE_COMPLETION_BOUND: Duration = Duration::from_millis(250);
    #[cfg(not(loom))]
    pub(crate) const PIPELINE_READINESS_WAIT: Duration = Duration::from_secs(5);
    #[cfg(not(loom))]
    pub(crate) const PIPELINE_BARRIER_WAIT_SLICE: Duration = Duration::from_millis(2);
    pub(crate) const REALTIME_SLOT_EXPIRY_WAIT: Duration = Duration::from_millis(2);
    #[cfg(not(loom))]
    pub(crate) const PIPELINE_SUITE_WAIT: Duration = Duration::from_secs(10);
}
#[cfg(windows)]
mod windows_restricted_runtime;
use net::packet_transaction as worker_support;

#[cfg(unix)]
use runtime_domains::privilege;
use runtime_domains::{cli, endpoint, logging, shutdown_publication};

#[cfg(any(test, feature = "authority-audit"))]
mod allocation_test_support;
#[cfg(test)]
mod allocation_test_support_tests;

use cli::{RuntimeConfig, SupportedProtocol, WorkerFlowMode, parse_args, realize_config};
use flow_claim::FlowClaimTableV1;
use flow_state::FlowRuntimeStateV1;
use net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use net::sock_mgr::{
    ResolvedUpstreamSocketPlanV1, SharedUpstreamIdentity, SocketManager, SocketManagerInit,
};
use net::socket::make_socket;
use stats::Stats;
use worker_support::{ClientWorkerContext, run_client_to_upstream_thread};
use worker_support::{
    IcmpRealtimeScheduleBootstrapV1, UpstreamWorkerContext, run_upstream_to_client_thread,
};

use std::io;
use std::time::Instant;

use pkthere_socket_policy::v1::{ListenerWorkerDistribution, listener_worker_socket_policy};

fn print_startup(
    cfg: &RuntimeConfig,
    snapshot: SocketStateSnapshot,
    diagnostics: &mut SupervisorDiagnosticsV1,
) -> io::Result<()> {
    let mut listening = DiagnosticRecordV1::worker(
        Info,
        StartupListening,
        usize::MAX,
        DiagnosticDirectionV1::None,
    );
    listening.source = Some(snapshot.listen_local_filter.to_socket_addr());
    listening.destination = Some(snapshot.upstream_remote_filter.to_socket_addr());
    listening.values[0] = u64::from(snapshot.client_proto == SupportedProtocol::ICMP);
    listening.values[1] = u64::from(snapshot.upstream_proto == SupportedProtocol::ICMP);
    diagnostics.try_publish(listening).discard_observational();
    let mut runtime_config = startup_record(StartupRuntimeConfig);
    runtime_config.values[0] = cfg.timeout_secs;
    runtime_config.values[1] = match cfg.on_timeout {
        cli::TimeoutAction::Drop => 0,
        cli::TimeoutAction::Exit => 1,
    };
    runtime_config.values[2] = cfg.icmp_handshake_timeout_secs;
    runtime_config.values[3] = u64::try_from(cfg.icmp_ready_session_target).unwrap_or(u64::MAX);
    runtime_config.values[4] = u64::try_from(cfg.workers).unwrap_or(u64::MAX);
    runtime_config.values[5] = cfg.reresolve_secs;
    runtime_config.values[6] = u64::from(
        cfg.listen_proto == SupportedProtocol::ICMP
            || cfg.upstream_proto == SupportedProtocol::ICMP,
    );
    diagnostics
        .try_publish(runtime_config)
        .discard_observational();
    let worker_socket_policy = snapshot.listener_worker_socket_policy;
    let mut worker_policy = startup_record(StartupWorkerSocketPolicy);
    worker_policy.values[0] = match worker_socket_policy.distribution {
        ListenerWorkerDistribution::SingleSocket => 0,
        ListenerWorkerDistribution::SharedState => 1,
        ListenerWorkerDistribution::KernelFlowAffinity => 2,
        ListenerWorkerDistribution::UnsupportedSeparateState => 3,
    };
    worker_policy.values[1] = u64::from(worker_socket_policy.reuse_address);
    worker_policy.values[2] = u64::from(worker_socket_policy.reuse_port);
    diagnostics
        .try_publish(worker_policy)
        .discard_observational();
    match cfg.worker_flow_mode {
        WorkerFlowMode::SharedFlow => {
            let mut record = startup_record(StartupWorkerFlowMode);
            record.values[0] = 0;
            diagnostics.try_publish(record).discard_observational();
        }
        WorkerFlowMode::SingleFlow => {
            let mut record = startup_record(StartupWorkerFlowMode);
            record.values[0] = 1;
            diagnostics.try_publish(record).discard_observational();
            if cfg.workers == 1 {
                diagnostics
                    .try_publish(startup_record(StartupSingleWorker))
                    .discard_observational();
            }
        }
    }
    let mut listener_mode = startup_record(StartupListenerMode);
    listener_mode.values[0] = u64::from(cfg.listen_proto == SupportedProtocol::ICMP);
    listener_mode.values[1] = u64::from(cfg.listen_mode == cli::ListenMode::Dynamic);
    listener_mode.values[2] = u64::from(cfg.listen.id());
    let (request_kind, request_id) = reply_id_request_parts(cfg.listener_reply_id_request);
    listener_mode.values[3] = request_kind;
    listener_mode.values[4] = request_id;
    diagnostics
        .try_publish(listener_mode)
        .discard_observational();
    if cfg.upstream_proto == SupportedProtocol::UDP {
        let mut upstream = startup_record(StartupUdpUpstream);
        upstream.values[0] = u64::from(cfg.upstream.id());
        diagnostics.try_publish(upstream).discard_observational();
    }
    if cfg.upstream_proto == SupportedProtocol::ICMP {
        let dynamic_icmp_upstream = matches!(
            cfg.upstream_source_id_request,
            cli::IcmpReplyIdRequest::Default
        ) && matches!(
            cfg.upstream_reply_id_request,
            cli::IcmpReplyIdRequest::Default
        ) && snapshot.upstream_local_filter.id()
            == snapshot.upstream_remote_filter.id();
        let mut record = startup_record(StartupIcmpUpstreamMode);
        record.values[0] = u64::from(dynamic_icmp_upstream);
        record.values[1] = u64::from(snapshot.upstream_local_filter.id());
        record.values[2] = u64::from(snapshot.upstream_remote_filter.id());
        diagnostics.try_publish(record).discard_observational();
    }
    let listener_policy_allows_connected = snapshot
        .listen_policy
        .listener_lifecycle
        .is_some_and(pkthere_socket_policy::v1::ListenerLockLifecycle::connects_after_lock);
    let client_after_lock_connected = listener_policy_allows_connected;
    let client_mode_reason = socket_mode_reason_code(
        cfg.debug_behavior.client_unconnected,
        client_after_lock_connected,
        listener_policy_allows_connected,
    );
    let upstream_mode_reason = socket_mode_reason_code(
        cfg.debug_behavior.upstream_unconnected,
        snapshot.upstream_connected,
        snapshot.upstream_policy.reuse.starts_connected(),
    );
    let mut socket_modes = startup_record(StartupSocketModes);
    socket_modes.values[0] = u64::from(client_after_lock_connected);
    socket_modes.values[1] = client_mode_reason;
    socket_modes.values[2] = u64::from(snapshot.upstream_connected);
    socket_modes.values[3] = upstream_mode_reason;
    diagnostics
        .try_publish(socket_modes)
        .discard_observational();
    if cfg.icmp_sync_pps > 0 {
        let mut record = startup_record(StartupSyncPace);
        record.values[0] = u64::from(cfg.icmp_sync_pps);
        record.values[1] = cfg.icmp_ready_publication_gap_max_ms;
        record.values[2] = u64::try_from(cfg.icmp_ready_session_target).unwrap_or(u64::MAX);
        diagnostics.try_publish(record).discard_observational();
    }
    Ok(())
}

fn startup_record(code: DiagnosticCodeV1) -> DiagnosticRecordV1 {
    DiagnosticRecordV1::worker(Info, code, usize::MAX, DiagnosticDirectionV1::None)
}

const fn socket_mode_reason_code(
    debug_unconnected_requested: bool,
    connected: bool,
    policy_allows_connected: bool,
) -> u64 {
    if debug_unconnected_requested && !connected {
        0
    } else if !connected || (debug_unconnected_requested && policy_allows_connected) {
        1
    } else {
        2
    }
}

const fn reply_id_request_parts(request: cli::IcmpReplyIdRequest) -> (u64, u64) {
    match request {
        cli::IcmpReplyIdRequest::Default => (0, 0),
        cli::IcmpReplyIdRequest::Wildcard => (1, 0),
        cli::IcmpReplyIdRequest::Fixed(id) => (2, id as u64),
    }
}

fn main() -> io::Result<()> {
    #[cfg(windows)]
    windows_restricted_runtime::enter_restricted_runtime_v1()?;
    validate_catalog()
        .map_err(|error| io::Error::other(format!("authority catalog is invalid: {error}")))?;
    let started_at = Instant::now();
    let mut runtime = app_runtime::initialize()?;
    let threads = app_runtime::spawn_threads(&mut runtime, started_at)?;
    app_runtime::wait(runtime, threads, started_at)
}

#[cfg(test)]
mod tests {
    use super::socket_mode_reason_code;

    #[test]
    fn socket_mode_reason_reports_debug_only_when_debug_causes_unconnected_mode() {
        assert_eq!(socket_mode_reason_code(true, false, false), 0);
        assert_eq!(socket_mode_reason_code(true, true, true), 1);
        assert_eq!(socket_mode_reason_code(false, false, false), 1);
        assert_eq!(socket_mode_reason_code(false, true, true), 2);
    }
}
