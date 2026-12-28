use super::{
    DEFAULT_ICMP_SYNC_PPS, DEFAULT_MAX_PAYLOAD, DEFAULT_RERESOLVE_SECS,
    DEFAULT_STATS_INTERVAL_MINS, DEFAULT_TIMEOUT_SECS, DEFAULT_WORKERS, DebugBehavior, DebugLogs,
    IcmpReplyIdRequest, ListenMode, LogicalEndpoint, MAX_BUFFERED_DATAGRAM_FRESHNESS_MS,
    MAX_ICMP_HANDSHAKE_TIMEOUT_SECS, MAX_WORKER_PAIRS, ParsedEndpointTarget, RequestedConfig,
    ReresolveMode, RuntimeOptions, SupportedProtocol, TimeoutAction, WorkerFlowMode,
    id_request_from_u16, parse_endpoint_target, resolve_host_id,
};
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticLevelV1::Info;
use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
use crate::logging::terminate_startup;
use crate::logging::terminate_startup_with_usage;
use crate::net::params::{
    MAX_SAFE_ICMP_IPV4_PAYLOAD, MAX_SAFE_ICMP_IPV6_PAYLOAD, MAX_SAFE_UDP_IPV4_PAYLOAD,
    MAX_SAFE_UDP_IPV6_PAYLOAD,
};
use std::env;
use std::iter::Peekable;
use std::path::PathBuf;

macro_rules! fail_with_usage {
    ($($argument:tt)*) => {{
        print_usage_and_exit_with_error(format_args!($($argument)*))
    }};
}

#[derive(Default)]
struct EndpointArguments {
    listen: Option<ParsedEndpointTarget>,
    upstream: Option<ParsedEndpointTarget>,
    here_source_id: Option<u16>,
    here_reply_id: Option<u16>,
    there_source_id: Option<u16>,
    there_reply_id: Option<u16>,
}

#[derive(Default)]
struct RuntimeArguments {
    timeout_secs: Option<u64>,
    icmp_handshake_timeout_secs: Option<u64>,
    on_timeout: Option<TimeoutAction>,
    stats_interval_mins: Option<u32>,
    max_payload: Option<usize>,
    icmp_sync_pps: Option<u32>,
    buffered_datagram_freshness_ms: Option<u64>,
    icmp_ready_session_target: Option<usize>,
    workers: Option<usize>,
    worker_flow_mode: Option<WorkerFlowMode>,
    reresolve_secs: Option<u64>,
    reresolve_mode: Option<ReresolveMode>,
    debug_reresolve_address_file: Option<PathBuf>,
}

#[derive(Default)]
struct PrivilegeArguments {
    #[cfg(unix)]
    run_as_user: Option<String>,
    #[cfg(unix)]
    run_as_group: Option<String>,
}

#[derive(Default)]
struct DebugArguments {
    behavior: DebugBehavior,
    logs: DebugLogs,
}

#[derive(Default)]
struct ParsedArguments {
    endpoints: EndpointArguments,
    runtime: RuntimeArguments,
    privilege: PrivilegeArguments,
    debug: DebugArguments,
}

struct ResolvedEndpoints {
    listen_request: LogicalEndpoint,
    listen_proto: SupportedProtocol,
    listen_mode: ListenMode,
    listen_str: String,
    upstream_request: LogicalEndpoint,
    upstream_proto: SupportedProtocol,
    upstream_str: String,
}

pub(crate) fn parse_args() -> RequestedConfig {
    let mut parsed = ParsedArguments::default();
    let mut arguments = env::args().skip(1).peekable();
    while let Some(argument) = arguments.next() {
        if parsed.endpoints.parse(&argument, &mut arguments)
            || parsed.runtime.parse_primary(&argument, &mut arguments)
            || parsed
                .runtime
                .parse_worker_and_resolution(&argument, &mut arguments)
            || parsed.privilege.parse(&argument, &mut arguments)
            || parsed.debug.parse(&argument, &mut arguments)
        {
            continue;
        }
        match argument.as_str() {
            "-h" | "--help" => print_usage_and_exit(0),
            other => fail_with_usage!("unknown arg: {other}"),
        }
    }
    parsed.finish()
}

impl EndpointArguments {
    fn parse<I>(&mut self, argument: &str, values: &mut Peekable<I>) -> bool
    where
        I: Iterator<Item = String>,
    {
        let (slot, flag) = match argument {
            "--here" => (&mut self.listen, "--here"),
            "--there" => (&mut self.upstream, "--there"),
            _ => {
                let (slot, flag) = match argument {
                    "--here-source-id" => (&mut self.here_source_id, "--here-source-id"),
                    "--here-reply-id" => (&mut self.here_reply_id, "--here-reply-id"),
                    "--there-source-id" => (&mut self.there_source_id, "--there-source-id"),
                    "--there-reply-id" => (&mut self.there_reply_id, "--there-reply-id"),
                    _ => return false,
                };
                let value = next_value(values, flag);
                set_once(slot, parse_num(&value, flag), flag);
                return true;
            }
        };
        let value = next_value(values, flag);
        let endpoint = parse_endpoint_target(&value, flag)
            .unwrap_or_else(|message| fail_with_usage!("{message}"));
        set_once(slot, endpoint, flag);
        true
    }
}

impl RuntimeArguments {
    fn parse_primary<I>(&mut self, argument: &str, values: &mut Peekable<I>) -> bool
    where
        I: Iterator<Item = String>,
    {
        let flag = argument;
        match argument {
            "--timeout-secs" => set_once(
                &mut self.timeout_secs,
                parse_num(&next_value(values, flag), flag),
                flag,
            ),
            "--icmp-handshake-timeout-secs" => set_once(
                &mut self.icmp_handshake_timeout_secs,
                parse_num(&next_value(values, flag), flag),
                flag,
            ),
            "--on-timeout" => {
                let value = next_value(values, flag);
                let action = match value.as_str() {
                    "drop" => TimeoutAction::Drop,
                    "exit" => TimeoutAction::Exit,
                    _ => fail_with_usage!("--on-timeout must be drop|exit"),
                };
                set_once(&mut self.on_timeout, action, flag);
            }
            "--stats-interval-mins" => set_once(
                &mut self.stats_interval_mins,
                parse_num(&next_value(values, flag), flag),
                flag,
            ),
            "--max-payload" => {
                let value = parse_num(&next_value(values, flag), flag);
                if value > MAX_SAFE_UDP_IPV6_PAYLOAD {
                    fail_with_usage!(
                        "--max-payload must be <= {} (requested {})",
                        MAX_SAFE_UDP_IPV6_PAYLOAD,
                        value
                    );
                }
                set_once(&mut self.max_payload, value, flag);
            }
            "--icmp-sync-pps" => set_once(
                &mut self.icmp_sync_pps,
                parse_num(&next_value(values, flag), flag),
                flag,
            ),
            "--buffered-datagram-freshness-ms" => {
                let value = parse_num(&next_value(values, flag), flag);
                if !(1..=MAX_BUFFERED_DATAGRAM_FRESHNESS_MS).contains(&value) {
                    cli_error(&format!(
                        "--buffered-datagram-freshness-ms must be between 1 and {MAX_BUFFERED_DATAGRAM_FRESHNESS_MS}"
                    ));
                }
                set_once(&mut self.buffered_datagram_freshness_ms, value, flag);
            }
            "--icmp-session-pool-size" => {
                let value = parse_num(&next_value(values, flag), flag);
                if value == 0 {
                    fail_with_usage!("--icmp-session-pool-size must be positive");
                }
                set_once(&mut self.icmp_ready_session_target, value, flag);
            }
            _ => return false,
        }
        true
    }

    fn parse_worker_and_resolution<I>(&mut self, argument: &str, values: &mut Peekable<I>) -> bool
    where
        I: Iterator<Item = String>,
    {
        let flag = argument;
        match argument {
            "--workers" => {
                let value = parse_num(&next_value(values, flag), flag);
                if !(1..=MAX_WORKER_PAIRS).contains(&value) {
                    fail_with_usage!("--workers must be between 1 and {MAX_WORKER_PAIRS}");
                }
                set_once(&mut self.workers, value, flag);
            }
            "--worker-flow-mode" => {
                let value = next_value(values, flag);
                let mode = WorkerFlowMode::from_str(&value).unwrap_or_else(|| {
                    fail_with_usage!(
                        "--worker-flow-mode must be shared-flow|single-flow (got '{value}')"
                    )
                });
                set_once(&mut self.worker_flow_mode, mode, flag);
            }
            "--reresolve-secs" => set_once(
                &mut self.reresolve_secs,
                parse_num(&next_value(values, flag), flag),
                flag,
            ),
            "--reresolve-mode" => {
                let value = next_value(values, flag);
                let mode = ReresolveMode::from_str(&value).unwrap_or_else(|| {
                    fail_with_usage!(
                        "--reresolve-mode must be upstream|listen|both|none (got '{value}')"
                    )
                });
                set_once(&mut self.reresolve_mode, mode, flag);
            }
            "--debug-reresolve-address-file" => set_once(
                &mut self.debug_reresolve_address_file,
                PathBuf::from(next_value(values, flag)),
                flag,
            ),
            _ => return false,
        }
        true
    }
}

impl PrivilegeArguments {
    fn parse<I>(&mut self, argument: &str, values: &mut Peekable<I>) -> bool
    where
        I: Iterator<Item = String>,
    {
        #[cfg(unix)]
        match argument {
            "--user" => set_once(
                &mut self.run_as_user,
                next_value(values, "--user"),
                "--user",
            ),
            "--group" => set_once(
                &mut self.run_as_group,
                next_value(values, "--group"),
                "--group",
            ),
            _ => return false,
        }
        #[cfg(not(unix))]
        {
            drop((argument, values));
            false
        }
        #[cfg(unix)]
        true
    }
}

impl DebugArguments {
    fn parse<I>(&mut self, argument: &str, values: &mut Peekable<I>) -> bool
    where
        I: Iterator<Item = String>,
    {
        match argument {
            "--debug-client-unconnected" => self.behavior.client_unconnected = true,
            "--debug-upstream-unconnected" => self.behavior.upstream_unconnected = true,
            "--debug-icmp-kernel-echo-self-handshake" => {
                self.behavior.icmp_kernel_echo_self_handshake = true;
            }
            "--debug-force-raw-icmp-wildcard-upstream" => {
                self.behavior.force_raw_icmp_wildcard_upstream = true;
            }
            "--debug-fast-stats" => self.behavior.fast_stats = true,
            "--debug-log" => {
                let value = next_value(values, "--debug-log");
                match value.as_str() {
                    "drops" => self.logs.drops = true,
                    "handshake" => self.logs.handshake = true,
                    "sockets" => self.logs.sockets = true,
                    "packets" => self.logs.packets = true,
                    "packet-dump" => self.logs.packet_dump = true,
                    _ => {
                        fail_with_usage!(
                            "--debug-log expects exactly one of drops, handshake, sockets, packets, or packet-dump per flag occurrence (got '{value}')"
                        )
                    }
                }
            }
            _ => return false,
        }
        true
    }
}

impl ParsedArguments {
    fn finish(self) -> RequestedConfig {
        let endpoints = resolve_endpoints(&self.endpoints);
        validate_protocol_options(&self, &endpoints);
        let options = build_runtime_options(self.runtime, self.privilege, self.debug, &endpoints);
        let listener_source_id_request =
            listener_id_request(endpoints.listen_proto, self.endpoints.here_source_id);
        let listener_reply_id_request =
            listener_id_request(endpoints.listen_proto, self.endpoints.here_reply_id);
        let upstream_source_id_request = self
            .endpoints
            .there_source_id
            .map_or(IcmpReplyIdRequest::Default, id_request_from_u16);
        let upstream_reply_id_request =
            listener_id_request(endpoints.upstream_proto, self.endpoints.there_reply_id);
        RequestedConfig {
            listen_request: endpoints.listen_request,
            listener_source_id_request,
            listener_reply_id_request,
            listen_proto: endpoints.listen_proto,
            listen_mode: endpoints.listen_mode,
            listen_str: endpoints.listen_str,
            upstream_request: endpoints.upstream_request,
            upstream_source_id_request,
            upstream_reply_id_request,
            upstream_proto: endpoints.upstream_proto,
            upstream_str: endpoints.upstream_str,
            options,
        }
    }
}

fn resolve_endpoints(arguments: &EndpointArguments) -> ResolvedEndpoints {
    let listen = arguments.listen.as_ref().unwrap_or_else(|| {
        fail_with_usage!("missing required flag: --here UDP:<host>:<id>|ICMP:<host>:<id>")
    });
    let upstream = arguments.upstream.as_ref().unwrap_or_else(|| {
        fail_with_usage!("missing required flag: --there UDP:<host>:<id>|ICMP:<host>:<id>")
    });
    let (listen_str, listen_request) = resolve_host_id(&listen.host, listen.id, "--here");
    let (upstream_str, upstream_request) = resolve_host_id(&upstream.host, upstream.id, "--there");
    ResolvedEndpoints {
        listen_request,
        listen_proto: listen.proto,
        listen_mode: if listen.id == 0 {
            ListenMode::Dynamic
        } else {
            ListenMode::Fixed
        },
        listen_str,
        upstream_request,
        upstream_proto: upstream.proto,
        upstream_str,
    }
}

fn validate_protocol_options(arguments: &ParsedArguments, endpoints: &ResolvedEndpoints) {
    let ids = &arguments.endpoints;
    if endpoints.listen_proto == SupportedProtocol::UDP
        && (ids.here_source_id.is_some() || ids.here_reply_id.is_some())
    {
        cli_error(
            "UDP listeners use the --here UDP:<host>:<port> endpoint ID only; --here-source-id/--here-reply-id are ICMP-only",
        );
    }
    if endpoints.upstream_proto == SupportedProtocol::UDP && ids.there_reply_id.is_some() {
        cli_error("UDP upstreams do not support --there-reply-id");
    }
    if arguments.runtime.icmp_sync_pps.is_some()
        && endpoints.upstream_proto != SupportedProtocol::ICMP
    {
        cli_error("--icmp-sync-pps requires --there ICMP:<host>:<id>");
    }
    if arguments.runtime.icmp_ready_session_target.is_some()
        && endpoints.listen_proto != SupportedProtocol::ICMP
        && endpoints.upstream_proto != SupportedProtocol::ICMP
    {
        cli_error("--icmp-session-pool-size requires an ICMP listener or upstream");
    }
    if arguments.debug.behavior.icmp_kernel_echo_self_handshake
        && endpoints.upstream_proto != SupportedProtocol::ICMP
    {
        cli_error("--debug-icmp-kernel-echo-self-handshake requires --there ICMP:<host>:<id>");
    }
    let upstream_reply_id = ids
        .there_reply_id
        .map_or(IcmpReplyIdRequest::Default, id_request_from_u16);
    if arguments.debug.behavior.force_raw_icmp_wildcard_upstream
        && (endpoints.upstream_proto != SupportedProtocol::ICMP
            || endpoints.upstream_request.id() != 0
            || upstream_reply_id.requested_socket_id() != 0)
    {
        cli_error(
            "--debug-force-raw-icmp-wildcard-upstream requires wildcard --there ICMP:<host>:0",
        );
    }
    if endpoints.upstream_proto == SupportedProtocol::UDP && endpoints.upstream_request.id() == 0 {
        cli_error(
            "--there UDP:host:0 is invalid: UDP upstream requires a fixed remote destination port",
        );
    }
}

fn build_runtime_options(
    arguments: RuntimeArguments,
    privilege: PrivilegeArguments,
    debug: DebugArguments,
    endpoints: &ResolvedEndpoints,
) -> RuntimeOptions {
    #[cfg(not(unix))]
    let PrivilegeArguments {} = privilege;
    let timeout_secs = arguments.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
    let handshake_timeout = arguments
        .icmp_handshake_timeout_secs
        .unwrap_or(timeout_secs);
    if handshake_timeout > MAX_ICMP_HANDSHAKE_TIMEOUT_SECS {
        cli_error(&format!(
            "--icmp-handshake-timeout-secs must be <= {MAX_ICMP_HANDSHAKE_TIMEOUT_SECS}"
        ));
    }
    let max_payload = arguments.max_payload.unwrap_or(DEFAULT_MAX_PAYLOAD);
    let absolute_max = maximum_payload(endpoints);
    if max_payload > absolute_max {
        cli_error(&format!(
            "--max-payload {max_payload} exceeds the maximum supported by the selected protocols and address families ({absolute_max})"
        ));
    }
    let icmp_sync_pps = arguments.icmp_sync_pps.unwrap_or(DEFAULT_ICMP_SYNC_PPS);
    let has_icmp_transmit_owner = matches!(endpoints.listen_proto, SupportedProtocol::ICMP)
        || matches!(endpoints.upstream_proto, SupportedProtocol::ICMP);
    let ready_publication_gap_max = std::time::Duration::from_secs(handshake_timeout)
        .checked_add(pkthere_runtime_profile::CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_V1)
        .unwrap_or_else(|| cli_error("ICMP ready-publication gap overflows"));
    let required_ready_session_target = super::icmp_ready_session_reserve_target(
        has_icmp_transmit_owner,
        icmp_sync_pps,
        std::time::Duration::from_secs(handshake_timeout),
    )
    .unwrap_or_else(|error| cli_error(&error.to_string()));
    let icmp_ready_session_target = arguments
        .icmp_ready_session_target
        .unwrap_or(required_ready_session_target.max(1));
    if icmp_ready_session_target < required_ready_session_target {
        if has_icmp_transmit_owner {
            cli_error(&format!(
                "--icmp-session-pool-size must be at least {required_ready_session_target} for the requested {} PPS per-session-owner cadence and a {} ms ready-publication gap",
                icmp_sync_pps,
                ready_publication_gap_max.as_millis()
            ));
        } else {
            cli_error("--icmp-session-pool-size is below the minimum runtime owner count");
        }
    }
    if icmp_ready_session_target > MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 {
        cli_error(&format!(
            "--icmp-session-pool-size {icmp_ready_session_target} exceeds the {}-session V1 ordinal-retirement headroom",
            crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1
        ));
    }
    RuntimeOptions {
        workers: arguments.workers.unwrap_or(DEFAULT_WORKERS),
        worker_flow_mode: arguments
            .worker_flow_mode
            .unwrap_or(WorkerFlowMode::SharedFlow),
        timeout_secs,
        icmp_handshake_timeout_secs: handshake_timeout,
        on_timeout: arguments.on_timeout.unwrap_or(TimeoutAction::Drop),
        stats_interval_mins: arguments
            .stats_interval_mins
            .unwrap_or(DEFAULT_STATS_INTERVAL_MINS),
        max_payload,
        icmp_sync_pps,
        icmp_ready_publication_gap_max_ms: u64::try_from(ready_publication_gap_max.as_millis())
            .unwrap_or_else(|_| cli_error("ICMP ready-publication gap exceeds u64 milliseconds")),
        buffered_datagram_freshness_ms: arguments
            .buffered_datagram_freshness_ms
            .unwrap_or_else(|| handshake_timeout.saturating_mul(1_000)),
        icmp_ready_session_target,
        reresolve_secs: arguments.reresolve_secs.unwrap_or(DEFAULT_RERESOLVE_SECS),
        reresolve_mode: arguments.reresolve_mode.unwrap_or(ReresolveMode::Upstream),
        debug_reresolve_address_file: arguments.debug_reresolve_address_file,
        #[cfg(unix)]
        run_as_user: privilege.run_as_user,
        #[cfg(unix)]
        run_as_group: privilege.run_as_group,
        debug_behavior: debug.behavior,
        debug_logs: debug.logs,
    }
}

fn maximum_payload(endpoints: &ResolvedEndpoints) -> usize {
    let includes_ipv4 =
        endpoints.listen_request.ip().is_ipv4() || endpoints.upstream_request.ip().is_ipv4();
    let includes_icmp = endpoints.listen_proto == SupportedProtocol::ICMP
        || endpoints.upstream_proto == SupportedProtocol::ICMP;
    match (includes_ipv4, includes_icmp) {
        (true, true) => MAX_SAFE_ICMP_IPV4_PAYLOAD,
        (true, false) => MAX_SAFE_UDP_IPV4_PAYLOAD,
        (false, true) => MAX_SAFE_ICMP_IPV6_PAYLOAD,
        (false, false) => MAX_SAFE_UDP_IPV6_PAYLOAD,
    }
}

fn listener_id_request(protocol: SupportedProtocol, value: Option<u16>) -> IcmpReplyIdRequest {
    if protocol == SupportedProtocol::ICMP {
        value.map_or(IcmpReplyIdRequest::Default, id_request_from_u16)
    } else {
        IcmpReplyIdRequest::Default
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) {
    if slot.replace(value).is_some() {
        fail_with_usage!("{flag} specified multiple times");
    }
}

fn parse_num<T>(value: &str, flag: &str) -> T
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .unwrap_or_else(|error| fail_with_usage!("invalid {flag}: {error}"))
}

fn next_value<I>(values: &mut Peekable<I>, flag: &str) -> String
where
    I: Iterator<Item = String>,
{
    values
        .next()
        .unwrap_or_else(|| fail_with_usage!("{flag} requires a value"))
}

fn cli_error(message: &str) -> ! {
    print_usage_and_exit_with_error(format_args!("{message}"))
}

fn print_usage_and_exit(code: i32) -> ! {
    let program = env::args()
        .next()
        .unwrap_or_else(|| String::from("pkthere"));
    terminate_startup(
        if code == 0 { Info } else { Error },
        format_args!(
            "Usage: {program} --here <protocol:host:id> --there <protocol:host:id>\n\
         \n\
         Options:\n\
         \t--timeout-secs N         Idle timeout for the single client (default: 10)\n\
         \t--icmp-handshake-timeout-secs N\n\
         \t                         Reply-ID handshake timeout (default: --timeout-secs)\n\
         \t--on-timeout drop|exit   What to do on timeout (default: drop)\n\
         \t--stats-interval-mins N  JSON stats print interval minutes (0=disabled, default: 60)\n\
         \t--workers N              Number of listener/upstream worker pairs, not flows (reuse-port, default: 1)\n\
         \t--worker-flow-mode WHAT  shared-flow = one global locked flow across worker pairs;\n\
         \t                         single-flow = worker-pair-local locked flows and worker-pair-local ICMP sync state\n\
         \t                         disjoint single-flow owners each receive the requested per-owner ICMP rate\n\
         \t                         single-flow with --workers 1 is valid but behaves like shared-flow for ownership\n\
         \t--here UDP:host:0                  Bind an ephemeral local UDP port\n\
         \t--there UDP:host:port              Fixed remote UDP destination port\n\
         \t--there-source-id port|0           Upstream UDP/ICMP local source id (0/omitted = kernel/generated)\n\
         \t--here ICMP:host:D                 Listen for ICMP destination id D (D=0 wildcard-learns peer source id)\n\
         \t--here-source-id S                 ICMP listener logical source id for replies (default = realized listen id)\n\
         \t--here-reply-id R                  ICMP listener advertised reply destination id (default = realized listen id)\n\
         \t--there ICMP:host:D                Send to remote ICMP destination id D\n\
         \t--there-source-id S                ICMP upstream logical source id carried in tunnel packets\n\
         \t--there-reply-id R                 ICMP upstream local reply destination id negotiated by session control\n\
         \t--max-payload N          Payload limit (default: 1500)\n\
         \t--icmp-sync-pps N        UTC-phased ICMP transmit schedule per sequence owner in packets/s (0=disabled, default: 0)\n\
         \t--buffered-datagram-freshness-ms N\n\
         \t                         Maximum age of any retained user datagram, UDP or ICMP (default: handshake timeout)\n\
        \t--icmp-session-pool-size N\n\
       \t                         Ready generations per ICMP transmit owner (default: automatic; sync uses the requested per-owner rate and handshake timeout + 250 ms gap)\n\
         \t--reresolve-secs N       Re-resolve host(s) every N seconds (0=disabled)\n\
         \t--reresolve-mode WHAT    Which sockets to re-resolve: upstream|listen|both|none (default: upstream)\n\
         \t--debug-reresolve-address-file PATH\n\
         \t                         Debug-only revisioned address source for deterministic re-resolution tests\n\
         \t--user NAME              Drop privileges to this user (Unix only)\n\
         \t--group NAME             Drop privileges to this group (Unix only)\n\
         \t--debug-client-unconnected Leave locked client/listener socket unconnected for debug/relock behavior\n\
         \t--debug-upstream-unconnected Leave upstream socket unconnected and always send via send_to for debugging\n\
         \t--debug-icmp-kernel-echo-self-handshake Allow ICMP DGRAM kernel-echo self reflection to complete reply-ID negotiation for tests/debugging\n\
         \t--debug-force-raw-icmp-wildcard-upstream Force RAW for wildcard --there ICMP:host:0 tests with collapsed no-disjoint IDs\n\
         \t--debug-fast-stats       Shorten stats cadence for tests/debugging\n\
         \t--debug-log WHAT         Enable one debug log category WHAT = drops|handshake|sockets|packets|packet-dump (repeatable)\n\
         \t-h, --help               Show this help and exit"
        ),
        code,
    );
}

fn print_usage_and_exit_with_error(arguments: std::fmt::Arguments<'_>) -> ! {
    let program = env::args()
        .next()
        .unwrap_or_else(|| String::from("pkthere"));
    terminate_startup_with_usage(
        arguments,
        format_args!(
            "Usage: {program} --here <protocol:host:id> --there <protocol:host:id> (use --help for all options)"
        ),
        2,
    )
}
