use super::{DiagnosticCodeV1, DiagnosticDirectionV1};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase;
use crate::runtime_support::ThreadRole::ClientWorker;
use crate::runtime_support::ThreadRole::ControlPlane;
use crate::runtime_support::ThreadRole::DiagnosticPrinter;
use crate::runtime_support::ThreadRole::StatsPrinter;
use crate::runtime_support::ThreadRole::TopologyPreparation;
use crate::runtime_support::ThreadRole::UpstreamWorker;
use crate::runtime_support::ThreadRole::Watchdog;

pub(super) const fn handshake_transition_name(value: u64) -> &'static str {
    match value {
        0 => "begin",
        1 => "pending-reused",
        2 => "ack-matched",
        3 => "ack-ignored",
        4 => "ack-rejected",
        5 => "timeout",
        6 => "reset",
        _ => "invalid",
    }
}

pub(super) const fn handshake_reason_name(value: u64) -> Option<&'static str> {
    match value {
        0 => None,
        1 => Some("no-pending"),
        2 => Some("already-acked"),
        3 => Some("wrong-ack-destination-id"),
        4 => Some("wrong-handshake-instance"),
        5 => Some("unsent-negotiation-sequence"),
        6 => Some("commit-in-progress"),
        7 => Some("expired"),
        8 => Some("handshake-timeout"),
        9 => Some("idle-timeout"),
        10 => Some("handshake-timeout"),
        _ => Some("reset"),
    }
}

pub(super) const fn trace_direction_name(value: u64) -> Option<&'static str> {
    match value {
        0 => Some("u2c"),
        1 => Some("c2u"),
        _ => None,
    }
}

pub(super) const fn audit_direction_name(direction: DiagnosticDirectionV1) -> &'static str {
    match direction {
        DiagnosticDirectionV1::ClientToUpstream => "ClientToUpstream",
        DiagnosticDirectionV1::UpstreamToClient => "UpstreamToClient",
        DiagnosticDirectionV1::None => "None",
    }
}

#[cfg(any(test, feature = "authority-audit"))]
pub(super) const fn audit_terminal_name(value: u64) -> &'static str {
    match value {
        0 => "Completed",
        1 => "Failed",
        2 => "Panicked",
        _ => "Invalid",
    }
}

#[cfg(any(test, feature = "authority-audit"))]
pub(super) const fn audit_phase_name(value: u64) -> &'static str {
    match WorkerAuditPhase::from_wire(value) {
        Some(phase) => phase.wire_name(),
        None => "none",
    }
}

pub(super) const fn thread_role_name(value: u64) -> &'static str {
    match value {
        value if value == ClientWorker as u64 => "ClientWorker",
        value if value == UpstreamWorker as u64 => "UpstreamWorker",
        value if value == DiagnosticPrinter as u64 => "DiagnosticPrinter",
        value if value == ControlPlane as u64 => "ControlPlane",
        value if value == Watchdog as u64 => "Watchdog",
        value if value == TopologyPreparation as u64 => "TopologyPreparation",
        value if value == StatsPrinter as u64 => "StatsPrinter",
        _ => "Unknown",
    }
}

pub(super) const fn protocol_name(code: u64) -> &'static str {
    if code == 0 { "UDP" } else { "ICMP" }
}

pub(super) const fn code_name(code: DiagnosticCodeV1) -> &'static str {
    match code {
        DiagnosticCodeV1::WorkerObservation => "worker-observation",
        DiagnosticCodeV1::StartupListening => "startup-listening",
        DiagnosticCodeV1::StartupRuntimeConfig => "startup-runtime-config",
        DiagnosticCodeV1::StartupWorkerSocketPolicy => "startup-worker-socket-policy",
        DiagnosticCodeV1::StartupWorkerFlowMode => "startup-worker-flow-mode",
        DiagnosticCodeV1::StartupSingleWorker => "startup-single-worker",
        DiagnosticCodeV1::StartupListenerMode => "startup-listener-mode",
        DiagnosticCodeV1::StartupUdpUpstream => "startup-udp-upstream",
        DiagnosticCodeV1::StartupIcmpUpstreamMode => "startup-icmp-upstream-mode",
        DiagnosticCodeV1::StartupSocketModes => "startup-socket-modes",
        DiagnosticCodeV1::StartupSyncPace => "startup-sync-pace",
        DiagnosticCodeV1::PacketObserved => "packet-observed",
        DiagnosticCodeV1::PacketAdmission => "packet-admission",
        DiagnosticCodeV1::PacketDisposition => "packet-disposition",
        DiagnosticCodeV1::HandshakeTrace => "handshake-trace",
        DiagnosticCodeV1::SocketTransition => "socket-transition",
        DiagnosticCodeV1::ResolverEvidence => "resolver-evidence",
        DiagnosticCodeV1::FlowClearCommitted => "flow-clear-committed",
        DiagnosticCodeV1::DiagnosticCorrelationSummary => "diagnostic-correlation-summary",
        DiagnosticCodeV1::RuntimeServing => "runtime-serving",
        DiagnosticCodeV1::RuntimeExiting => "runtime-exiting",
        DiagnosticCodeV1::RuntimeFatal => "runtime-fatal",
        #[cfg(any(test, feature = "authority-audit"))]
        DiagnosticCodeV1::WorkerAuditEvidence => "worker-audit-evidence",
        DiagnosticCodeV1::IcmpRealtimeEvidence => "icmp-realtime-evidence",
        #[cfg(any(test, feature = "authority-audit"))]
        DiagnosticCodeV1::AuditAggregationFailure => "audit-aggregation-failure",
        DiagnosticCodeV1::ShutdownDeadline => "shutdown-deadline",
        #[cfg(feature = "authority-audit")]
        DiagnosticCodeV1::RuntimeWaitSnapshot => "runtime-wait-snapshot",
        #[cfg(feature = "authority-audit")]
        DiagnosticCodeV1::RuntimeWaitCycle => "runtime-wait-cycle",
    }
}

pub(super) const fn direction_name(direction: DiagnosticDirectionV1) -> &'static str {
    match direction {
        DiagnosticDirectionV1::None => "none",
        DiagnosticDirectionV1::ClientToUpstream => "c2u",
        DiagnosticDirectionV1::UpstreamToClient => "u2c",
    }
}
