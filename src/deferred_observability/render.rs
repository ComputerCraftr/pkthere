use crate::app_runtime::DiagnosticCorrelationDimensionV1;
use crate::authority::{AuditedOperationScope, OperationId};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::{WorkerAuditFailureReasonV1, WorkerAuditInvariant};
use crate::deferred_observability::render_names::{
    audit_direction_name, code_name, direction_name, handshake_reason_name,
    handshake_transition_name, protocol_name, thread_role_name, trace_direction_name,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::deferred_observability::render_names::{audit_phase_name, audit_terminal_name};
use crate::deferred_observability::{
    COMPACT_QUEUE_CAPACITY, CORRELATION_RETENTION, DiagnosticCodeV1, DiagnosticDirectionV1,
    DiagnosticLevelV1, DiagnosticReasonV1, DiagnosticRecordV1, DiagnosticRecordViewV1,
    SocketTransitionActionV1,
};
use crate::diagnostics::stamp;
use crate::logging::DiagnosticPrinterV1;
use std::io;
use std::time::Instant;

pub(super) fn render_record(sink: &mut DiagnosticPrinterV1, view: DiagnosticRecordViewV1<'_>) {
    let Ok(scope) = AuditedOperationScope::enter(OperationId::DiagnosticRender) else {
        return;
    };
    let record = view.record;
    if matches!(
        record.code,
        DiagnosticCodeV1::PacketObserved
            | DiagnosticCodeV1::PacketAdmission
            | DiagnosticCodeV1::PacketDisposition
    ) {
        render_packet_record(sink, view);
        scope.terminal_release();
        return;
    }
    if render_special_record(sink, record) {
        scope.terminal_release();
        return;
    }
    let Ok(json_scope) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
        scope.terminal_release();
        return;
    };
    let event = stamp(serde_json::json!({
        "event": "diagnostic-record-v1",
        "level": record.level.wire_name(),
        "code": code_name(record.code),
        "worker": record.worker,
        "direction": direction_name(record.direction),
        "flow": record.flow,
        "session": record.session,
        "packet": record.packet,
        "values": record.values,
        "reason": diagnostic_reason_name(record.values[0]),
        "source": record.source.map(|address| address.to_string()),
        "destination": record.destination.map(|address| address.to_string()),
        "captured_length": view.detail.map_or(0, <[u8]>::len),
        "original_length": view.original_length,
        "detail_suppressed": view.detail.is_none() && view.original_length != 0,
    }));
    sink.emit(record.level, format_args!("diagnostic-record-v1 {event}"));
    json_scope.terminal_release();
    scope.terminal_release();
}

const fn diagnostic_reason_name(value: u64) -> Option<&'static str> {
    match value {
        value if value == DiagnosticReasonV1::ReceiveFailure as u64 => Some("receive-failure"),
        value if value == DiagnosticReasonV1::PacketRejected as u64 => Some("packet-rejected"),
        value if value == DiagnosticReasonV1::ProtocolState as u64 => Some("protocol-state"),
        value if value == DiagnosticReasonV1::Handshake as u64 => Some("handshake"),
        value if value == DiagnosticReasonV1::Lifecycle as u64 => Some("lifecycle"),
        value if value == DiagnosticReasonV1::Resolver as u64 => Some("resolver"),
        value if value == DiagnosticReasonV1::SocketTransition as u64 => Some("socket-transition"),
        value if value == DiagnosticReasonV1::FlowTransition as u64 => Some("flow-transition"),
        value if value == DiagnosticReasonV1::Retry as u64 => Some("retry"),
        value if value == DiagnosticReasonV1::StaleAuthority as u64 => Some("stale-authority"),
        value if value == DiagnosticReasonV1::SyncBuffer as u64 => Some("sync-buffer"),
        value if value == DiagnosticReasonV1::SyncMissedRange as u64 => Some("sync-missed-range"),
        value if value == DiagnosticReasonV1::SyncCalibration as u64 => Some("sync-calibration"),
        value if value == DiagnosticReasonV1::SyncCalibrationSettings as u64 => {
            Some("sync-calibration-settings")
        }
        value if value == DiagnosticReasonV1::Control as u64 => Some("control"),
        value if value == DiagnosticReasonV1::FlowLocked as u64 => Some("flow-locked"),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct DiagnosticCorrelationEntryV1 {
    worker: usize,
    direction: DiagnosticDirectionV1,
    packet: u64,
    admission_seen: bool,
    completion: Option<DiagnosticRecordV1>,
    completed: bool,
    created_at: Instant,
}

pub(super) struct DiagnosticCorrelationV1 {
    entries: Vec<DiagnosticCorrelationEntryV1>,
    losses: u64,
    incomplete_by_worker: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Default)]
#[must_use]
pub(super) struct DiagnosticCorrelationDecisionV1 {
    pub(super) render_current: bool,
    pub(super) buffered_completion: Option<DiagnosticRecordV1>,
}

#[cfg(test)]
impl DiagnosticCorrelationDecisionV1 {
    pub(super) const fn discard_observational(self) {}
}

impl DiagnosticCorrelationV1 {
    pub(super) fn from_workspace(dimension: DiagnosticCorrelationDimensionV1) -> io::Result<Self> {
        let (origins, capacity) = dimension.into_capacities();
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| io::Error::other("could not allocate diagnostic correlation entries"))?;
        let mut incomplete_by_worker = Vec::new();
        incomplete_by_worker
            .try_reserve_exact(origins)
            .map_err(|_| io::Error::other("could not allocate diagnostic origin counters"))?;
        incomplete_by_worker.resize(origins, 0);
        Ok(Self {
            entries,
            losses: 0,
            incomplete_by_worker,
        })
    }

    pub(super) const fn workspace_bytes(origins: usize) -> usize {
        origins
            .saturating_mul(COMPACT_QUEUE_CAPACITY)
            .saturating_mul(size_of::<DiagnosticCorrelationEntryV1>())
            .saturating_add(origins.saturating_mul(size_of::<u64>()))
    }

    #[cfg(test)]
    pub(super) fn new(origins: usize) -> Self {
        Self::from_workspace(DiagnosticCorrelationDimensionV1::for_test(origins))
            .expect("valid test correlation workspace")
    }

    pub(super) fn consume(
        &mut self,
        sink: &mut DiagnosticPrinterV1,
        view: DiagnosticRecordViewV1<'_>,
    ) {
        self.consume_at(sink, view, Instant::now());
    }

    fn consume_at(
        &mut self,
        sink: &mut DiagnosticPrinterV1,
        view: DiagnosticRecordViewV1<'_>,
        now: Instant,
    ) {
        let record = view.record;
        if !matches!(
            record.code,
            DiagnosticCodeV1::PacketObserved
                | DiagnosticCodeV1::PacketAdmission
                | DiagnosticCodeV1::PacketDisposition
        ) {
            render_record(sink, view);
            return;
        }
        let decision = self.observe_at(record, now);
        if decision.render_current {
            render_record(sink, view);
        }
        if let Some(completion) = decision.buffered_completion {
            render_record(
                sink,
                DiagnosticRecordViewV1 {
                    record: completion,
                    detail: None,
                    original_length: 0,
                },
            );
        }
    }

    pub(super) fn observe_at(
        &mut self,
        record: DiagnosticRecordV1,
        now: Instant,
    ) -> DiagnosticCorrelationDecisionV1 {
        self.expire(now);
        let index = self
            .entry_index(record)
            .or_else(|| self.insert(record, now));
        let Some(index) = index else {
            self.losses = self.losses.saturating_add(1);
            return DiagnosticCorrelationDecisionV1::default();
        };
        match record.code {
            DiagnosticCodeV1::PacketDisposition => {
                if self.entries[index].completed || self.entries[index].completion.is_some() {
                    self.losses = self.losses.saturating_add(1);
                    DiagnosticCorrelationDecisionV1::default()
                } else if self.entries[index].admission_seen {
                    self.entries[index].completed = true;
                    DiagnosticCorrelationDecisionV1 {
                        render_current: true,
                        buffered_completion: None,
                    }
                } else {
                    self.entries[index].completion = Some(record);
                    DiagnosticCorrelationDecisionV1::default()
                }
            }
            DiagnosticCodeV1::PacketAdmission => {
                if self.entries[index].admission_seen || self.entries[index].completed {
                    self.losses = self.losses.saturating_add(1);
                    return DiagnosticCorrelationDecisionV1::default();
                }
                self.entries[index].admission_seen = true;
                let completion = self.entries[index].completion.take();
                self.entries[index].completed = completion.is_some();
                DiagnosticCorrelationDecisionV1 {
                    render_current: true,
                    buffered_completion: completion,
                }
            }
            DiagnosticCodeV1::PacketObserved => DiagnosticCorrelationDecisionV1 {
                render_current: true,
                buffered_completion: None,
            },
            _ => DiagnosticCorrelationDecisionV1::default(),
        }
    }

    fn entry_index(&self, record: DiagnosticRecordV1) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.worker == record.worker
                && entry.direction == record.direction
                && entry.packet == record.packet
        })
    }

    fn insert(&mut self, record: DiagnosticRecordV1, now: Instant) -> Option<usize> {
        if record.worker >= self.incomplete_by_worker.len() {
            return None;
        }
        if self
            .entries
            .iter()
            .filter(|entry| entry.worker == record.worker)
            .count()
            == COMPACT_QUEUE_CAPACITY
        {
            let evicted_index = self
                .entries
                .iter()
                .enumerate()
                // Completed traces no longer await a terminal record. Retire
                // those first so control traffic cannot evict an admitted
                // packet whose handshake/reset finality is still pending.
                .filter(|(_, entry)| entry.worker == record.worker && entry.completed)
                .min_by_key(|(_, entry)| entry.created_at)
                .or_else(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .filter(|(_, entry)| entry.worker == record.worker)
                        .min_by_key(|(_, entry)| entry.created_at)
                })
                .map(|(index, _)| index)?;
            let evicted = self.entries.swap_remove(evicted_index);
            if !evicted.completed {
                self.record_incomplete(evicted.worker);
            }
        }
        self.entries.push(DiagnosticCorrelationEntryV1 {
            worker: record.worker,
            direction: record.direction,
            packet: record.packet,
            admission_seen: false,
            completion: None,
            completed: false,
            created_at: now,
        });
        self.entries.len().checked_sub(1)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        let mut index = 0;
        while index < self.entries.len() {
            if now.saturating_duration_since(self.entries[index].created_at) < CORRELATION_RETENTION
            {
                index += 1;
                continue;
            }
            let expired = self.entries.swap_remove(index);
            if !expired.completed {
                self.record_incomplete(expired.worker);
            }
        }
    }

    pub(super) fn next_expiry_deadline(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter(|entry| !entry.completed)
            .filter_map(|entry| entry.created_at.checked_add(CORRELATION_RETENTION))
            .min()
    }

    fn record_incomplete(&mut self, worker: usize) {
        self.losses = self.losses.saturating_add(1);
        if let Some(count) = self.incomplete_by_worker.get_mut(worker) {
            *count = count.saturating_add(1);
        }
    }

    pub(super) fn finalize(&mut self, sink: &mut DiagnosticPrinterV1) {
        self.finalize_pending();
        for worker in 0..self.incomplete_by_worker.len() {
            let (_, total_losses, incomplete) = self.evidence(worker);
            if incomplete == 0 {
                continue;
            }
            let mut record = DiagnosticRecordV1::worker(
                DiagnosticLevelV1::Warning,
                DiagnosticCodeV1::DiagnosticCorrelationSummary,
                worker,
                DiagnosticDirectionV1::None,
            );
            record.values[0] = incomplete;
            record.values[1] = total_losses;
            render_special_record(sink, record);
        }
    }

    pub(super) fn finalize_pending(&mut self) {
        while let Some(entry) = self.entries.pop() {
            if !entry.completed {
                self.record_incomplete(entry.worker);
            }
        }
    }

    pub(super) fn evidence(&self, worker: usize) -> (usize, u64, u64) {
        (
            self.entries
                .iter()
                .filter(|entry| entry.worker == worker)
                .count(),
            self.losses,
            self.incomplete_by_worker.get(worker).copied().unwrap_or(0),
        )
    }
}

fn render_packet_record(sink: &mut DiagnosticPrinterV1, view: DiagnosticRecordViewV1<'_>) {
    let Ok(json_scope) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
        return;
    };
    let record = view.record;
    let mut event = match record.code {
        DiagnosticCodeV1::PacketObserved => serde_json::json!({
            "event": "packet_dump",
            "stage": "received",
            "worker": record.worker,
            "direction": direction_name(record.direction),
            "packet_id": record.packet,
            "captured_length": view.detail.map_or(0, <[u8]>::len),
            "original_length": record.values[0],
            "detail_suppressed": view.detail.is_none(),
            "receive": {"socket_source": record.source.map(|address| address.to_string())},
            "parser_kernel": record.parser_kernel,
            "socket": {
                "evidence_key": record.socket_evidence.map(socket_evidence_json),
                "receive_header": record.receive_header.map(receive_header_name),
            },
            "parse": record.packet_parse.map(packet_parse_json),
            "udp": (record.values[1] == 0).then_some(true),
        }),
        DiagnosticCodeV1::PacketAdmission => serde_json::json!({
            "event": "packet_dump",
            "stage": "admission",
            "worker": record.worker,
            "direction": direction_name(record.direction),
            "packet_id": record.packet,
            "admission": {
                "result": admission_name(record.values[0]),
                "event_kind": packet_event_kind_name(record.values[2]),
            },
            "parse": record.packet_parse.map(packet_parse_json),
            "udp": (record.values[1] == 0).then_some(true),
        }),
        DiagnosticCodeV1::PacketDisposition => serde_json::json!({
            "event": "packet_dump",
            "stage": "disposition",
            "worker": record.worker,
            "direction": direction_name(record.direction),
            "packet_id": record.packet,
            "disposition": crate::worker_support::PacketDisposition::from_wire_code(record.values[0])
                .map(crate::worker_support::PacketDisposition::as_str)
                .unwrap_or("invalid"),
        }),
        _ => {
            json_scope.terminal_release();
            return;
        }
    };
    if record.code == DiagnosticCodeV1::PacketDisposition && record.values[1] != 0 {
        event["send_retry_unconnected"] = (record.values[1] == 2).into();
    }
    let event = stamp(event);
    sink.emit(
        DiagnosticLevelV1::Debug,
        format_args!("packet-dump {event}"),
    );
    json_scope.terminal_release();
}

pub(super) fn packet_parse_json(parsed: super::DiagnosticPacketParseV1) -> serde_json::Value {
    let Ok(json_scope) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
        return serde_json::Value::Null;
    };
    let value = serde_json::json!({
        "headers": {
            "ip_version": parsed.ip_version.map(|version| match version {
                pkthere_wire::packet_headers::IpVersion::V4 => 4,
                pkthere_wire::packet_headers::IpVersion::V6 => 6,
            }),
            "icmp": (parsed.icmp_source_id.is_some() || parsed.icmp_destination_id.is_some())
                .then(|| serde_json::json!({
                    "logical_source_id": parsed.icmp_source_id,
                    "logical_destination_id": parsed.icmp_destination_id,
                    "sequence": parsed.icmp_sequence,
                })),
        },
    });
    json_scope.terminal_release();
    value
}

fn socket_evidence_json(key: pkthere_socket_policy::v1::SocketEvidenceKey) -> serde_json::Value {
    let Ok(json_scope) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
        return serde_json::Value::Null;
    };
    let value = serde_json::json!({
        "process_id": key.process_id,
        "role": match key.role {
            pkthere_socket_policy::v1::SocketRole::Listener => "listener",
            pkthere_socket_policy::v1::SocketRole::Upstream => "upstream",
        },
        "domain": if key.domain == socket2::Domain::IPV4 {
            "ipv4"
        } else if key.domain == socket2::Domain::IPV6 {
            "ipv6"
        } else {
            "other"
        },
        "socket_slot": key.socket_slot,
        "generation": key.generation,
    });
    json_scope.terminal_release();
    value
}

const fn receive_header_name(
    mode: pkthere_wire::packet_headers::ReceiveHeaderMode,
) -> &'static str {
    match mode {
        pkthere_wire::packet_headers::ReceiveHeaderMode::PayloadOnly => "payload-only",
        pkthere_wire::packet_headers::ReceiveHeaderMode::TransportHeaderOnly => {
            "transport-header-only"
        }
        pkthere_wire::packet_headers::ReceiveHeaderMode::IpHeaderIncluded => "ip-header-included",
    }
}

const fn admission_name(code: u64) -> &'static str {
    match code {
        0 => "accepted",
        1 => "receive-noise",
        _ => "filtered",
    }
}

const fn packet_event_kind_name(code: u64) -> Option<&'static str> {
    match code {
        1 => Some("user-payload"),
        2 => Some("session-control"),
        3 => Some("cadence"),
        _ => None,
    }
}

const fn worker_distribution_name(code: u64) -> &'static str {
    match code {
        0 => "single-socket",
        1 => "shared-state",
        2 => "kernel-flow-affinity",
        _ => "unsupported-separate-state",
    }
}

const fn connection_mode_name(connected: u64) -> &'static str {
    if connected == 0 {
        "unconnected"
    } else {
        "connected"
    }
}

const fn socket_mode_reason_name(code: u64) -> &'static str {
    match code {
        0 => "debug",
        1 => "policy",
        _ => "default",
    }
}

fn reply_id_request_name(kind: u64, id: u64) -> String {
    match kind {
        0 => String::from("Default"),
        1 => String::from("Wildcard"),
        _ => format!("Fixed({id})"),
    }
}

fn render_startup_record(sink: &mut DiagnosticPrinterV1, record: DiagnosticRecordV1) -> bool {
    match record.code {
        DiagnosticCodeV1::StartupListening => {
            let (Some(listen), Some(upstream)) = (record.source, record.destination) else {
                return true;
            };
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "Listening on {}:{listen}, forwarding to upstream {}:{upstream}; waiting for first client",
                protocol_name(record.values[0]),
                protocol_name(record.values[1]),
            ));
        }
        DiagnosticCodeV1::StartupRuntimeConfig => {
            let timeout_action = if record.values[1] == 0 {
                "Drop"
            } else {
                "Exit"
            };
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "Timeout: {}s, on-timeout: {timeout_action}",
                record.values[0],
            ));
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "ICMP reply-ID handshake timeout: {}s",
                record.values[2],
            ));
            if record.values[6] != 0 {
                sink.emit(DiagnosticLevelV1::Info, format_args!(
                    "ICMP ready generation target: {} per transmit owner",
                    record.values[3],
                ));
            }
            sink.emit(DiagnosticLevelV1::Info, format_args!("Workers: {}", record.values[4]));
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "Re-resolve every: {}s (0=disabled)",
                record.values[5],
            ));
        }
        DiagnosticCodeV1::StartupWorkerSocketPolicy => sink.emit(DiagnosticLevelV1::Info, format_args!(
            "Listener worker socket policy: distribution={}, reuse_address={}, reuse_port={}",
            worker_distribution_name(record.values[0]),
            record.values[1] != 0,
            record.values[2] != 0,
        )),
        DiagnosticCodeV1::StartupWorkerFlowMode => {
            if record.values[0] == 0 {
                sink.emit(DiagnosticLevelV1::Info, format_args!(
                    "Worker flow mode: shared-flow (one global locked flow shared across worker pairs)"
                ));
            } else {
                sink.emit(DiagnosticLevelV1::Info, format_args!(
                    "Worker flow mode: single-flow (worker-pair-local locked flows and worker-pair-local ICMP sync state)"
                ));
            }
        }
        DiagnosticCodeV1::StartupSingleWorker => sink.emit(DiagnosticLevelV1::Info, format_args!(
            "single-flow with --workers 1 is valid but has no distribution benefit; flow ownership behaves like shared-flow"
        )),
        DiagnosticCodeV1::StartupListenerMode => {
            if record.values[0] == 0 && record.values[1] != 0 {
                sink.emit(DiagnosticLevelV1::Info, format_args!(
                    "UDP listener bind: dynamic local port requested with --here UDP:host:0"
                ));
            } else if record.values[0] != 0 {
                let mode = if record.values[1] != 0 {
                    "wildcard-learn"
                } else {
                    "fixed-id"
                };
                sink.emit(DiagnosticLevelV1::Info, format_args!(
                    "ICMP listener mode: {mode} (listen id {}, requested client reply id {})",
                    record.values[2],
                    reply_id_request_name(record.values[3], record.values[4]),
                ));
            }
        }
        DiagnosticCodeV1::StartupUdpUpstream => sink.emit(DiagnosticLevelV1::Info, format_args!(
            "UDP upstream destination: fixed remote port {}",
            record.values[0],
        )),
        DiagnosticCodeV1::StartupIcmpUpstreamMode => {
            let mode = if record.values[0] == 1 {
                "dynamic/wildcard local reply id (--there ICMP:host:0 advertises the realized ping-socket id)"
            } else {
                "fixed remote peer/listener id"
            };
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "ICMP upstream mode: {mode} (local id {}, remote id {})",
                record.values[1], record.values[2],
            ));
        }
        DiagnosticCodeV1::StartupSocketModes => {
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "Client socket mode after lock: {} ({})",
                connection_mode_name(record.values[0]),
                socket_mode_reason_name(record.values[1]),
            ));
            sink.emit(DiagnosticLevelV1::Info, format_args!(
                "Upstream socket mode: {} ({})",
                connection_mode_name(record.values[2]),
                socket_mode_reason_name(record.values[3]),
            ));
        }
        DiagnosticCodeV1::StartupSyncPace => sink.emit(DiagnosticLevelV1::Info, format_args!(
            "ICMP sync pace: UTC-phased schedule {} packet(s)/s per sequence owner, {} ms maximum ready-publication gap, {} ready generation(s) per transmit owner",
            record.values[0], record.values[1], record.values[2],
        )),
        _ => return false,
    }
    true
}

fn render_special_record(sink: &mut DiagnosticPrinterV1, record: DiagnosticRecordV1) -> bool {
    let Ok(json_scope) = AuditedOperationScope::enter(OperationId::JsonSerialization) else {
        return false;
    };
    if render_startup_record(sink, record) {
        json_scope.terminal_release();
        return true;
    }
    match record.code {
        DiagnosticCodeV1::RuntimeServing => {
            let event = stamp(serde_json::json!({
                "diagnostic_schema": 3,
                "event": "runtime-serving",
                "expected_workers": record.values[0],
            }));
            sink.emit(DiagnosticLevelV1::Info, format_args!("runtime-trace {event}"));
        }
        DiagnosticCodeV1::HandshakeTrace => {
            let absent = u64::MAX;
            let optional = |value| (value != absent).then_some(value);
            let mut event = serde_json::json!({
                "event": "handshake-trace",
                "transition": handshake_transition_name(record.values[0]),
                "worker": record.worker,
                "direction": direction_name(record.direction),
                "expected_ack_destination_id": optional(record.values[1]),
                "observed_ack_destination_id": optional(record.values[2]),
                "peer_source_id": optional(record.values[3]),
                "peer_reply_id": optional(record.values[4]),
                "session_id": record.session,
                "sequence": optional(record.values[5]),
                "buffered_len": record.values[6],
                "buffered_packet_id": optional(record.values[7]),
                "trigger_packet_id": optional(record.values[8]),
                "reason": handshake_reason_name(record.values[9]),
                "started_s": record.values[10],
                "new_payload_len": record.values[11],
                "buffered_direction": trace_direction_name(record.values[12]),
                "trigger_direction": trace_direction_name(record.values[13]),
            });
            if record.values[0] == 1 {
                event["buffer"] = "preserved".into();
                event["new_payload"] = "dropped".into();
            }
            let event = stamp(event);
            sink.emit(DiagnosticLevelV1::Debug, format_args!("handshake-trace {event}"));
        }
        DiagnosticCodeV1::SocketTransition => {
            let action = SocketTransitionActionV1::from_wire(record.values[5])
                .map(SocketTransitionActionV1::wire_name)
                .unwrap_or("unknown");
            let event = stamp(serde_json::json!({
                "event": "socket_evidence",
                "action": action,
                "key": {
                    "process_id": record.values[0],
                    "role": if record.values[1] == 0 { "listener" } else { "upstream" },
                    "domain": match record.values[2] { 4 => "ipv4", 6 => "ipv6", _ => "other" },
                    "socket_slot": record.values[3],
                    "generation": record.values[4],
                },
                "requested": serde_json::Value::Null,
                "getsockname": record.source.map(|address| address.to_string()),
            }));
            sink.emit(DiagnosticLevelV1::Debug, format_args!("socket-evidence {event}"));
        }
        DiagnosticCodeV1::ResolverEvidence => {
            let process_id = record.values[12];
            let key = |slot: u64, generation: u64, role: &'static str, domain: u64| serde_json::json!({
                "process_id": process_id,
                "role": role,
                "domain": match domain { 4 => "ipv4", 6 => "ipv6", _ => "other" },
                "socket_slot": slot,
                "generation": generation,
            });
            let event = stamp(serde_json::json!({
                "event": "resolver_evidence",
                "resolver": {
                    "revision": record.values[0],
                    "parse_result": if record.values[1] == 1 { "rejected" } else { "valid" },
                    "application_result": match record.values[1] {
                        0 => "already-applied",
                        1 => "not-applied",
                        2 => "failed",
                        3 => "applied",
                        _ => "unknown",
                    },
                    "listen_addr": record.source.map(|address| address.to_string()),
                    "upstream_addr": record.destination.map(|address| address.to_string()),
                    "listener_update": crate::net::sock_mgr::SocketUpdateKind::from_diagnostic_code(record.values[2]).map(crate::net::sock_mgr::SocketUpdateKind::wire_name).unwrap_or("unknown"),
                    "upstream_update": crate::net::sock_mgr::SocketUpdateKind::from_diagnostic_code(record.values[3]).map(crate::net::sock_mgr::SocketUpdateKind::wire_name).unwrap_or("unknown"),
                    "old_listener_key": key(record.values[4], record.values[5], "listener", record.values[13]),
                    "new_listener_key": key(record.values[6], record.values[7], "listener", record.values[14]),
                    "old_upstream_key": key(record.values[8], record.values[9], "upstream", record.values[15]),
                    "new_upstream_key": key(record.values[10], record.values[11], "upstream", record.values[16]),
                },
            }));
            sink.emit(DiagnosticLevelV1::Debug, format_args!("resolver-evidence {event}"));
        }
        DiagnosticCodeV1::FlowClearCommitted => {
            let event = stamp(serde_json::json!({
                "event": "flow-clear-committed",
                "worker_pair": record.worker,
                "socket_slot": record.values[0],
            }));
            sink.emit(DiagnosticLevelV1::Debug, format_args!("runtime-trace {event}"));
        }
        DiagnosticCodeV1::DiagnosticCorrelationSummary => sink.emit(DiagnosticLevelV1::Warning, format_args!(
            "diagnostic-correlation-summary worker={} incomplete={} total_losses={}",
            record.worker, record.values[0], record.values[1],
        )),
        #[cfg(any(test, feature = "authority-audit"))]
        DiagnosticCodeV1::WorkerAuditEvidence => {
            let invariant = record.values[16]
                .checked_sub(1)
                .and_then(WorkerAuditInvariant::from_wire)
                .map(WorkerAuditInvariant::wire_name)
                .unwrap_or("none");
            let terminal = audit_terminal_name(record.values[18]);
            if record.values[17] == 0 {
                sink.emit(DiagnosticLevelV1::Debug, format_args!(
                    "authority-worker-evidence worker={} direction={} ready={} receive={} admission={} send={} completion={} packets={} allocations={} allocation_authority_mask=0x{:x} payload_copies={} endpoint_normalizations={} authority_acquisitions={} shared_rmws={} forbidden_authorities={} forbidden_rmws={} refcount_rmws={} wait_cycles={} invariant={} operation=None terminal={} violation={} diagnostic_capture_copies={} diagnostic_capture_bytes={} diagnostic_losses={} allocation_phase={}",
                    record.worker,
                    audit_direction_name(record.direction),
                    record.values[0],
                    record.values[1],
                    record.values[2],
                    record.values[3],
                    record.values[4],
                    record.values[5],
                    record.values[6],
                    record.values[7],
                    record.values[8],
                    record.values[9],
                    record.values[10],
                    record.values[11],
                    record.values[12],
                    record.values[13],
                    record.values[14],
                    record.values[15],
                    invariant,
                    terminal,
                    record.values[19],
                    record.values[20],
                    record.values[21],
                    record.values[22],
                    audit_phase_name(record.values[23]),
                ));
            } else {
                sink.emit(DiagnosticLevelV1::Debug, format_args!(
                    "authority-worker-evidence worker={} direction={} ready={} receive={} admission={} send={} completion={} packets={} allocations={} allocation_authority_mask=0x{:x} payload_copies={} endpoint_normalizations={} authority_acquisitions={} shared_rmws={} forbidden_authorities={} forbidden_rmws={} refcount_rmws={} wait_cycles={} invariant={} operation={} terminal={} violation={} diagnostic_capture_copies={} diagnostic_capture_bytes={} diagnostic_losses={} allocation_phase={}",
                    record.worker,
                    audit_direction_name(record.direction),
                    record.values[0],
                    record.values[1],
                    record.values[2],
                    record.values[3],
                    record.values[4],
                    record.values[5],
                    record.values[6],
                    record.values[7],
                    record.values[8],
                    record.values[9],
                    record.values[10],
                    record.values[11],
                    record.values[12],
                    record.values[13],
                    record.values[14],
                    record.values[15],
                    invariant,
                    record.values[17] - 1,
                    terminal,
                    record.values[19],
                    record.values[20],
                    record.values[21],
                    record.values[22],
                    audit_phase_name(record.values[23]),
                ));
            }
        }
        DiagnosticCodeV1::IcmpRealtimeEvidence => sink.emit(
            DiagnosticLevelV1::Debug,
            format_args!(
                "icmp-realtime-evidence worker={} direction={} assigned_slots={} on_time_submissions={} preparation_misses={} missed_before_service={} busy_stage_misses={} syscall_failures={} maximum_lateness_ns={} payload_replacements={} payload_expirations={} execution_domain_identity={} configured_pps={} worker_count={} submission_jitter_ns={} slot_guard_ns={} bounded_packet_stage_ns={} kernel_identity={} architecture_identity={} clock_backend_identity={} cpu_affinity_identity={} scheduler_policy_identity={} virtualization_identity={} ownership_topology_identity={} wait_strategy_identity={} execution_domain_classified={} backend_submission_misses={} wake_late={} revalidation_late={} descriptor_acquire_late={} timing_evidence_overflow={}",
                record.worker,
                audit_direction_name(record.direction),
                record.values[0],
                record.values[1],
                record.values[2],
                record.values[3],
                record.values[4],
                record.values[5],
                record.values[6],
                record.values[7],
                record.values[8],
                record.values[9],
                record.values[10],
                record.values[11],
                record.values[12],
                record.values[13],
                record.values[14],
                record.values[15],
                record.values[16],
                record.values[17],
                record.values[18],
                record.values[19],
                record.values[20],
                record.values[21],
                record.values[22],
                record.values[23],
                record.values[24],
                record.values[25],
                record.values[26],
                record.values[27],
                record.values[28],
            ),
        ),
        #[cfg(any(test, feature = "authority-audit"))]
        DiagnosticCodeV1::AuditAggregationFailure => sink.emit(DiagnosticLevelV1::Error, format_args!(
            "worker audit aggregation failed class={} worker={} direction={} invariant={} operation={} allocation_phase={} violation_code={} reason={} readiness={} received={} admitted={} before_send={} after_send={} forwarded={}",
            record.values[0],
            record.worker,
            audit_direction_name(record.direction),
            record.values[1].checked_sub(1).and_then(crate::authority::WorkerAuditInvariant::from_wire).map(crate::authority::WorkerAuditInvariant::wire_name).unwrap_or("none"),
            record.values[2].checked_sub(1).map_or_else(|| "none".to_owned(), |operation| operation.to_string()),
            audit_phase_name(record.values[3]),
            record.values[4],
            WorkerAuditFailureReasonV1::from_wire(record.values[5]).map(WorkerAuditFailureReasonV1::description).unwrap_or("non-worker registry failure"),
            record.values[6], record.values[7], record.values[8], record.values[9], record.values[10], record.values[11],
        )),
        DiagnosticCodeV1::ShutdownDeadline => sink.emit(DiagnosticLevelV1::Error, format_args!(
            "supervised {} thread did not stop before shutdown deadline",
            thread_role_name(record.values[0]),
        )),
        #[cfg(feature = "authority-audit")]
        DiagnosticCodeV1::RuntimeWaitSnapshot => sink.emit(DiagnosticLevelV1::Debug, format_args!(
            "authority-runtime-wait thread={} owner_or_producer={} held_mask=0x{:x} operation_mask=0x{:x} source_line={} wait_sequence={} notification_sequence={}",
            record.values[0],
            record.values[1],
            record.values[2],
            record.values[3],
            record.values[4],
            record.values[5],
            record.values[6],
        )),
        #[cfg(feature = "authority-audit")]
        DiagnosticCodeV1::RuntimeWaitCycle => sink.emit(DiagnosticLevelV1::Error, format_args!(
            "authority-runtime-wait-cycle node_count={}",
            record.values[0],
        )),
        DiagnosticCodeV1::RuntimeExiting => sink.emit(DiagnosticLevelV1::Info, format_args!(
            "Exiting, uptime {} seconds",
            record.values[0],
        )),
        DiagnosticCodeV1::RuntimeFatal => sink.emit(DiagnosticLevelV1::Error, format_args!(
            "Fatal shutdown cause code={}",
            record.values[0],
        )),
        _ => return {
            json_scope.terminal_release();
            false
        },
    }
    json_scope.terminal_release();
    true
}
