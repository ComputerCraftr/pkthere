#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::audit::begin_worker;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::audit::seal_worker_completed;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::audit::seal_worker_failed;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::audit::seal_worker_panicked;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::tags::RuntimeSupervisorV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::{
    AtomicProtocolId, AuthorityAtomic, AuthorityId, AuthorityInstance, AuthorityMutex,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::{OperationId, WaitId};
#[cfg(any(test, feature = "authority-audit"))]
use crate::deferred_observability::PACKET_DETAIL_BYTES;
use crate::runtime_support::ThreadOutcome::Completed;
use crate::runtime_support::ThreadOutcome::Failed;
use crate::runtime_support::ThreadOutcome::Panicked;
use crate::runtime_support::ThreadTerminalEvidenceV1;
#[cfg(any(test, not(feature = "authority-audit")))]
use crate::runtime_support::acknowledge_unavailable_target_input;
#[cfg(any(test, feature = "authority-audit"))]
use std::fmt;
#[cfg(any(test, feature = "authority-audit"))]
use std::mem::ManuallyDrop;

mod registry;
pub(crate) use registry::WorkerAuditRegistry;

#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::worker_audit_core::{
    AUDIT_ABANDONED, AUDIT_TERMINAL, AUDIT_UNCLAIMED, AuditSlotPayload, AuditSlotPublicationV1,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub(crate) enum AuditDirection {
    ClientToUpstream,
    UpstreamToClient,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct WorkerAuditIdentity {
    pub(crate) worker: usize,
    pub(crate) direction: AuditDirection,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use]
pub(crate) struct IcmpRealtimeAuditEvidenceV1 {
    pub(crate) execution_domain_identity: u64,
    pub(crate) execution_domain_classified: u64,
    pub(crate) kernel_identity: u64,
    pub(crate) architecture_identity: u64,
    pub(crate) clock_backend_identity: u64,
    pub(crate) cpu_affinity_identity: u64,
    pub(crate) scheduler_policy_identity: u64,
    pub(crate) virtualization_identity: u64,
    pub(crate) ownership_topology_identity: u64,
    pub(crate) wait_strategy_identity: u64,
    pub(crate) configured_pps: u64,
    pub(crate) worker_count: u64,
    pub(crate) submission_jitter_ns: u64,
    pub(crate) slot_guard_ns: u64,
    pub(crate) bounded_packet_stage_ns: u64,
    pub(crate) assigned_slots: u64,
    pub(crate) on_time_submissions: u64,
    pub(crate) preparation_misses: u64,
    pub(crate) wake_late: u64,
    pub(crate) revalidation_late: u64,
    pub(crate) descriptor_acquire_late: u64,
    pub(crate) timing_evidence_overflow: u64,
    pub(crate) backend_submission_misses: u64,
    pub(crate) missed_before_service: u64,
    pub(crate) busy_stage_misses: u64,
    pub(crate) syscall_failures: u64,
    pub(crate) maximum_lateness_ns: u64,
    pub(crate) payload_replacements: u64,
    pub(crate) payload_expirations: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) struct WorkerObservabilityAuditV1 {
    pub(crate) diagnostic_capture_copies: u64,
    pub(crate) diagnostic_capture_bytes: u64,
    pub(crate) diagnostic_losses: u64,
    pub(crate) icmp_realtime: IcmpRealtimeAuditEvidenceV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) enum WorkerAuditPhase {
    Serving = 1,
    ResourceRetirement = 2,
    ReceiverRetirement = 3,
    WorkerSocketIoRetirement = 4,
    WorkerEvidenceSealing = 5,
    ReceiverDescriptorRetirement = 6,
    ReceiverSlotRetirement = 7,
    ReceivePoolRetirement = 8,
    ReceiveReturnReceiverRetirement = 9,
    ReceiveReturnSenderRetirement = 10,
    ReceiveWait = 11,
    PacketProcessing = 12,
    PayloadPromotion = 13,
    PayloadReturn = 14,
    ObservabilityPublication = 15,
    ReturnCapabilityAcquisition = 16,
    RetainedPayloadConstruction = 17,
    HandshakeTransition = 18,
    RecoveryRetention = 19,
    RekeyTransition = 20,
    DeferredControl = 21,
    HandshakePreparation = 22,
    HandshakeReservation = 23,
    HandshakeStateCommit = 24,
    HandshakeControlSend = 25,
    HandshakePayloadInspection = 26,
    HandshakePayloadOwnership = 27,
    HandshakeDeadline = 28,
    HandshakeControlPreparation = 29,
    PipelineFlowLane = 30,
    PipelineSnapshot = 31,
    PipelineReceive = 32,
    PipelineReplay = 33,
    PipelineSocket = 34,
    PipelineSequence = 35,
    PipelineBeforeSend = 36,
    PipelineAfterSend = 37,
    StatsFinality = 38,
}

#[cfg(any(test, feature = "authority-audit"))]
impl WorkerAuditPhase {
    pub(crate) const fn from_wire(value: u64) -> Option<Self> {
        match value {
            value if value == Self::Serving as u64 => Some(Self::Serving),
            value if value == Self::ResourceRetirement as u64 => Some(Self::ResourceRetirement),
            value if value == Self::ReceiverRetirement as u64 => Some(Self::ReceiverRetirement),
            value if value == Self::WorkerSocketIoRetirement as u64 => {
                Some(Self::WorkerSocketIoRetirement)
            }
            value if value == Self::WorkerEvidenceSealing as u64 => {
                Some(Self::WorkerEvidenceSealing)
            }
            value if value == Self::ReceiverDescriptorRetirement as u64 => {
                Some(Self::ReceiverDescriptorRetirement)
            }
            value if value == Self::ReceiverSlotRetirement as u64 => {
                Some(Self::ReceiverSlotRetirement)
            }
            value if value == Self::ReceivePoolRetirement as u64 => {
                Some(Self::ReceivePoolRetirement)
            }
            value if value == Self::ReceiveReturnReceiverRetirement as u64 => {
                Some(Self::ReceiveReturnReceiverRetirement)
            }
            value if value == Self::ReceiveReturnSenderRetirement as u64 => {
                Some(Self::ReceiveReturnSenderRetirement)
            }
            value if value == Self::ReceiveWait as u64 => Some(Self::ReceiveWait),
            value if value == Self::PacketProcessing as u64 => Some(Self::PacketProcessing),
            value if value == Self::PayloadPromotion as u64 => Some(Self::PayloadPromotion),
            value if value == Self::PayloadReturn as u64 => Some(Self::PayloadReturn),
            value if value == Self::ObservabilityPublication as u64 => {
                Some(Self::ObservabilityPublication)
            }
            value if value == Self::ReturnCapabilityAcquisition as u64 => {
                Some(Self::ReturnCapabilityAcquisition)
            }
            value if value == Self::RetainedPayloadConstruction as u64 => {
                Some(Self::RetainedPayloadConstruction)
            }
            value if value == Self::HandshakeTransition as u64 => Some(Self::HandshakeTransition),
            value if value == Self::RecoveryRetention as u64 => Some(Self::RecoveryRetention),
            value if value == Self::RekeyTransition as u64 => Some(Self::RekeyTransition),
            value if value == Self::DeferredControl as u64 => Some(Self::DeferredControl),
            value if value == Self::HandshakePreparation as u64 => Some(Self::HandshakePreparation),
            value if value == Self::HandshakeReservation as u64 => Some(Self::HandshakeReservation),
            value if value == Self::HandshakeStateCommit as u64 => Some(Self::HandshakeStateCommit),
            value if value == Self::HandshakeControlSend as u64 => Some(Self::HandshakeControlSend),
            value if value == Self::HandshakePayloadInspection as u64 => {
                Some(Self::HandshakePayloadInspection)
            }
            value if value == Self::HandshakePayloadOwnership as u64 => {
                Some(Self::HandshakePayloadOwnership)
            }
            value if value == Self::HandshakeDeadline as u64 => Some(Self::HandshakeDeadline),
            value if value == Self::HandshakeControlPreparation as u64 => {
                Some(Self::HandshakeControlPreparation)
            }
            value if value == Self::PipelineFlowLane as u64 => Some(Self::PipelineFlowLane),
            value if value == Self::PipelineSnapshot as u64 => Some(Self::PipelineSnapshot),
            value if value == Self::PipelineReceive as u64 => Some(Self::PipelineReceive),
            value if value == Self::PipelineReplay as u64 => Some(Self::PipelineReplay),
            value if value == Self::PipelineSocket as u64 => Some(Self::PipelineSocket),
            value if value == Self::PipelineSequence as u64 => Some(Self::PipelineSequence),
            value if value == Self::PipelineBeforeSend as u64 => Some(Self::PipelineBeforeSend),
            value if value == Self::PipelineAfterSend as u64 => Some(Self::PipelineAfterSend),
            value if value == Self::StatsFinality as u64 => Some(Self::StatsFinality),
            _ => None,
        }
    }

    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::ResourceRetirement => "resource-retirement",
            Self::ReceiverRetirement => "receiver-retirement",
            Self::WorkerSocketIoRetirement => "worker-socket-I/O-retirement",
            Self::WorkerEvidenceSealing => "worker-evidence-sealing",
            Self::ReceiverDescriptorRetirement => "receiver-descriptor-retirement",
            Self::ReceiverSlotRetirement => "receiver-slot-retirement",
            Self::ReceivePoolRetirement => "receive-pool-retirement",
            Self::ReceiveReturnReceiverRetirement => "receive-return-receiver-retirement",
            Self::ReceiveReturnSenderRetirement => "receive-return-sender-retirement",
            Self::ReceiveWait => "receive-wait",
            Self::PacketProcessing => "packet-processing",
            Self::PayloadPromotion => "payload-promotion",
            Self::PayloadReturn => "payload-return",
            Self::ObservabilityPublication => "observability-publication",
            Self::ReturnCapabilityAcquisition => "return-capability-acquisition",
            Self::RetainedPayloadConstruction => "retained-payload-construction",
            Self::HandshakeTransition => "handshake-transition",
            Self::RecoveryRetention => "recovery-retention",
            Self::RekeyTransition => "rekey-transition",
            Self::DeferredControl => "deferred-control",
            Self::HandshakePreparation => "handshake-preparation",
            Self::HandshakeReservation => "handshake-reservation",
            Self::HandshakeStateCommit => "handshake-state-commit",
            Self::HandshakeControlSend => "handshake-control-send",
            Self::HandshakePayloadInspection => "handshake-payload-inspection",
            Self::HandshakePayloadOwnership => "handshake-payload-ownership",
            Self::HandshakeDeadline => "handshake-deadline",
            Self::HandshakeControlPreparation => "handshake-control-preparation",
            Self::PipelineFlowLane => "pipeline-flow-lane",
            Self::PipelineSnapshot => "pipeline-snapshot",
            Self::PipelineReceive => "pipeline-receive",
            Self::PipelineReplay => "pipeline-replay",
            Self::PipelineSocket => "pipeline-socket",
            Self::PipelineSequence => "pipeline-sequence",
            Self::PipelineBeforeSend => "pipeline-before-send",
            Self::PipelineAfterSend => "pipeline-after-send",
            Self::StatsFinality => "stats-finality",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum AuditTerminalReason {
    Completed,
    Failed,
    Panicked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) enum WorkerAuditInvariant {
    AuditProtocol,
    PipelineParticipation,
    OperationUnderAuthority,
    AllocationUnderAuthority,
    PayloadCopyUnderAuthority,
    EndpointNormalizationUnderAuthority,
    RefcountUnderAuthority,
    SharedRmwUnderAuthority,
    WorkerObservabilityIsolation,
    WorkerTerminal,
}

#[cfg(any(test, feature = "authority-audit"))]
impl WorkerAuditInvariant {
    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::AuditProtocol => "AUDIT-MULTITHREAD-AGGREGATION-001",
            Self::PipelineParticipation => "PIPELINE-PARTICIPATION-001",
            Self::OperationUnderAuthority => "HOTPATH-AUTH-001",
            Self::AllocationUnderAuthority => "HOTPATH-ALLOCATION-001",
            Self::PayloadCopyUnderAuthority => "HOTPATH-PAYLOAD-COPY-001",
            Self::EndpointNormalizationUnderAuthority => "HOTPATH-NORMALIZATION-001",
            Self::RefcountUnderAuthority => "REFCOUNT-OPERATION-001",
            Self::SharedRmwUnderAuthority => "ATOMIC-RMW-HOTPATH-001",
            Self::WorkerObservabilityIsolation => "WORKER-OBSERVABILITY-ISOLATION-001",
            Self::WorkerTerminal => "AUDIT-WORKER-REGISTRATION-001",
        }
    }

    pub(crate) const fn from_wire(value: u64) -> Option<Self> {
        match value {
            value if value == Self::AuditProtocol as u64 => Some(Self::AuditProtocol),
            value if value == Self::PipelineParticipation as u64 => {
                Some(Self::PipelineParticipation)
            }
            value if value == Self::OperationUnderAuthority as u64 => {
                Some(Self::OperationUnderAuthority)
            }
            value if value == Self::AllocationUnderAuthority as u64 => {
                Some(Self::AllocationUnderAuthority)
            }
            value if value == Self::PayloadCopyUnderAuthority as u64 => {
                Some(Self::PayloadCopyUnderAuthority)
            }
            value if value == Self::EndpointNormalizationUnderAuthority as u64 => {
                Some(Self::EndpointNormalizationUnderAuthority)
            }
            value if value == Self::RefcountUnderAuthority as u64 => {
                Some(Self::RefcountUnderAuthority)
            }
            value if value == Self::SharedRmwUnderAuthority as u64 => {
                Some(Self::SharedRmwUnderAuthority)
            }
            value if value == Self::WorkerObservabilityIsolation as u64 => {
                Some(Self::WorkerObservabilityIsolation)
            }
            value if value == Self::WorkerTerminal as u64 => Some(Self::WorkerTerminal),
            _ => None,
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
pub(crate) const fn worker_operation_violation_code(
    invariant: WorkerAuditInvariant,
    operation: OperationId,
) -> u64 {
    ((invariant as u64 + 1) << 16) | (operation as u64 + 1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "authority-audit"))]
#[repr(u8)]
#[must_use = "worker audit failures must be reported or explicitly handled"]
pub(crate) enum WorkerAuditFailureReasonV1 {
    AuthorityViolation = 1,
    UnclassifiedAuthorityViolation,
    RefcountOperation,
    Allocation,
    PayloadCopy,
    EndpointNormalization,
    DiagnosticCaptureBounds,
    StableAuthority,
    SharedRmw,
    NonSuccessTerminal,
    ReadinessCount,
    ForwardedExceedsCompleted,
    CompletedExceedsSend,
    AdmissionExceedsReceive,
}

#[cfg(any(test, feature = "authority-audit"))]
impl WorkerAuditFailureReasonV1 {
    pub(crate) const fn from_wire(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::AuthorityViolation),
            2 => Some(Self::UnclassifiedAuthorityViolation),
            3 => Some(Self::RefcountOperation),
            4 => Some(Self::Allocation),
            5 => Some(Self::PayloadCopy),
            6 => Some(Self::EndpointNormalization),
            7 => Some(Self::DiagnosticCaptureBounds),
            8 => Some(Self::StableAuthority),
            9 => Some(Self::SharedRmw),
            10 => Some(Self::NonSuccessTerminal),
            11 => Some(Self::ReadinessCount),
            12 => Some(Self::ForwardedExceedsCompleted),
            13 => Some(Self::CompletedExceedsSend),
            14 => Some(Self::AdmissionExceedsReceive),
            _ => None,
        }
    }

    pub(crate) const fn description(self) -> &'static str {
        match self {
            Self::AuthorityViolation => "worker audit record contains an authority violation",
            Self::UnclassifiedAuthorityViolation => {
                "worker audit record contains an unclassified authority violation"
            }
            Self::RefcountOperation => "worker audit record contains a forbidden refcount RMW",
            Self::Allocation => "worker audit record contains an allocation under packet authority",
            Self::PayloadCopy => {
                "worker audit record contains a payload copy under packet authority"
            }
            Self::EndpointNormalization => {
                "worker audit record contains a redundant endpoint normalization"
            }
            Self::DiagnosticCaptureBounds => {
                "worker diagnostic capture evidence exceeded its fixed receive/detail bounds"
            }
            Self::StableAuthority => {
                "worker audit record contains a forbidden stable-path authority"
            }
            Self::SharedRmw => "worker audit record contains a forbidden stable-path shared RMW",
            Self::NonSuccessTerminal => "worker audit record has a non-success terminal reason",
            Self::ReadinessCount => "worker audit readiness count is not exactly one",
            Self::ForwardedExceedsCompleted => {
                "forwarded packet count exceeds completed send stages"
            }
            Self::CompletedExceedsSend => "completed send stages exceed entered send stages",
            Self::AdmissionExceedsReceive => "packet admissions exceed completed receive stages",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) struct WorkerAuditValidationError {
    pub(crate) invariant: WorkerAuditInvariant,
    pub(crate) operation: Option<OperationId>,
    pub(crate) allocation_phase: Option<WorkerAuditPhase>,
    pub(crate) violation_code: u64,
    pub(crate) reason: WorkerAuditFailureReasonV1,
    /// Readiness, receive, admission, entered send, completed send, forwarded.
    pub(crate) participation_counts: [u64; 6],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) enum WorkerAuditAggregationError {
    Registry(&'static str),
    Count {
        expected: usize,
        actual: usize,
    },
    DuplicateExpectedIdentity(WorkerAuditIdentity),
    MissingExpectedIdentity(WorkerAuditIdentity),
    UnexpectedIdentity(WorkerAuditIdentity),
    Worker {
        identity: WorkerAuditIdentity,
        error: WorkerAuditValidationError,
    },
}

#[cfg(any(test, feature = "authority-audit"))]
impl fmt::Display for WorkerAuditAggregationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registry(reason) => formatter.write_str(reason),
            Self::Count { expected, actual } => write!(
                formatter,
                "forwarding worker audit record count did not match successful registrations: expected={expected} actual={actual}"
            ),
            Self::DuplicateExpectedIdentity(identity) => write!(
                formatter,
                "forwarding worker identity was expected twice: worker={} direction={:?}",
                identity.worker, identity.direction
            ),
            Self::MissingExpectedIdentity(identity) => write!(
                formatter,
                "expected forwarding worker record is missing: worker={} direction={:?}",
                identity.worker, identity.direction
            ),
            Self::UnexpectedIdentity(identity) => write!(
                formatter,
                "unexpected forwarding worker record was published: worker={} direction={:?}",
                identity.worker, identity.direction
            ),
            Self::Worker { identity, error } => write!(
                formatter,
                "worker={} direction={:?}: {error}",
                identity.worker, identity.direction
            ),
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
impl fmt::Display for WorkerAuditValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invariant={} operation={:?} allocation_phase={:?}: {}; participation_counts={:?}",
            self.invariant.wire_name(),
            self.operation,
            self.allocation_phase,
            self.reason.description(),
            self.participation_counts,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "authority-audit"))]
pub(crate) struct AuditThreadRecord {
    pub(crate) identity: WorkerAuditIdentity,
    pub(crate) ready_count: u64,
    pub(crate) admission_count: u64,
    pub(crate) pipeline_stages: [u64; 8],
    pub(crate) packet_count: u64,
    pub(crate) allocations: u64,
    pub(crate) payload_copies: u64,
    pub(crate) endpoint_normalizations: u64,
    pub(crate) observability: WorkerObservabilityAuditV1,
    pub(crate) authority_acquisitions: [u64; AuthorityId::COUNT],
    pub(crate) operation_counts: [u64; OperationId::COUNT],
    pub(crate) shared_rmws: [u64; AuthorityId::COUNT],
    pub(crate) protocol_rmws: [u64; AtomicProtocolId::COUNT],
    pub(crate) wait_counts: [u64; WaitId::COUNT],
    pub(crate) forbidden_refcount_rmws: u64,
    pub(crate) forbidden_authority_acquisitions: u64,
    pub(crate) forbidden_shared_rmws: u64,
    pub(crate) allocation_violations_by_authority: [u64; AuthorityId::COUNT],
    pub(crate) violation_code: u64,
    pub(crate) violation_invariant: Option<WorkerAuditInvariant>,
    pub(crate) violation_operation: Option<OperationId>,
    pub(crate) terminal_reason: AuditTerminalReason,
}

#[cfg(any(test, feature = "authority-audit"))]
impl AuditThreadRecord {
    pub(crate) fn first_allocation_phase(&self) -> Option<WorkerAuditPhase> {
        const WORKER_ALLOCATION_FAILURE_CLASS: u64 = 3_u64 << 62;
        const FAILURE_CLASS_MASK: u64 = 3_u64 << 62;
        (self.violation_code & FAILURE_CLASS_MASK == WORKER_ALLOCATION_FAILURE_CLASS)
            .then(|| WorkerAuditPhase::from_wire(self.violation_code & u64::from(u8::MAX)))
            .flatten()
    }

    pub(crate) fn receive_stage_count(&self) -> u64 {
        self.pipeline_stages[2]
    }

    pub(crate) fn admission_stage_count(&self) -> u64 {
        self.admission_count
    }

    pub(crate) fn send_stage_count(&self) -> u64 {
        self.pipeline_stages[6]
    }

    pub(crate) fn completed_packet_count(&self) -> u64 {
        self.pipeline_stages[7]
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn authority_acquisition_count(&self) -> u64 {
        self.authority_acquisitions
            .iter()
            .copied()
            .fold(0_u64, u64::saturating_add)
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn shared_rmw_count(&self) -> u64 {
        self.shared_rmws
            .iter()
            .copied()
            .fold(0_u64, u64::saturating_add)
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn wait_cycle_count(&self) -> u64 {
        self.wait_counts
            .iter()
            .copied()
            .fold(0_u64, u64::saturating_add)
    }

    pub(crate) fn forbidden_authority_acquisition_count(&self) -> u64 {
        self.forbidden_authority_acquisitions
    }

    pub(crate) fn forbidden_shared_rmw_count(&self) -> u64 {
        self.forbidden_shared_rmws
    }

    pub(crate) fn refcount_operation_count(&self) -> u64 {
        self.forbidden_refcount_rmws
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn allocation_authority_mask(&self) -> u64 {
        self.allocation_violations_by_authority
            .iter()
            .enumerate()
            .fold(0_u64, |mask, (index, count)| {
                if *count == 0 {
                    mask
                } else {
                    mask | (1_u64 << index)
                }
            })
    }

    pub(crate) fn validate(&self) -> Result<(), WorkerAuditValidationError> {
        let failure = |invariant, operation, reason| WorkerAuditValidationError {
            invariant,
            operation,
            allocation_phase: self.first_allocation_phase(),
            violation_code: self.violation_code,
            reason,
            participation_counts: [
                self.ready_count,
                self.receive_stage_count(),
                self.admission_stage_count(),
                self.send_stage_count(),
                self.completed_packet_count(),
                self.packet_count,
            ],
        };
        if let Some(invariant) = self.violation_invariant {
            return Err(failure(
                invariant,
                self.violation_operation,
                WorkerAuditFailureReasonV1::AuthorityViolation,
            ));
        }
        if self.violation_code != 0 {
            return Err(failure(
                WorkerAuditInvariant::AuditProtocol,
                self.violation_operation,
                WorkerAuditFailureReasonV1::UnclassifiedAuthorityViolation,
            ));
        }
        if self.refcount_operation_count() != 0 {
            return Err(failure(
                WorkerAuditInvariant::RefcountUnderAuthority,
                self.violation_operation,
                WorkerAuditFailureReasonV1::RefcountOperation,
            ));
        }
        if self.allocations != 0 {
            return Err(failure(
                WorkerAuditInvariant::AllocationUnderAuthority,
                Some(OperationId::Allocator),
                WorkerAuditFailureReasonV1::Allocation,
            ));
        }
        if self.payload_copies != 0 {
            return Err(failure(
                WorkerAuditInvariant::PayloadCopyUnderAuthority,
                None,
                WorkerAuditFailureReasonV1::PayloadCopy,
            ));
        }
        if self.endpoint_normalizations != 0 {
            return Err(failure(
                WorkerAuditInvariant::EndpointNormalizationUnderAuthority,
                None,
                WorkerAuditFailureReasonV1::EndpointNormalization,
            ));
        }
        if self.observability.diagnostic_capture_copies > self.receive_stage_count()
            || self.observability.diagnostic_capture_bytes
                > self
                    .observability
                    .diagnostic_capture_copies
                    .saturating_mul(PACKET_DETAIL_BYTES as u64)
        {
            return Err(failure(
                WorkerAuditInvariant::WorkerObservabilityIsolation,
                Some(OperationId::DiagnosticTryPublish),
                WorkerAuditFailureReasonV1::DiagnosticCaptureBounds,
            ));
        }
        if self.forbidden_authority_acquisition_count() != 0 {
            return Err(failure(
                WorkerAuditInvariant::OperationUnderAuthority,
                self.violation_operation,
                WorkerAuditFailureReasonV1::StableAuthority,
            ));
        }
        if self.forbidden_shared_rmw_count() != 0 {
            return Err(failure(
                WorkerAuditInvariant::SharedRmwUnderAuthority,
                self.violation_operation,
                WorkerAuditFailureReasonV1::SharedRmw,
            ));
        }
        if self.terminal_reason != AuditTerminalReason::Completed {
            return Err(failure(
                WorkerAuditInvariant::WorkerTerminal,
                None,
                WorkerAuditFailureReasonV1::NonSuccessTerminal,
            ));
        }
        if self.ready_count != 1 {
            return Err(failure(
                WorkerAuditInvariant::PipelineParticipation,
                None,
                WorkerAuditFailureReasonV1::ReadinessCount,
            ));
        }
        let participation_failure = if self.packet_count > self.completed_packet_count() {
            Some(WorkerAuditFailureReasonV1::ForwardedExceedsCompleted)
        } else if self.completed_packet_count() > self.send_stage_count() {
            Some(WorkerAuditFailureReasonV1::CompletedExceedsSend)
        } else if self.admission_stage_count() > self.receive_stage_count() {
            Some(WorkerAuditFailureReasonV1::AdmissionExceedsReceive)
        } else {
            None
        };
        if let Some(reason) = participation_failure {
            return Err(failure(
                WorkerAuditInvariant::PipelineParticipation,
                None,
                reason,
            ));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "authority-audit"))]
struct AuditWorkerPayload {
    identity: Option<WorkerAuditIdentity>,
    record: Option<AuditThreadRecord>,
}

#[cfg(any(test, feature = "authority-audit"))]
struct AuditWorkerPayloadStore(super::AuthorityMutex<RuntimeSupervisorV1, AuditWorkerPayload>);

#[cfg(any(test, feature = "authority-audit"))]
impl AuditSlotPayload<WorkerAuditIdentity, AuditThreadRecord> for AuditWorkerPayloadStore {
    fn install_identity(&self, identity: WorkerAuditIdentity) -> Result<(), &'static str> {
        let mut payload = self
            .0
            .lock()
            .map_err(|_| "worker audit identity lock was poisoned")?;
        if payload.identity.is_some() || payload.record.is_some() {
            payload.terminal_release();
            return Err("worker audit slot payload was installed twice");
        }
        payload.identity = Some(identity);
        payload.terminal_release();
        Ok(())
    }

    fn clear_identity(&self) {
        if let Ok(mut payload) = self.0.lock() {
            payload.identity = None;
            payload.terminal_release();
        }
    }

    fn identity_matches(&self, identity: WorkerAuditIdentity) -> Result<bool, &'static str> {
        let payload = self
            .0
            .lock()
            .map_err(|_| "worker audit identity lock was poisoned")?;
        let matches = payload.identity == Some(identity) && payload.record.is_none();
        payload.terminal_release();
        Ok(matches)
    }

    fn install_record(&self, record: AuditThreadRecord) -> Result<(), &'static str> {
        let mut payload = self
            .0
            .lock()
            .map_err(|_| "worker audit record lock was poisoned")?;
        if payload.identity.is_none() || payload.record.replace(record).is_some() {
            payload.terminal_release();
            return Err("worker audit record was published twice");
        }
        payload.terminal_release();
        Ok(())
    }

    fn terminal_record(&self) -> Result<Option<AuditThreadRecord>, &'static str> {
        let payload = self
            .0
            .lock()
            .map_err(|_| "worker audit record lock was poisoned")?;
        let record = payload.record;
        payload.terminal_release();
        Ok(record)
    }
}

#[cfg(any(test, feature = "authority-audit"))]
#[repr(align(128))]
struct AuditWorkerSlot {
    publication: AuditSlotPublicationV1<
        super::AuthorityAtomic<RuntimeSupervisorV1, std::sync::atomic::AtomicU8>,
        AuditWorkerPayloadStore,
        WorkerAuditIdentity,
        AuditThreadRecord,
    >,
}

#[cfg(any(test, feature = "authority-audit"))]
impl AuditWorkerSlot {
    fn new() -> Self {
        let instance = AuthorityInstance::singleton(AuthorityId::RuntimeSupervisorV1);
        Self {
            publication: AuditSlotPublicationV1::new(
                AuthorityAtomic::new_u8(AUDIT_UNCLAIMED, AtomicProtocolId::AuditSlotPublication),
                AuditWorkerPayloadStore(AuthorityMutex::new(
                    AuditWorkerPayload {
                        identity: None,
                        record: None,
                    },
                    instance,
                )),
            ),
        }
    }
}

#[must_use = "registered audit ownership must enter execution or be abandoned"]
pub(crate) struct RegisteredAuditWorker {
    #[cfg(any(test, feature = "authority-audit"))]
    slot: Option<ManuallyDrop<std::sync::Arc<AuditWorkerSlot>>>,
    #[cfg(any(test, feature = "authority-audit"))]
    identity: WorkerAuditIdentity,
    armed: bool,
}

#[must_use = "running audit ownership must publish its terminal record"]
pub(crate) struct RunningAuditWorker {
    #[cfg(any(test, feature = "authority-audit"))]
    slot: Option<ManuallyDrop<std::sync::Arc<AuditWorkerSlot>>>,
    armed: bool,
}

impl RegisteredAuditWorker {
    pub(crate) fn begin(mut self) -> Result<RunningAuditWorker, &'static str> {
        #[cfg(any(test, feature = "authority-audit"))]
        let slot = self
            .slot
            .take()
            .ok_or("registered worker audit slot ownership is missing")?;
        #[cfg(any(test, feature = "authority-audit"))]
        if let Err(error) = slot.publication.begin(self.identity) {
            let _abandoned = slot.publication.abandon();
            self.armed = false;
            drop(ManuallyDrop::into_inner(slot));
            return Err(error);
        }
        #[cfg(any(test, feature = "authority-audit"))]
        let running = RunningAuditWorker {
            slot: Some(slot),
            armed: true,
        };
        self.armed = false;
        #[cfg(any(test, feature = "authority-audit"))]
        begin_worker(self.identity);
        #[cfg(any(test, feature = "authority-audit"))]
        return Ok(running);
        #[cfg(not(any(test, feature = "authority-audit")))]
        Ok(RunningAuditWorker { armed: true })
    }
}

impl Drop for RegisteredAuditWorker {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-worker-audit-registeredauditworker-drop|drop"]
    fn drop(&mut self) {
        #[cfg(any(test, feature = "authority-audit"))]
        if self.armed
            && let Some(slot) = self.slot.as_ref()
            && !slot.publication.abandon()
        {
            #[cfg(not(test))]
            super::latch_emergency_failure_code(super::audit_slot_emergency_failure_code(2));
        }
    }
}

impl RunningAuditWorker {
    pub(crate) fn bind_thread_evidence<'terminal, 'shutdown>(
        self,
        evidence: &'terminal ThreadTerminalEvidenceV1<'shutdown>,
    ) -> BoundRunningAuditSealV1<'terminal, 'shutdown> {
        BoundRunningAuditSealV1 {
            worker: self,
            evidence,
        }
    }

    #[cfg(test)]
    pub(crate) fn seal_completed_for_test(self) -> Result<(), &'static str> {
        self.seal_completed()
    }

    fn seal_completed(self) -> Result<(), &'static str> {
        #[cfg(any(test, feature = "authority-audit"))]
        return self.seal_record(seal_worker_completed()?);
        #[cfg(not(any(test, feature = "authority-audit")))]
        {
            acknowledge_unavailable_target_input(AuditTerminalReason::Completed);
            self.seal_without_record()
        }
    }

    fn seal_failed(self) -> Result<(), &'static str> {
        #[cfg(any(test, feature = "authority-audit"))]
        return self.seal_record(seal_worker_failed()?);
        #[cfg(not(any(test, feature = "authority-audit")))]
        {
            acknowledge_unavailable_target_input(AuditTerminalReason::Failed);
            self.seal_without_record()
        }
    }

    fn seal_panicked(self) -> Result<(), &'static str> {
        #[cfg(any(test, feature = "authority-audit"))]
        return self.seal_record(seal_worker_panicked()?);
        #[cfg(not(any(test, feature = "authority-audit")))]
        {
            acknowledge_unavailable_target_input(AuditTerminalReason::Panicked);
            self.seal_without_record()
        }
    }

    #[cfg(any(test, feature = "authority-audit"))]
    fn seal_record(mut self, record: AuditThreadRecord) -> Result<(), &'static str> {
        let slot = self
            .slot
            .take()
            .ok_or("running worker audit slot ownership is missing")?;
        let result = slot.publication.seal(record);
        if result.is_err() {
            let _abandoned = slot.publication.abandon();
        }
        self.armed = false;
        drop(ManuallyDrop::into_inner(slot));
        result
    }

    #[cfg(not(any(test, feature = "authority-audit")))]
    fn seal_without_record(mut self) -> Result<(), &'static str> {
        self.armed = false;
        Ok(())
    }
}

/// Exact worker-audit owner bound to the terminal evidence for the same
/// supervised execution before either terminal transition can run.
#[must_use = "bound worker audit evidence must be sealed"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundRunningAuditSealV1<'terminal, 'shutdown> {
    worker: RunningAuditWorker,
    evidence: &'terminal ThreadTerminalEvidenceV1<'shutdown>,
}

impl BoundRunningAuditSealV1<'_, '_> {
    pub(crate) fn execute(self) -> Result<(), &'static str> {
        match self.evidence.outcome() {
            Completed => self.worker.seal_completed(),
            Failed(_) => self.worker.seal_failed(),
            Panicked(_) => self.worker.seal_panicked(),
        }
    }
}

impl Drop for RunningAuditWorker {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-worker-audit-runningauditworker-drop|drop"]
    fn drop(&mut self) {
        #[cfg(any(test, feature = "authority-audit"))]
        if self.armed
            && let Some(slot) = self.slot.as_ref()
        {
            // Abandonment always publishes the same failure identity. The
            // publication result may diagnose the core in tests, but cannot
            // select a different terminal outcome during unwinding.
            let _abandoned = slot.publication.abandon();
            #[cfg(all(feature = "authority-audit", not(test)))]
            super::latch_emergency_failure_code(super::audit_slot_emergency_failure_code(1));
            #[cfg(test)]
            acknowledge_unavailable_target_input(_abandoned);
        }
    }
}
