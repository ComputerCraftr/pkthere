use crate::flow_state::FlowAuthorityError;
use crate::flow_state::FlowTopologyError;
use crate::net::managed_socket::ManagedSocketError;
use crate::net::managed_socket::ManagedSocketError::InvalidTransition;
use crate::net::managed_socket::ManagedSocketError::TopologyBusy;
use crate::net::managed_socket::ManagedSocketError::TopologyQuiescenceLost;
use crate::net::managed_socket::ManagedSocketError::TopologyReservationLost;
use std::fmt;
use std::io;

use super::StateVersion;
use crate::net::sock_mgr::transaction_lock::ReservationError;
use crate::runtime_support::FailureClass;
use crate::runtime_support::RuntimeFailure;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManagerFailureCode {
    FlowTopologyReservation,
    FlowTopologyAdvance,
    FlowSessionCommit,
    ListenerTopologyMissing,
    ListenerTransition,
    ListenerRetirement,
    ListenerReplacementInvariant,
    ProtocolReset,
    VersionCapacityMissing,
    ReresolutionPlanChanged,
}

impl ManagerFailureCode {
    const fn diagnostic_code(self) -> u64 {
        match self {
            Self::FlowTopologyReservation => 1,
            Self::FlowTopologyAdvance => 2,
            Self::FlowSessionCommit => 3,
            Self::ListenerTopologyMissing => 4,
            Self::ListenerTransition => 5,
            Self::ListenerRetirement => 6,
            Self::ListenerReplacementInvariant => 7,
            Self::ProtocolReset => 8,
            Self::VersionCapacityMissing => 9,
            Self::ReresolutionPlanChanged => 10,
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::FlowTopologyReservation => "could not reserve flow-topology visibility",
            Self::FlowTopologyAdvance => "could not advance flow-topology transaction",
            Self::FlowSessionCommit => "could not commit flow session state",
            Self::ListenerTopologyMissing => "listener topology reservation is missing",
            Self::ListenerTransition => "listener association transition failed",
            Self::ListenerRetirement => "listener descriptor retirement failed",
            Self::ListenerReplacementInvariant => {
                "listener replacement retained an invalid descriptor state"
            }
            Self::ProtocolReset => "client-flow protocol reset failed",
            Self::VersionCapacityMissing => "prechecked manager version capacity is missing",
            Self::ReresolutionPlanChanged => {
                "re-resolution plan changed before manager publication"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ManagerRecoveryFailure {
    ReplacementRollback,
    RetiredTopologyFinalization,
    FailedTopologyFinalization,
    UntouchedTopologyRollback,
    ListenerReplacement,
}

impl ManagerRecoveryFailure {
    const fn mask(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManagerFailureMessage {
    code: ManagerFailureCode,
    os_error: Option<i32>,
    socket_detail: u8,
    recovery_failures: u8,
}

impl ManagerFailureMessage {
    pub(crate) const fn new(code: ManagerFailureCode) -> Self {
        Self {
            code,
            os_error: None,
            socket_detail: 0,
            recovery_failures: 0,
        }
    }

    pub(crate) fn with_io_error(code: ManagerFailureCode, source: &io::Error) -> Self {
        let mut os_error = None;
        let mut socket_detail = 0;
        let mut current: Option<&(dyn std::error::Error + 'static)> = Some(source);
        // Foreign error sources may be cyclic. Bound diagnostic traversal
        // even when the underlying failure does not have a finite chain.
        for _ in 0..16 {
            let Some(error) = current else { break };
            if let Some(io_error) = error.downcast_ref::<io::Error>() {
                os_error = os_error.or_else(|| io_error.raw_os_error());
            }
            if let Some(socket_error) = error.downcast_ref::<ManagedSocketError>() {
                socket_detail = match socket_error {
                    ManagedSocketError::TopologyBusy { .. } => 1,
                    ManagedSocketError::TopologyReservationLost { .. } => 2,
                    ManagedSocketError::TopologyQuiescenceLost { .. } => 3,
                    ManagedSocketError::InvalidTransition { .. } => 4,
                    ManagedSocketError::DescriptorOwnershipLost { .. } => 5,
                    ManagedSocketError::DisconnectUnchanged { .. } => 6,
                    ManagedSocketError::DisconnectChangedUnexpectedly { .. } => 7,
                    ManagedSocketError::DisconnectIndeterminate { .. } => 8,
                    ManagedSocketError::Syscall { .. } => 9,
                    ManagedSocketError::NonblockingSetup(_) => 10,
                    ManagedSocketError::PeerInspection(_) => 11,
                    _ => 15,
                };
            }
            current = if let Some(io_error) = error.downcast_ref::<io::Error>() {
                io_error.get_ref().map(|inner| inner as _)
            } else {
                error.source()
            };
        }
        Self {
            code,
            os_error,
            socket_detail,
            recovery_failures: 0,
        }
    }

    pub(super) fn record_recovery_failure(&mut self, failure: ManagerRecoveryFailure) {
        self.recovery_failures |= failure.mask();
    }
}

impl fmt::Display for ManagerFailureMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.description())?;
        if let Some(code) = self.os_error {
            write!(formatter, " (os error {code})")?;
        }
        if self.recovery_failures != 0 {
            write!(
                formatter,
                "; recovery failure mask 0x{:02x}",
                self.recovery_failures
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoveryOutcome {
    NotRequired,
    Restored,
    Replaced,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransactionLeg {
    Listener,
    Upstream,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TransactionJournalEntry {
    pub(crate) socket_slot: u32,
    pub(crate) leg: TransactionLeg,
    pub(crate) transition_attempted: bool,
    pub(crate) transition_completed: bool,
    pub(crate) recovery: RecoveryOutcome,
    pub(crate) forced_replacement: bool,
    pub(crate) recovery_version: Option<StateVersion>,
}

#[derive(Debug)]
pub(crate) enum ManagerError {
    Runtime(RuntimeFailure),
    Io {
        operation: &'static str,
        source: io::Error,
    },
    Contention {
        operation: &'static str,
    },
    VersionExhausted {
        current: StateVersion,
    },
    VersionPublicationFailed {
        expected: StateVersion,
        actual: Option<StateVersion>,
    },
    Reservation {
        operation: &'static str,
        cause: ReservationError,
    },
    FlowTopology {
        operation: &'static str,
        cause: FlowTopologyError,
    },
    FlowAuthority {
        operation: &'static str,
        cause: FlowAuthorityError,
    },
    Poisoned {
        authority: &'static str,
    },
    TransactionFailed {
        operation: &'static str,
        cause: ManagerFailureMessage,
        journal: Vec<TransactionJournalEntry>,
    },
}

impl ManagerError {
    pub(crate) const fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }

    pub(crate) const fn contention(operation: &'static str) -> Self {
        Self::Contention { operation }
    }

    pub(crate) const fn operation(&self) -> &'static str {
        match self {
            Self::Runtime(_) => "consume worker runtime failure",
            Self::Io { operation, .. }
            | Self::Contention { operation }
            | Self::Reservation { operation, .. }
            | Self::FlowTopology { operation, .. }
            | Self::FlowAuthority { operation, .. }
            | Self::TransactionFailed { operation, .. } => operation,
            Self::VersionExhausted { .. } => "exhaust socket-manager version",
            Self::VersionPublicationFailed { .. } => "publish socket-manager version",
            Self::Poisoned { .. } => "enter socket-manager authority",
        }
    }

    pub(crate) fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io { source, .. } => source.raw_os_error(),
            _ => None,
        }
    }

    pub(crate) fn transaction_failed(
        operation: &'static str,
        code: ManagerFailureCode,
        journal: Vec<TransactionJournalEntry>,
    ) -> Self {
        Self::TransactionFailed {
            operation,
            cause: ManagerFailureMessage::new(code),
            journal,
        }
    }

    pub(crate) fn class(&self) -> FailureClass {
        match self {
            Self::Runtime(_)
            | Self::VersionExhausted { .. }
            | Self::VersionPublicationFailed { .. }
            | Self::Poisoned { .. }
            | Self::TransactionFailed { .. } => FailureClass::FatalInvariant,
            Self::Contention { .. } => FailureClass::RetryableContention,
            Self::Reservation { cause, .. } => cause.class(),
            Self::FlowTopology { cause, .. } => cause.class(),
            Self::FlowAuthority { cause, .. } => cause.class(),
            Self::Io { source, .. } => {
                let mut current: Option<&(dyn std::error::Error + 'static)> =
                    source.get_ref().map(|error| error as _);
                while let Some(error) = current {
                    if let Some(socket_error) = error.downcast_ref::<ManagedSocketError>() {
                        if socket_error.is_retryable_topology_contention() {
                            return FailureClass::RetryableContention;
                        }
                        if socket_error.is_fatal_topology_invariant() {
                            return FailureClass::FatalInvariant;
                        }
                    }
                    current = error.source();
                }
                FailureClass::OperationFailed
            }
        }
    }

    pub(crate) fn diagnostic_code(&self) -> u64 {
        match self {
            Self::Runtime(_) => 800,
            Self::Io { source, .. } => {
                let mut current: Option<&(dyn std::error::Error + 'static)> =
                    source.get_ref().map(|error| error as _);
                while let Some(error) = current {
                    if let Some(socket_error) = error.downcast_ref::<ManagedSocketError>() {
                        return match socket_error {
                            TopologyBusy { .. } => 101,
                            TopologyReservationLost { .. } => 102,
                            InvalidTransition { .. } => 103,
                            TopologyQuiescenceLost { .. } => 104,
                            _ => 199,
                        };
                    }
                    current = error.source();
                }
                100
            }
            Self::Contention { .. } => 150,
            Self::VersionExhausted { .. } => 201,
            Self::VersionPublicationFailed { .. } => 202,
            Self::Reservation { .. } => 300,
            Self::FlowTopology { .. } => 400,
            Self::FlowAuthority { .. } => 500,
            Self::Poisoned { .. } => 600,
            // The low ten bits preserve the existing manager category. Higher
            // bits retain the nested managed-socket category and signed OS
            // error without formatting or allocating on this failure path.
            Self::TransactionFailed { cause, .. } => {
                let os_error = cause
                    .os_error
                    .map_or(0, |code| u64::from(u32::from_ne_bytes(code.to_ne_bytes())));
                700 + cause.code.diagnostic_code()
                    + (u64::from(cause.socket_detail) << 10)
                    + (os_error << 16)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_fatal_topology_invariant(&self) -> bool {
        self.class().is_fatal()
    }
}

impl fmt::Display for ManagerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(failure) => failure.fmt(formatter),
            Self::Io { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::Contention { operation } => {
                write!(formatter, "{operation}: retryable contention")
            }
            Self::VersionExhausted { current } => {
                write!(formatter, "socket-manager version {current} is exhausted")
            }
            Self::VersionPublicationFailed { expected, actual } => match actual {
                Some(actual) => write!(
                    formatter,
                    "socket-manager version publication expected {expected}, observed {actual}"
                ),
                None => write!(
                    formatter,
                    "socket-manager version publication wrapped after prechecking {expected}"
                ),
            },
            Self::Reservation { operation, cause } => {
                write!(formatter, "{operation}: {cause}")
            }
            Self::FlowTopology { operation, cause } => {
                write!(formatter, "{operation}: {cause}")
            }
            Self::FlowAuthority { operation, cause } => {
                write!(formatter, "{operation}: {cause}")
            }
            Self::Poisoned { authority } => {
                write!(formatter, "{authority} authority lock is poisoned")
            }
            Self::TransactionFailed {
                operation,
                cause,
                journal,
            } => write!(
                formatter,
                "{operation} failed: {cause}; recovery journal: {journal:?}"
            ),
        }
    }
}

impl std::error::Error for ManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(failure) => Some(failure),
            Self::Io { source, .. } => Some(source),
            Self::FlowTopology { cause, .. } => Some(cause),
            Self::FlowAuthority { cause, .. } => Some(cause),
            Self::VersionExhausted { .. }
            | Self::VersionPublicationFailed { .. }
            | Self::Contention { .. }
            | Self::Reservation { .. }
            | Self::Poisoned { .. }
            | Self::TransactionFailed { .. } => None,
        }
    }
}

impl From<ReservationError> for ManagerError {
    fn from(cause: ReservationError) -> Self {
        Self::Reservation {
            operation: "validate client-flow reservation",
            cause,
        }
    }
}

impl From<FlowAuthorityError> for ManagerError {
    fn from(cause: FlowAuthorityError) -> Self {
        Self::FlowAuthority {
            operation: "publish client-flow authority",
            cause,
        }
    }
}
#[cfg(test)]
mod error_unit_tests {
    use super::{ManagerError, ManagerFailureCode, ManagerFailureMessage};
    use crate::allocation_test_support::count_allocations;
    use crate::net::managed_socket::{AssociationOperation, ManagedSocketError};
    use crate::net::sock_mgr::StateVersion;
    use crate::net::sock_mgr::manager_reresolve::grouped_topology_reservation_error;
    use crate::net::sock_mgr::transaction_lock::ReservationError;
    use crate::runtime_support::FailureClass;
    use crate::runtime_support::RuntimeFailure;
    use std::io;

    #[test]
    fn listener_failure_preserves_nested_socket_and_os_diagnostics() {
        let source = io::Error::other(io::Error::other(ManagedSocketError::NonblockingSetup(
            io::Error::from_raw_os_error(98),
        )));
        let cause =
            ManagerFailureMessage::with_io_error(ManagerFailureCode::ListenerTransition, &source);
        let error = ManagerError::TransactionFailed {
            operation: "clear shared client flow",
            cause,
            journal: Vec::new(),
        };
        assert_eq!(error.diagnostic_code(), 705 + (10 << 10) + (98 << 16));
        assert_eq!(error.class(), FailureClass::FatalInvariant);
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|causal-runtime-failure-manager-context"]
    fn causal_runtime_failure_keeps_identity_without_heap_boxing() {
        let cause = RuntimeFailure::fatal_static("failed exact deferred-control publication");
        let (wrapped, allocations) = count_allocations(|| ManagerError::Runtime(cause));
        assert_eq!(allocations, 0);
        assert_eq!(wrapped.class(), FailureClass::FatalInvariant);
        let ManagerError::Runtime(observed) = wrapped else {
            panic!("runtime failure changed category");
        };
        assert_eq!(observed, cause);
    }

    #[test]
    fn topology_quiescence_failure_remains_typed_through_manager_context() {
        let error = ManagerError::io(
            "reserve topology",
            io::Error::other(ManagedSocketError::TopologyQuiescenceLost {
                operation: AssociationOperation::Replace,
                active_io: 1,
                epoch: 7,
            }),
        );
        assert!(error.is_fatal_topology_invariant());
    }

    #[test]
    fn active_io_topology_contention_remains_retryable_through_manager_context() {
        let error = ManagerError::io(
            "reserve topology",
            io::Error::other(ManagedSocketError::TopologyBusy {
                operation: AssociationOperation::Replace,
                epoch: 8,
            }),
        );
        assert_eq!(error.class(), FailureClass::RetryableContention);
        assert!(!error.is_fatal_topology_invariant());
    }

    #[test]
    fn receiver_publication_contention_is_not_erased_into_generic_io() {
        let error = ManagerError::contention("precheck managed receiver publication");
        assert_eq!(error.class(), FailureClass::RetryableContention);
        assert_eq!(error.diagnostic_code(), 150);
    }

    #[test]
    fn grouped_topology_busy_without_rollback_failure_remains_retryable() {
        let error = grouped_topology_reservation_error(
            "reserve grouped upstream topology",
            ManagedSocketError::TopologyBusy {
                operation: AssociationOperation::Reconnect,
                epoch: 9,
            },
            None,
        );
        assert_eq!(error.class(), FailureClass::RetryableContention);
    }

    #[test]
    fn grouped_topology_busy_with_rollback_failure_is_fatal() {
        let error = grouped_topology_reservation_error(
            "reserve grouped upstream topology",
            ManagedSocketError::TopologyBusy {
                operation: AssociationOperation::Reconnect,
                epoch: 9,
            },
            Some(ManagedSocketError::TopologyReservationLost {
                operation: AssociationOperation::Reconnect,
            }),
        );
        assert_eq!(error.class(), FailureClass::FatalInvariant);
    }

    #[test]
    fn ordinary_resolution_error_remains_retryable() {
        let error = ManagerError::io(
            "resolve upstream",
            io::Error::new(io::ErrorKind::AddrNotAvailable, "unavailable"),
        );
        assert!(!error.is_fatal_topology_invariant());
    }

    #[test]
    fn every_manager_error_variant_has_an_explicit_failure_class() {
        assert_eq!(
            ManagerError::io(
                "resolve upstream",
                io::Error::new(io::ErrorKind::AddrNotAvailable, "unavailable"),
            )
            .class(),
            FailureClass::OperationFailed
        );
        assert_eq!(
            ManagerError::contention("precheck managed receiver publication").class(),
            FailureClass::RetryableContention
        );
        assert_eq!(
            ManagerError::Reservation {
                operation: "reserve",
                cause: ReservationError::TimedOut,
            }
            .class(),
            FailureClass::RetryableContention
        );
        assert_eq!(
            ManagerError::Reservation {
                operation: "reserve",
                cause: ReservationError::Shutdown,
            }
            .class(),
            FailureClass::Shutdown
        );
        assert_eq!(
            ManagerError::Reservation {
                operation: "reserve",
                cause: ReservationError::OwnershipLost,
            }
            .class(),
            FailureClass::FatalInvariant
        );
        assert_eq!(
            ManagerError::FlowTopology {
                operation: "read",
                cause: crate::flow_state::FlowTopologyError::Busy,
            }
            .class(),
            FailureClass::RetryableContention
        );
        assert_eq!(
            ManagerError::FlowTopology {
                operation: "read",
                cause: crate::flow_state::FlowTopologyError::Poisoned,
            }
            .class(),
            FailureClass::FatalInvariant
        );
        assert_eq!(
            ManagerError::FlowAuthority {
                operation: "publish",
                cause: crate::flow_state::FlowAuthorityError::Reservation(
                    ReservationError::OwnershipLost,
                ),
            }
            .class(),
            FailureClass::FatalInvariant
        );
        for error in [
            ManagerError::VersionExhausted {
                current: StateVersion::INITIAL,
            },
            ManagerError::VersionPublicationFailed {
                expected: StateVersion::INITIAL,
                actual: None,
            },
            ManagerError::Poisoned { authority: "test" },
        ] {
            assert_eq!(error.class(), FailureClass::FatalInvariant);
        }
    }
}
