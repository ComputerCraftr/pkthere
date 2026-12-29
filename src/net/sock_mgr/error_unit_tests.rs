use super::ManagerError;
use crate::net::managed_socket::{AssociationOperation, ManagedSocketError};
use crate::net::sock_mgr::StateVersion;
use crate::net::sock_mgr::transaction_lock::ReservationError;
use crate::runtime_support::FailureClass;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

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
        ManagerError::TransactionFailed {
            operation: "test",
            cause: "injected".to_owned(),
            journal: Vec::new(),
        },
    ] {
        assert_eq!(error.class(), FailureClass::FatalInvariant);
    }
}

#[test]
fn nested_io_context_cannot_hide_a_fatal_descriptor_failure() {
    let inner = io::Error::other(ManagedSocketError::ActiveIoExhausted);
    let error = ManagerError::io("descriptor", io::Error::other(inner));
    assert_eq!(error.class(), FailureClass::FatalInvariant);
}

#[derive(Debug)]
struct RepeatingSource(AtomicUsize);

impl fmt::Display for RepeatingSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("repeating source")
    }
}

impl std::error::Error for RepeatingSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // Make an unbounded walk fail immediately instead of wedging the suite.
        assert!(
            self.0.fetch_add(1, Ordering::Relaxed) < 64,
            "manager failed to bound a cyclic error chain"
        );
        Some(self)
    }
}

#[test]
fn cyclic_error_source_cannot_hang_or_authorize_recovery() {
    let error = ManagerError::io(
        "classify",
        io::Error::other(RepeatingSource(Default::default())),
    );
    assert_eq!(error.class(), FailureClass::FatalInvariant);
}

#[test]
fn ordinary_nested_io_failure_stays_nonfatal_at_the_traversal_limit() {
    let mut source = io::Error::from(io::ErrorKind::Interrupted);
    for _ in 0..super::error::MAX_ERROR_SOURCES {
        source = io::Error::other(source);
    }
    assert_eq!(
        ManagerError::io("read", source).class(),
        FailureClass::OperationFailed
    );
}
