use super::{AssociationOperation, AssociationState};
use std::fmt;
use std::io;
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AssociationStale {
    expected_epoch: u64,
}

impl AssociationStale {
    pub(crate) const fn new(expected_epoch: u64) -> Self {
        Self { expected_epoch }
    }

    pub(crate) const fn expected_epoch(self) -> u64 {
        self.expected_epoch
    }

    #[cfg(test)]
    pub(crate) fn from_io(error: &io::Error) -> Option<Self> {
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<Self>())
            .copied()
    }
}

impl fmt::Display for AssociationStale {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "kernel rejected connected send at association epoch {} without sending data",
            self.expected_epoch
        )
    }
}

impl std::error::Error for AssociationStale {}

#[derive(Debug)]
#[must_use]
pub(crate) enum ManagedSendFailureV1 {
    Io(io::Error),
    AssociationStale(AssociationStale),
    RealtimeWindowClosed,
}

impl ManagedSendFailureV1 {
    pub(crate) const fn association_stale(&self) -> Option<AssociationStale> {
        match self {
            Self::AssociationStale(stale) => Some(*stale),
            Self::Io(_) | Self::RealtimeWindowClosed => None,
        }
    }

    pub(crate) fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io(error) => error.raw_os_error(),
            Self::AssociationStale(_) => Some(super::DEST_ADDR_REQUIRED),
            Self::RealtimeWindowClosed => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn into_test_io(self) -> io::Error {
        match self {
            Self::Io(error) => error,
            Self::AssociationStale(stale) => io::Error::new(io::ErrorKind::WouldBlock, stale),
            Self::RealtimeWindowClosed => io::Error::from(io::ErrorKind::TimedOut),
        }
    }
}

impl From<io::Error> for ManagedSendFailureV1 {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug)]
pub(crate) enum ManagedSocketError {
    InvalidTransition {
        operation: AssociationOperation,
        current: AssociationState,
    },
    UnexpectedInitialAssociation {
        expected_peer: Option<SocketAddr>,
        observed_peer: Option<SocketAddr>,
    },
    Syscall {
        operation: AssociationOperation,
        source: io::Error,
    },
    Poisoned {
        operation: AssociationOperation,
        poisoned_by: AssociationOperation,
        epoch: u64,
    },
    EpochExhausted {
        operation: AssociationOperation,
        current: AssociationState,
    },
    PublishedAssociationExhausted {
        epoch: u64,
    },
    ActiveIoExhausted,
    TopologyQuiescenceLost {
        operation: AssociationOperation,
        active_io: usize,
        epoch: u64,
    },
    TopologyReservationLost {
        operation: AssociationOperation,
    },
    TopologyBusy {
        operation: AssociationOperation,
        epoch: u64,
    },
    AuthorityIdentityConflict {
        expected_flow: u64,
        expected_direction: u8,
        expected_generation: u64,
        observed_flow: u64,
        observed_direction: u8,
        observed_generation: u64,
    },
    DescriptorOwnershipLost {
        stage: &'static str,
    },
    DisconnectUnchanged {
        local: SocketAddr,
        peer: SocketAddr,
        syscall_error: Option<io::Error>,
    },
    DisconnectChangedUnexpectedly {
        local: SocketAddr,
        peer: Option<SocketAddr>,
        syscall_error: Option<io::Error>,
    },
    DisconnectIndeterminate {
        cause: io::Error,
        syscall_error: Option<io::Error>,
    },
    Retired {
        operation: AssociationOperation,
        epoch: u64,
    },
    NonblockingSetup(io::Error),
    PeerInspection(io::Error),
}

impl fmt::Display for ManagedSocketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { operation, current } => write!(
                formatter,
                "{operation:?} is invalid for managed socket state {current:?}"
            ),
            Self::UnexpectedInitialAssociation {
                expected_peer,
                observed_peer,
            } => write!(
                formatter,
                "managed socket initial association mismatch: expected {expected_peer:?}, observed {observed_peer:?}"
            ),
            Self::Syscall { operation, source } => {
                write!(
                    formatter,
                    "{operation:?} socket transition failed: {source}"
                )
            }
            Self::Poisoned {
                operation,
                poisoned_by,
                epoch,
            } => write!(
                formatter,
                "{operation:?} rejected: socket was poisoned by {poisoned_by:?} at epoch {epoch}"
            ),
            Self::EpochExhausted { operation, current } => write!(
                formatter,
                "{operation:?} rejected: managed socket association epoch exhausted in {current:?}"
            ),
            Self::PublishedAssociationExhausted { epoch } => write!(
                formatter,
                "managed socket association epoch {epoch} cannot be encoded for publication"
            ),
            Self::ActiveIoExhausted => {
                write!(formatter, "managed socket active I/O lease count exhausted")
            }
            Self::TopologyQuiescenceLost {
                operation,
                active_io,
                epoch,
            } => write!(
                formatter,
                "{operation:?} lost topology quiescence at epoch {epoch} with {active_io} active I/O lease(s)"
            ),
            Self::TopologyReservationLost { operation } => write!(
                formatter,
                "{operation:?} lost the managed socket topology reservation"
            ),
            Self::TopologyBusy { operation, epoch } => write!(
                formatter,
                "{operation:?} deferred while managed socket I/O remains active at epoch {epoch}"
            ),
            Self::AuthorityIdentityConflict {
                expected_flow,
                expected_direction,
                expected_generation,
                observed_flow,
                observed_direction,
                observed_generation,
            } => write!(
                formatter,
                "managed socket authority identity conflict: expected ({expected_flow}, {expected_direction}, {expected_generation}), observed ({observed_flow}, {observed_direction}, {observed_generation})"
            ),
            Self::DescriptorOwnershipLost { stage } => {
                write!(
                    formatter,
                    "managed socket descriptor ownership was lost during {stage}"
                )
            }
            Self::DisconnectUnchanged {
                local,
                peer,
                syscall_error,
            } => write!(
                formatter,
                "disconnect left the original connected topology unchanged: local={local}, peer={peer}, syscall_error={syscall_error:?}"
            ),
            Self::DisconnectChangedUnexpectedly {
                local,
                peer,
                syscall_error,
            } => write!(
                formatter,
                "disconnect irreversibly changed the socket outside its required contract: local={local}, peer={peer:?}, syscall_error={syscall_error:?}"
            ),
            Self::DisconnectIndeterminate {
                cause,
                syscall_error,
            } => write!(
                formatter,
                "disconnect postconditions are indeterminate: {cause}; syscall_error={syscall_error:?}"
            ),
            Self::Retired { operation, epoch } => write!(
                formatter,
                "{operation:?} rejected: socket was retired at epoch {epoch}"
            ),
            Self::NonblockingSetup(source) => {
                write!(
                    formatter,
                    "could not enable nonblocking socket I/O: {source}"
                )
            }
            Self::PeerInspection(source) => {
                write!(
                    formatter,
                    "could not inspect kernel peer association: {source}"
                )
            }
        }
    }
}

impl std::error::Error for ManagedSocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Syscall { source, .. }
            | Self::NonblockingSetup(source)
            | Self::PeerInspection(source) => Some(source),
            Self::InvalidTransition { .. }
            | Self::UnexpectedInitialAssociation { .. }
            | Self::Poisoned { .. }
            | Self::EpochExhausted { .. }
            | Self::PublishedAssociationExhausted { .. }
            | Self::ActiveIoExhausted
            | Self::TopologyQuiescenceLost { .. }
            | Self::TopologyReservationLost { .. }
            | Self::TopologyBusy { .. }
            | Self::AuthorityIdentityConflict { .. }
            | Self::DescriptorOwnershipLost { .. }
            | Self::DisconnectUnchanged { .. }
            | Self::DisconnectChangedUnexpectedly { .. }
            | Self::DisconnectIndeterminate { .. }
            | Self::Retired { .. } => None,
        }
    }
}

impl ManagedSocketError {
    pub(crate) const fn is_retryable_topology_contention(&self) -> bool {
        matches!(self, Self::TopologyBusy { .. })
    }

    pub(crate) const fn is_fatal_topology_invariant(&self) -> bool {
        matches!(
            self,
            Self::TopologyQuiescenceLost { .. }
                | Self::TopologyReservationLost { .. }
                | Self::EpochExhausted { .. }
                | Self::ActiveIoExhausted
                | Self::DescriptorOwnershipLost { .. }
                | Self::DisconnectChangedUnexpectedly { .. }
                | Self::DisconnectIndeterminate { .. }
        )
    }
}
