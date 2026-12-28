use super::FlowTopologyError;
use crate::net::sock_mgr::transaction_lock::ReservationError;
use crate::net::sock_mgr::transaction_lock::ReservationError::CancellationCorrupted;
use crate::net::sock_mgr::transaction_lock::ReservationError::OwnershipLost;
use crate::net::sock_mgr::transaction_lock::ReservationError::QueueFull;
use crate::net::sock_mgr::transaction_lock::ReservationError::Shutdown;
use crate::net::sock_mgr::transaction_lock::ReservationError::TicketExhausted;
use crate::net::sock_mgr::transaction_lock::ReservationError::TimedOut;
use crate::runtime_support::FailureClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowAuthorityError {
    Reservation(ReservationError),
    Topology(FlowTopologyError),
}

impl FlowAuthorityError {
    pub(crate) const fn class(self) -> FailureClass {
        match self {
            Self::Reservation(error) => error.class(),
            Self::Topology(error) => error.class(),
        }
    }

    pub(crate) const fn diagnostic_code(self) -> u64 {
        match self {
            Self::Reservation(error) => match error {
                TimedOut => 1,
                Shutdown => 2,
                QueueFull => 3,
                TicketExhausted => 4,
                OwnershipLost => 5,
                CancellationCorrupted => 6,
            },
            Self::Topology(error) => 100 + error.diagnostic_code(),
        }
    }
}

impl std::fmt::Display for FlowAuthorityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reservation(error) => {
                write!(
                    formatter,
                    "client-flow reservation validation failed: {error}"
                )
            }
            Self::Topology(error) => write!(formatter, "flow-topology completion failed: {error}"),
        }
    }
}

impl std::error::Error for FlowAuthorityError {}

impl From<ReservationError> for FlowAuthorityError {
    fn from(error: ReservationError) -> Self {
        Self::Reservation(error)
    }
}

impl From<FlowTopologyError> for FlowAuthorityError {
    fn from(error: FlowTopologyError) -> Self {
        Self::Topology(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FlowMutationError<E> {
    Operation(E),
    Authority(FlowAuthorityError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoveryPayloadRetention {
    Retained,
    AlreadyRetained,
    ActivationConfirmed,
    StaleSession,
    Occupied,
}

impl RecoveryPayloadRetention {
    #[cfg(test)]
    pub(crate) const fn owns_recovery(self) -> bool {
        matches!(
            self,
            Self::Retained | Self::AlreadyRetained | Self::ActivationConfirmed
        )
    }
}

impl<E: std::fmt::Debug> std::fmt::Display for FlowMutationError<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Operation(error) => write!(formatter, "flow operation rejected: {error:?}"),
            Self::Authority(error) => error.fmt(formatter),
        }
    }
}

impl<E: std::fmt::Debug> std::error::Error for FlowMutationError<E> {}

impl<E> From<E> for FlowMutationError<E> {
    fn from(error: E) -> Self {
        Self::Operation(error)
    }
}
