use crate::cli::WorkerFlowMode;
use crate::cli::WorkerFlowMode::SharedFlow;
use crate::cli::WorkerFlowMode::SingleFlow;
use crate::runtime_support::FailureClass;
use crate::runtime_support::format_debug;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowReaderLane(pub(super) usize);

impl FlowReaderLane {
    pub(crate) fn new(index: usize) -> Self {
        Self(index)
    }

    pub(crate) fn for_worker(worker_id: usize, mode: WorkerFlowMode) -> Self {
        match mode {
            SharedFlow => Self(worker_id),
            SingleFlow => Self(worker_id & 1),
        }
    }

    pub(crate) const fn index(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowTopologyError {
    Busy,
    TimedOut,
    QueueFull,
    ReaderCountExhausted,
    EpochExhausted,
    TokenExhausted,
    OwnershipLost,
    ForeignReceipt,
    AlreadyCommitted,
    Shutdown,
    Poisoned,
}

impl fmt::Display for FlowTopologyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_debug(self, formatter)
    }
}

impl std::error::Error for FlowTopologyError {}

impl FlowTopologyError {
    pub(crate) const fn diagnostic_code(self) -> u64 {
        match self {
            Self::Busy => 1,
            Self::TimedOut => 2,
            Self::QueueFull => 3,
            Self::ReaderCountExhausted => 4,
            Self::EpochExhausted => 5,
            Self::TokenExhausted => 6,
            Self::OwnershipLost => 7,
            Self::ForeignReceipt => 8,
            Self::AlreadyCommitted => 9,
            Self::Shutdown => 10,
            Self::Poisoned => 11,
        }
    }

    pub(crate) const fn class(self) -> FailureClass {
        match self {
            Self::Busy | Self::TimedOut => FailureClass::RetryableContention,
            Self::QueueFull => FailureClass::OperationFailed,
            Self::Shutdown => FailureClass::Shutdown,
            Self::ReaderCountExhausted
            | Self::EpochExhausted
            | Self::TokenExhausted
            | Self::OwnershipLost
            | Self::ForeignReceipt
            | Self::AlreadyCommitted
            | Self::Poisoned => FailureClass::FatalInvariant,
        }
    }
}
