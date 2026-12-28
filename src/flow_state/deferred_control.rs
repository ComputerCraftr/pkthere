use crate::net::framing_shim::ResetRequired;
use crate::net::framing_shim::SessionActivated;
use crate::net::framing_shim::SessionId;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeferredPeerControl {
    ResetRequired {
        control: ResetRequired,
        observed_at: Instant,
    },
    SessionActivated {
        control: SessionActivated,
        observed_at: Instant,
    },
}

impl DeferredPeerControl {
    pub(crate) fn same_control(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::ResetRequired { control: left, .. },
                Self::ResetRequired { control: right, .. },
            ) => left == right,
            (
                Self::SessionActivated { control: left, .. },
                Self::SessionActivated { control: right, .. },
            ) => left == right,
            _ => false,
        }
    }

    pub(super) fn same_data_identity(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::ResetRequired { control: left, .. },
                Self::ResetRequired { control: right, .. },
            ) => {
                left.rejected_session() == right.rejected_session()
                    && left.rejected_sequence() == right.rejected_sequence()
            }
            (
                Self::SessionActivated { control: left, .. },
                Self::SessionActivated { control: right, .. },
            ) => {
                left.session_key().session_id() == right.session_key().session_id()
                    && left.accepted_sequence() == right.accepted_sequence()
            }
            (left, right) => left.data_identity() == right.data_identity(),
        }
    }

    fn data_identity(self) -> (SessionId, u16) {
        match self {
            Self::ResetRequired { control, .. } => {
                (control.rejected_session(), control.rejected_sequence())
            }
            Self::SessionActivated { control, .. } => (
                control.session_key().session_id(),
                control.accepted_sequence(),
            ),
        }
    }

    pub(crate) fn retain_earliest_observation(&mut self, other: Self) {
        let other_observed_at = other.observed_at();
        match self {
            Self::ResetRequired { observed_at, .. }
            | Self::SessionActivated { observed_at, .. } => {
                *observed_at = (*observed_at).min(other_observed_at);
            }
        }
    }

    fn observed_at(self) -> Instant {
        match self {
            Self::ResetRequired { observed_at, .. }
            | Self::SessionActivated { observed_at, .. } => observed_at,
        }
    }
}
