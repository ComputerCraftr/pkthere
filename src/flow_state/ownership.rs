use super::FlowRuntimeStateV1;
use crate::authority::AuthoritySpec;
use crate::authority::clone_shared_owner;
use crate::authority::tags::FlowReservation;
use crate::net::sock_mgr::transaction_lock::CommittedReservationV1;
use crate::net::sock_mgr::transaction_lock::ManagerTransactionGuardV1;
use crate::net::sock_mgr::transaction_lock::OwnedManagerTransactionGuardV1;
use crate::net::sock_mgr::transaction_lock::ParkedManagerTransactionGuardV1;
use crate::net::sock_mgr::transaction_lock::ReservationError;
use std::ops::Deref;
use std::sync::Arc;

#[must_use]
pub(crate) enum FlowStateOwnerV1<'a, State> {
    Borrowed(&'a State),
    Owned(Arc<State>),
}

impl<State> Deref for FlowStateOwnerV1<'_, State> {
    type Target = State;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Owned(owner) => owner,
        }
    }
}

impl<'a, State> FlowStateOwnerV1<'a, State> {
    /// Creates the second, bound owner stored by an atomic transition permit.
    /// Cloning an `Arc` changes only its pre-existing reference count and does
    /// not allocate.
    pub(super) fn duplicate_for_bound_permit(&self) -> Self {
        match self {
            Self::Borrowed(owner) => Self::Borrowed(owner),
            Self::Owned(owner) => Self::Owned(clone_shared_owner(owner)),
        }
    }
}

#[must_use]
pub(crate) enum FlowReservationOwnerV1<'a, Tag: AuthoritySpec> {
    Borrowed(ManagerTransactionGuardV1<'a, Tag>),
    Parked(ParkedManagerTransactionGuardV1<'a, Tag>),
    Owned(OwnedManagerTransactionGuardV1<Tag>),
}

impl<Tag: AuthoritySpec> FlowReservationOwnerV1<'_, Tag> {
    pub(super) fn validate(&self) -> Result<(), ReservationError> {
        match self {
            Self::Borrowed(owner) => owner.validate(),
            Self::Parked(owner) => owner.validate(),
            Self::Owned(owner) => owner.validate(),
        }
    }

    pub(super) fn park(self) -> Result<Self, ReservationError> {
        match self {
            Self::Borrowed(owner) => owner.park().map(Self::Parked),
            Self::Parked(owner) => Ok(Self::Parked(owner)),
            Self::Owned(owner) => Ok(Self::Owned(owner)),
        }
    }

    pub(super) fn commit(self) -> Result<CommittedReservationV1, ReservationError> {
        match self {
            Self::Borrowed(owner) => owner.commit(),
            Self::Parked(owner) => owner.commit(),
            Self::Owned(owner) => owner.commit(),
        }
    }

    pub(super) fn abandon_fatally(self) {
        match self {
            Self::Borrowed(owner) => owner.abandon_fatally(),
            Self::Parked(owner) => owner.abandon_fatally(),
            Self::Owned(owner) => owner.abandon_fatally(),
        }
    }
}

pub(super) type ClientFlowStateOwnerV1<'a> = FlowStateOwnerV1<'a, FlowRuntimeStateV1>;
pub(super) type ClientFlowReservationOwnerV1<'a> = FlowReservationOwnerV1<'a, FlowReservation>;
