use super::{
    AtomicCheckedAdd, AtomicCompareExchange, AuthorityAtomic, ReviewedSynchronizationOwnerV1,
};
use crate::authority::{AuthoritySpec, audit};
use std::fmt;
use std::marker::PhantomData;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

impl<Tag, Atomic> AuthorityAtomic<Tag, Atomic>
where
    Tag: AuthoritySpec,
    Atomic: AtomicCompareExchange,
{
    pub(crate) fn compare_exchange(
        &self,
        current: Atomic::Value,
        new: Atomic::Value,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Atomic::Value, Atomic::Value> {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, success);
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, failure);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner
            .compare_exchange_raw(current, new, success, failure)
    }
}

impl<Tag, Atomic> AuthorityAtomic<Tag, Atomic>
where
    Tag: AuthoritySpec,
    Atomic: AtomicCheckedAdd,
{
    pub(crate) fn checked_add(
        &self,
        increment: Atomic::Value,
        set_order: Ordering,
        fetch_order: Ordering,
    ) -> Result<Atomic::Value, Atomic::Value> {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, set_order);
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, fetch_order);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner
            .checked_add_raw(increment, set_order, fetch_order)
    }

    pub(crate) fn saturating_add(
        &self,
        increment: Atomic::Value,
        set_order: Ordering,
        fetch_order: Ordering,
    ) -> Atomic::Value {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, set_order);
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, fetch_order);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner
            .saturating_add_raw(increment, set_order, fetch_order)
    }
}

impl<Tag: AuthoritySpec, Atomic: fmt::Debug> fmt::Debug for AuthorityAtomic<Tag, Atomic> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorityAtomic")
            .field("authority", &Tag::RECORD.id)
            .field("atomic_protocol", &self.protocol)
            .field("inner", &self.inner)
            .finish()
    }
}

pub(crate) struct AuthorityOnceLock<Tag: AuthoritySpec, T> {
    inner: OnceLock<T>,
    _tag: PhantomData<Tag>,
}

impl<Tag: AuthoritySpec, T> ReviewedSynchronizationOwnerV1 for AuthorityOnceLock<Tag, T> {}

impl<Tag: AuthoritySpec, T> AuthorityOnceLock<Tag, T> {
    pub(crate) const fn new() -> Self {
        Self {
            inner: OnceLock::new(),
            _tag: PhantomData,
        }
    }

    pub(crate) fn get(&self) -> Option<&T> {
        self.inner.get()
    }

    pub(crate) fn set(&self, value: T) -> Result<(), T> {
        audit::record_rmw(Tag::RECORD.id, Tag::ATOMIC_PROTOCOL);
        self.inner.set(value)
    }
}
