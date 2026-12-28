use super::{AuthorityAtomic, AuthoritySpec, audit};
use crate::atomic_core::AtomicBoolAuthority;
use crate::atomic_core::AtomicObservationWord;
use crate::atomic_core::AtomicU8Authority;
use crate::atomic_core::AtomicU64Authority;
use crate::atomic_core::AtomicU64Value;
use crate::authority::AtomicProtocolId;
use crate::authority::tags::IdentityAllocation;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

pub(crate) struct ThreadOwned<Tag: AuthoritySpec, T> {
    value: T,
    _tag: PhantomData<Tag>,
    _not_send_or_sync: PhantomData<std::rc::Rc<()>>,
}

impl<Tag: AuthoritySpec, T> ThreadOwned<Tag, T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            value,
            _tag: PhantomData,
            _not_send_or_sync: PhantomData,
        }
    }

    pub(crate) fn into_inner(self) -> T {
        self.value
    }

    /// Borrows state from its unique owning thread.
    ///
    /// The wrapper is deliberately `!Send` and `!Sync`; requiring an exclusive
    /// borrow here prevents two lifecycle coordinators from projecting the
    /// same thread-owned state concurrently.
    pub(crate) fn get_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

macro_rules! impl_atomic_value {
    ($atomic:ty, $value:ty, $constructor:ident, $new_atomic:expr) => {
        impl<Tag: AuthoritySpec> AuthorityAtomic<Tag, $atomic> {
            pub(crate) const fn $constructor(
                value: $value,
                protocol: super::AtomicProtocolId,
            ) -> Self {
                Self {
                    inner: $new_atomic(value),
                    protocol,
                    _tag: PhantomData,
                }
            }

            pub(crate) fn load(&self, ordering: Ordering) -> $value {
                audit::validate_atomic_access(Tag::RECORD.id, self.protocol, ordering);
                self.inner.load(ordering)
            }

            pub(crate) fn store(&self, value: $value, ordering: Ordering) {
                audit::validate_atomic_access(Tag::RECORD.id, self.protocol, ordering);
                self.inner.store(value, ordering);
            }
        }
    };
}

impl_atomic_value!(AtomicU64, u64, new_u64, AtomicU64::new);
impl_atomic_value!(AtomicBool, bool, new_bool, AtomicBool::new);
impl_atomic_value!(AtomicU8, u8, new_u8, AtomicU8::new);
impl_atomic_value!(AtomicU32, u32, new_u32, AtomicU32::new);

/// Closed storage owner for independent monotonic identity allocators.
///
/// Each allocator remains a separate static instance; this wrapper gives the
/// atomic catalog one exact physical owner instead of attributing unrelated
/// counters to the runtime supervisor.
#[derive(Debug)]
pub(crate) struct IdentityGenerationV1<Atomic> {
    inner: AuthorityAtomic<IdentityAllocation, Atomic>,
}

impl<Atomic> super::ReviewedSynchronizationOwnerV1 for IdentityGenerationV1<Atomic> {}

impl IdentityGenerationV1<AtomicU64> {
    pub(crate) const fn new_u64(value: u64) -> Self {
        Self {
            inner: AuthorityAtomic::new_u64(value, AtomicProtocolId::IdentityGeneration),
        }
    }
}

impl<Atomic> Deref for IdentityGenerationV1<Atomic> {
    type Target = AuthorityAtomic<IdentityAllocation, Atomic>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<Tag: AuthoritySpec> AuthorityAtomic<Tag, AtomicU64> {
    pub(crate) fn fetch_or(&self, value: u64, ordering: Ordering) -> u64 {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, ordering);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner.fetch_or(value, ordering)
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn fetch_add(&self, value: u64, ordering: Ordering) -> u64 {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, ordering);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner.fetch_add(value, ordering)
    }

    pub(crate) fn fetch_min(&self, value: u64, ordering: Ordering) -> u64 {
        audit::validate_atomic_access(Tag::RECORD.id, self.protocol, ordering);
        audit::record_rmw(Tag::RECORD.id, self.protocol);
        self.inner.fetch_min(value, ordering)
    }
}

impl<Tag: AuthoritySpec> AtomicObservationWord for AuthorityAtomic<Tag, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn load_relaxed(&self) -> u64 {
        self.load(Ordering::Relaxed)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }

    fn store_relaxed(&self, value: u64) {
        self.store(value, Ordering::Relaxed);
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

impl<Tag: AuthoritySpec> AtomicU64Authority for AuthorityAtomic<Tag, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        AuthorityAtomic::compare_exchange(self, current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl<Tag: AuthoritySpec> AtomicU64Value for AuthorityAtomic<Tag, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        self.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.store(value, Ordering::Release);
    }
}

impl<Tag: AuthoritySpec> AtomicBoolAuthority for AuthorityAtomic<Tag, AtomicBool> {
    fn load_acquire(&self) -> bool {
        self.load(Ordering::Acquire)
    }

    fn claim_acqrel(&self) -> bool {
        self.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn store_release(&self, value: bool) {
        self.store(value, Ordering::Release);
    }
}

impl<Tag: AuthoritySpec> AtomicU8Authority for AuthorityAtomic<Tag, AtomicU8> {
    fn load_acquire(&self) -> u8 {
        self.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u8) {
        self.store(value, Ordering::Release);
    }

    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        match AuthorityAtomic::compare_exchange(
            self,
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(previous) => Ok(previous),
            Err(observed) => Err(observed),
        }
    }

    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        match AuthorityAtomic::compare_exchange(
            self,
            current,
            next,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(previous) => Ok(previous),
            Err(observed) => Err(observed),
        }
    }
}
