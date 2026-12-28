use super::{PoolGeneration, SessionId};
use crate::authority::AuthorityOnceLock;
use crate::authority::IdentityGenerationV1;
use crate::authority::tags::IdentityAllocation;
use std::io;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

static SESSION_ID_ALLOCATOR: AuthorityOnceLock<
    IdentityAllocation,
    Result<SessionIdentityAllocator, SessionIdentityAllocationErrorV1>,
> = AuthorityOnceLock::new();

const SESSION_ID_SEED_MASK: u64 = u64::MAX >> 1;

/// Fixed failure evidence for the process-wide identity allocator.  The
/// packet-serving allocation branches deliberately carry no owned diagnostic
/// text: callers map this closed evidence to an `io::ErrorKind`, whose
/// construction is allocation-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum SessionIdentityAllocationErrorV1 {
    SecureSeedUnavailable,
    AllocatorUnavailable,
    IdentityExhausted,
    DirectionalIdentityExhausted,
    IdentityWrapped,
    ZeroIdentity,
}

impl SessionIdentityAllocationErrorV1 {
    const fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::AllocatorUnavailable => io::ErrorKind::NotConnected,
            Self::SecureSeedUnavailable
            | Self::IdentityExhausted
            | Self::DirectionalIdentityExhausted
            | Self::IdentityWrapped
            | Self::ZeroIdentity => io::ErrorKind::Other,
        }
    }

    pub(super) fn into_io(self) -> io::Error {
        io::Error::from(self.io_kind())
    }
}

pub(crate) fn initialize_session_identity_allocator() -> io::Result<()> {
    if let Some(existing) = SESSION_ID_ALLOCATOR.get() {
        return existing
            .as_ref()
            .map(|_| ())
            .map_err(|error| (*error).into_io());
    }
    let initialized = SessionIdentityAllocator::from_random_seed();
    if let Err(rejected) = SESSION_ID_ALLOCATOR.set(initialized) {
        drop(rejected);
    }
    SESSION_ID_ALLOCATOR
        .get()
        .ok_or(SessionIdentityAllocationErrorV1::AllocatorUnavailable.into_io())?
        .as_ref()
        .map(|_| ())
        .map_err(|error| (*error).into_io())
}

#[cfg(test)]
fn initialize_test_session_identity_allocator() {
    if SESSION_ID_ALLOCATOR.get().is_none() {
        // Keep process-global test identities deterministic without colliding
        // with the small fixed wire identities used by protocol fixtures.
        if let Err(rejected) = SESSION_ID_ALLOCATOR.set(Ok(SessionIdentityAllocator::from_seed(
            0x4000_0000_0000_0000,
        ))) {
            drop(rejected);
        }
    }
}

#[derive(Debug)]
pub(super) struct SessionIdentityAllocator {
    pub(super) last_issued: IdentityGenerationV1<AtomicU64>,
}

impl SessionIdentityAllocator {
    pub(super) fn from_seed(seed: u64) -> Self {
        // Preserve 63 random bits while guaranteeing at least 2^63 increments
        // for the generation and adjacent directional identity pair. Runtime
        // allocation remains checked and can never wrap to zero.
        let last_issued = seed & SESSION_ID_SEED_MASK;
        Self {
            last_issued: IdentityGenerationV1::new_u64(last_issued),
        }
    }

    pub(super) fn from_random_seed() -> Result<Self, SessionIdentityAllocationErrorV1> {
        let mut bytes = [0_u8; size_of::<u64>()];
        getrandom::fill(&mut bytes)
            .map_err(|_| SessionIdentityAllocationErrorV1::SecureSeedUnavailable)?;
        Ok(Self::from_seed(u64::from_ne_bytes(bytes)))
    }

    #[cfg(test)]
    pub(super) fn from_random_seed_test_result(
        result: Result<[u8; size_of::<u64>()], SessionIdentityAllocationErrorV1>,
    ) -> Result<Self, SessionIdentityAllocationErrorV1> {
        let bytes = result?;
        Ok(Self::from_seed(u64::from_ne_bytes(bytes)))
    }

    pub(super) fn allocate(&self) -> Result<SessionId, SessionIdentityAllocationErrorV1> {
        let previous = self
            .last_issued
            .checked_add(1, Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| SessionIdentityAllocationErrorV1::IdentityExhausted)?;
        let value = previous
            .checked_add(1)
            .ok_or(SessionIdentityAllocationErrorV1::IdentityWrapped)?;
        SessionId::new(value).ok_or(SessionIdentityAllocationErrorV1::ZeroIdentity)
    }

    pub(super) fn allocate_directional_pair(
        &self,
    ) -> Result<super::DirectionalSessionPairV1, SessionIdentityAllocationErrorV1> {
        let previous = self
            .last_issued
            .checked_add(2, Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| SessionIdentityAllocationErrorV1::DirectionalIdentityExhausted)?;
        let transmit = previous
            .checked_add(1)
            .ok_or(SessionIdentityAllocationErrorV1::IdentityWrapped)?;
        let receive = transmit
            .checked_add(1)
            .ok_or(SessionIdentityAllocationErrorV1::DirectionalIdentityExhausted)?;
        if receive == 0 {
            return Err(SessionIdentityAllocationErrorV1::ZeroIdentity);
        }
        let transmit =
            SessionId::new(transmit).ok_or(SessionIdentityAllocationErrorV1::ZeroIdentity)?;
        let response =
            SessionId::new(receive).ok_or(SessionIdentityAllocationErrorV1::ZeroIdentity)?;
        Ok(super::DirectionalSessionPairV1 { transmit, response })
    }
}

pub(super) fn allocate_identity() -> io::Result<NonZeroU64> {
    #[cfg(test)]
    initialize_test_session_identity_allocator();
    let allocator = SESSION_ID_ALLOCATOR
        .get()
        .ok_or(SessionIdentityAllocationErrorV1::AllocatorUnavailable.into_io())?;
    match allocator {
        Ok(allocator) => allocator
            .allocate()
            .map(|identity| identity.0)
            .map_err(SessionIdentityAllocationErrorV1::into_io),
        Err(error) => Err((*error).into_io()),
    }
}

pub(super) fn allocate_directional_session() -> io::Result<super::DirectionalSessionPairV1> {
    #[cfg(test)]
    initialize_test_session_identity_allocator();
    let allocator = SESSION_ID_ALLOCATOR
        .get()
        .ok_or(SessionIdentityAllocationErrorV1::AllocatorUnavailable.into_io())?;
    match allocator {
        Ok(allocator) => allocator
            .allocate_directional_pair()
            .map_err(SessionIdentityAllocationErrorV1::into_io),
        Err(error) => Err((*error).into_io()),
    }
}
impl SessionId {
    pub(crate) const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }

    pub(crate) const fn response_session_id(self) -> Option<Self> {
        match self.get().checked_add(1) {
            Some(value) => Self::new(value),
            None => None,
        }
    }

    /// Returns the transmit-session identity whose Echo sequence space is
    /// echoed by this directional response session.
    ///
    /// Production sessions are allocated as adjacent request/response pairs.
    /// Keeping this relation out of the wire format prevents reflected Echo
    /// Requests from sharing the admitted response identity without adding
    /// bytes to every data frame.
    pub(crate) const fn request_session_id(self) -> Option<Self> {
        match self.get().checked_sub(1) {
            Some(value) => Self::new(value),
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn for_tests() -> Self {
        Self(NonZeroU64::new(1).expect("one is nonzero"))
    }
}

impl PoolGeneration {
    pub(crate) fn fresh() -> io::Result<Self> {
        Ok(Self(allocate_identity()?))
    }

    pub(crate) const fn new(value: u64) -> Option<Self> {
        match SessionId::new(value) {
            Some(session) => Some(Self(session.0)),
            None => None,
        }
    }

    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }
}
