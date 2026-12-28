use super::{
    AtomicBoolAuthority, AtomicObservationWord, AtomicU8Authority, AtomicU64Authority,
    AtomicU64Value, MonotonicClockV1,
};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

/// Modeled monotonic clock backend used by production lifecycle algorithms.
///
/// This is deliberately part of the reviewed Loom synchronization backend,
/// not a Loom-only lifecycle implementation. Tests control only the clock;
/// timeout ownership and terminal decisions remain in production cores.
#[derive(Clone)]
pub(crate) struct LoomMonotonicClockV1 {
    ticks: Arc<AtomicU64>,
}

impl LoomMonotonicClockV1 {
    pub(crate) fn new(initial: u64) -> Self {
        Self {
            ticks: Arc::new(AtomicU64::new(initial)),
        }
    }

    #[must_use = "modeled monotonic clock exhaustion must be asserted by the schedule"]
    pub(crate) fn advance(&self, ticks: u64) -> bool {
        self.ticks
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(ticks)
            })
            .is_ok()
    }
}

impl MonotonicClockV1 for LoomMonotonicClockV1 {
    type Instant = u64;
    type Duration = u64;

    fn sample(&self) -> Self::Instant {
        self.ticks.load(Ordering::Acquire)
    }

    fn checked_add(
        &self,
        instant: Self::Instant,
        duration: Self::Duration,
    ) -> Option<Self::Instant> {
        instant.checked_add(duration)
    }
}

#[derive(Debug, Default)]
pub(crate) struct LoomAtomicU64(AtomicU64);

impl LoomAtomicU64 {
    pub(crate) fn new(value: u64) -> Self {
        Self(AtomicU64::new(value))
    }
}

impl AtomicU64Authority for LoomAtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicU64Value for LoomAtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }
}

impl AtomicObservationWord for LoomAtomicU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn load_relaxed(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }

    fn store_relaxed(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    fn store_release(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }
}

#[derive(Debug, Default)]
pub(crate) struct LoomAtomicBool(AtomicBool);

impl LoomAtomicBool {
    pub(crate) fn new(value: bool) -> Self {
        Self(AtomicBool::new(value))
    }
}

#[derive(Debug, Default)]
pub(crate) struct LoomAtomicU8(AtomicU8);

impl LoomAtomicU8 {
    pub(crate) fn new(value: u8) -> Self {
        Self(AtomicU8::new(value))
    }
}

impl AtomicU8Authority for LoomAtomicU8 {
    fn load_acquire(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u8) {
        self.0.store(value, Ordering::Release);
    }

    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicBoolAuthority for LoomAtomicBool {
    fn load_acquire(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn claim_acqrel(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn store_release(&self, value: bool) {
        self.0.store(value, Ordering::Release);
    }
}
