use super::AtomicBoolAuthority;

pub(crate) struct PendingWakeModeV1;
pub(crate) struct SpscWakeModeV1;

pub(crate) struct WakeCoreV1<Atomic, Mode> {
    pending: Atomic,
    _mode: std::marker::PhantomData<fn() -> Mode>,
}

pub(crate) type PendingWakeCoreV1<Atomic> = WakeCoreV1<Atomic, PendingWakeModeV1>;
pub(crate) type SpscWakeCoreV1<Atomic> = WakeCoreV1<Atomic, SpscWakeModeV1>;

/// Production clear/drain/recheck ownership for persistent runtime wakes.
/// Durable event storage remains authoritative; this bit owns only whether a
/// transport token must be signalled.
impl<Atomic, Mode> WakeCoreV1<Atomic, Mode>
where
    Atomic: AtomicBoolAuthority,
{
    pub(crate) const fn new(pending: Atomic) -> Self {
        Self {
            pending,
            _mode: std::marker::PhantomData,
        }
    }
}

/// Single-producer wake publication. The durable queue/frontier is the source
/// of truth; this state only closes wake-before-park without a shared RMW.
impl<Atomic> WakeCoreV1<Atomic, SpscWakeModeV1>
where
    Atomic: AtomicBoolAuthority,
{
    pub(crate) fn publish(&self) {
        self.pending.store_release(true);
    }

    pub(crate) fn begin_drain(&self) {
        self.pending.store_release(false);
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.pending.load_acquire()
    }
}

impl<Atomic> WakeCoreV1<Atomic, PendingWakeModeV1>
where
    Atomic: AtomicBoolAuthority,
{
    pub(crate) fn publish(&self) {
        // Producers never contend on an administrative RMW. Repeated Release
        // stores are idempotent and `Thread::unpark` provides the bounded
        // capacity-one transport token; durable lane state remains the source
        // of truth.
        self.pending.store_release(true);
    }

    /// Called after the consumer removes the transport token and immediately
    /// before it drains every durable source.
    pub(crate) fn begin_drain(&self) {
        self.pending.store_release(false);
    }

    pub(crate) fn publication_raced_with_drain(&self) -> bool {
        self.pending.load_acquire()
    }
}
