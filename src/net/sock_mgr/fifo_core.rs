use crate::atomic_core::{
    AllocationStepError, AtomicBoolAuthority, AtomicU64Authority, FifoTicketError,
    allocate_bounded_u64, mark_fifo_ticket_cancelled, release_fifo_ticket,
    skip_cancelled_fifo_ticket, stabilize_fifo_cancellation,
};
use crate::authority::ReviewedSynchronizationBorrowV1;
use crate::authority::assert_reviewed_synchronization_borrow_v1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FifoReservationCoreError {
    QueueFull,
    Shutdown,
    Exhausted,
    OwnershipLost,
    CancellationCorrupted,
    Corrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FifoReservationPoll {
    Ready,
    Shutdown,
    Wait { wake_generation: u64 },
}

pub(super) struct FifoTicketCore<Atomic, const CAPACITY: usize> {
    next: Atomic,
    serving: Atomic,
    cancelled: [Atomic; CAPACITY],
}

/// Complete atomic ownership core for one FIFO reservation authority.
///
/// Ticket allocation, cancellation, release, emergency release, corruption,
/// and the wake generation used by the sleep recheck are one publication
/// protocol. The condition variable remains a sleep mechanism only.
#[must_use]
pub(crate) struct FifoReservationV1<Atomic, Flag, const CAPACITY: usize> {
    tickets: FifoTicketCore<Atomic, CAPACITY>,
    corrupted: Flag,
    wake_generation: Atomic,
}

/// Consuming ownership for one FIFO ticket, including emergency `Drop`.
///
/// Production and Loom use this same typestate. Explicit recoverable cleanup
/// advances the FIFO; an armed destructor poisons the protocol and preserves
/// only shutdown liveness.
#[must_use = "FIFO reservation ownership must commit, cancel, or advance its ticket"]
pub(crate) struct FifoReservationLeaseV1<
    'a,
    Atomic: AtomicU64Authority,
    Flag: AtomicBoolAuthority,
    const CAPACITY: usize,
> {
    core: &'a FifoReservationV1<Atomic, Flag, CAPACITY>,
    ticket: u64,
    armed: bool,
}

impl<'a, Atomic, Flag, const CAPACITY: usize> ReviewedSynchronizationBorrowV1
    for FifoReservationLeaseV1<'a, Atomic, Flag, CAPACITY>
where
    Atomic: AtomicU64Authority,
    Flag: AtomicBoolAuthority,
{
}

impl<'a, Atomic, Flag, const CAPACITY: usize> FifoReservationLeaseV1<'a, Atomic, Flag, CAPACITY>
where
    Atomic: AtomicU64Authority,
    Flag: AtomicBoolAuthority,
{
    pub(crate) const fn new(
        core: &'a FifoReservationV1<Atomic, Flag, CAPACITY>,
        ticket: u64,
    ) -> Self {
        Self {
            core,
            ticket,
            armed: true,
        }
    }

    pub(super) const fn ticket(&self) -> u64 {
        self.ticket
    }

    pub(super) fn validate(&self) -> Result<(), FifoReservationCoreError> {
        assert_reviewed_synchronization_borrow_v1::<Self>();
        self.core.validate(self.ticket)
    }

    pub(crate) fn finish_recoverable(mut self) -> Result<u64, FifoReservationCoreError> {
        self.armed = false;
        self.core.release(self.ticket)?;
        Ok(self.ticket)
    }
}

impl<Atomic, Flag, const CAPACITY: usize> Drop
    for FifoReservationLeaseV1<'_, Atomic, Flag, CAPACITY>
where
    Atomic: AtomicU64Authority,
    Flag: AtomicBoolAuthority,
{
    #[doc = "pkthere-allocation-owner|fifo-reservation-lease-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.core.fatal_abandon();
        }
    }
}

impl<Atomic: AtomicU64Authority, const CAPACITY: usize> FifoTicketCore<Atomic, CAPACITY> {
    pub(super) const fn new(next: Atomic, serving: Atomic, cancelled: [Atomic; CAPACITY]) -> Self {
        Self {
            next,
            serving,
            cancelled,
        }
    }

    fn allocate(&self, maximum_outstanding: u64) -> Result<u64, AllocationStepError> {
        allocate_bounded_u64(&self.next, &self.serving, maximum_outstanding)
    }

    pub(super) fn is_serving(&self, ticket: u64) -> bool {
        self.serving.load_acquire() == ticket
    }

    pub(super) fn cancel(&self, ticket: u64) -> Result<(), FifoTicketError> {
        let index = ticket as usize % CAPACITY;
        mark_fifo_ticket_cancelled(&self.cancelled[index], ticket)?;
        stabilize_fifo_cancellation(&self.serving, &self.cancelled[index], ticket)?;
        self.skip_cancelled()
    }

    pub(super) fn release(&self, ticket: u64) -> Result<(), FifoTicketError> {
        release_fifo_ticket(&self.serving, ticket)?;
        self.skip_cancelled()
    }

    fn skip_cancelled(&self) -> Result<(), FifoTicketError> {
        loop {
            let serving = self.serving.load_acquire();
            let index = serving as usize % CAPACITY;
            if !skip_cancelled_fifo_ticket(&self.serving, &self.cancelled[index])? {
                return Ok(());
            }
        }
    }
}

impl<Atomic, Flag, const CAPACITY: usize> FifoReservationV1<Atomic, Flag, CAPACITY>
where
    Atomic: AtomicU64Authority,
    Flag: AtomicBoolAuthority,
{
    pub(crate) const fn new(
        next: Atomic,
        serving: Atomic,
        cancelled: [Atomic; CAPACITY],
        corrupted: Flag,
        wake_generation: Atomic,
    ) -> Self {
        Self {
            tickets: FifoTicketCore::new(next, serving, cancelled),
            corrupted,
            wake_generation,
        }
    }

    fn allocate_with_bound(
        &self,
        shutdown: bool,
        maximum_outstanding: u64,
    ) -> Result<u64, FifoReservationCoreError> {
        self.ensure_not_corrupted()?;
        if shutdown {
            return Err(FifoReservationCoreError::Shutdown);
        }
        self.tickets
            .allocate(maximum_outstanding)
            .map_err(|error| match error {
                AllocationStepError::QueueFull => FifoReservationCoreError::QueueFull,
                AllocationStepError::Exhausted => self.corrupt(FifoReservationCoreError::Exhausted),
            })
    }

    #[cfg(test)]
    pub(crate) fn allocate(&self, shutdown: bool) -> Result<u64, FifoReservationCoreError> {
        self.allocate_with_bound(shutdown, CAPACITY as u64)
    }

    /// A nonblocking contender owns no queue position until it can be the
    /// immediate successor. Retrying behind a live owner must not consume
    /// cancellation storage or exhaust the bounded FIFO.
    pub(crate) fn allocate_immediate(
        &self,
        shutdown: bool,
    ) -> Result<Option<u64>, FifoReservationCoreError> {
        match self.allocate_with_bound(shutdown, 1) {
            Ok(ticket) => Ok(Some(ticket)),
            Err(FifoReservationCoreError::QueueFull) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn poll(
        &self,
        ticket: u64,
        shutdown: bool,
    ) -> Result<FifoReservationPoll, FifoReservationCoreError> {
        self.ensure_not_corrupted()?;
        if shutdown {
            return Ok(FifoReservationPoll::Shutdown);
        }
        if self.tickets.is_serving(ticket) {
            return Ok(FifoReservationPoll::Ready);
        }
        Ok(FifoReservationPoll::Wait {
            wake_generation: self.wake_generation.load_acquire(),
        })
    }

    #[cfg(all(test, loom))]
    pub(super) fn wait_required(
        &self,
        ticket: u64,
        observed_wake_generation: u64,
        shutdown: bool,
    ) -> Result<bool, FifoReservationCoreError> {
        match self.poll(ticket, shutdown)? {
            FifoReservationPoll::Ready | FifoReservationPoll::Shutdown => Ok(false),
            FifoReservationPoll::Wait { wake_generation } => {
                Ok(wake_generation == observed_wake_generation)
            }
        }
    }

    pub(super) fn cancel(&self, ticket: u64) -> Result<(), FifoReservationCoreError> {
        self.ensure_not_corrupted()?;
        self.tickets
            .cancel(ticket)
            .map_err(|error| self.corrupt(map_ticket_error(error)))?;
        self.publish_wake()
    }

    pub(super) fn release(&self, ticket: u64) -> Result<(), FifoReservationCoreError> {
        self.ensure_not_corrupted()?;
        self.tickets
            .release(ticket)
            .map_err(|error| self.corrupt(map_ticket_error(error)))?;
        self.publish_wake()
    }

    pub(super) fn validate(&self, ticket: u64) -> Result<(), FifoReservationCoreError> {
        self.ensure_not_corrupted()?;
        if self.tickets.is_serving(ticket) {
            Ok(())
        } else {
            Err(self.corrupt(FifoReservationCoreError::OwnershipLost))
        }
    }

    pub(super) fn is_corrupted(&self) -> bool {
        self.corrupted.load_acquire()
    }

    pub(super) fn force_corrupted(&self) {
        self.corrupted.store_release(true);
    }

    /// Permanently poisons this reservation authority without repairing or
    /// advancing its normal FIFO state. Waiters observe corruption after the
    /// wake publication and no later ticket may become an owner.
    pub(super) fn fatal_abandon(&self) {
        self.corrupted.store_release(true);
        self.publish_wake_best_effort();
    }

    #[cfg(test)]
    pub(super) fn tickets(&self) -> &FifoTicketCore<Atomic, CAPACITY> {
        &self.tickets
    }

    #[cfg(all(test, not(loom), not(miri)))]
    pub(super) fn serving_ticket_for_test(&self) -> u64 {
        self.tickets.serving.load_acquire()
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn wake_generation(&self) -> u64 {
        self.wake_generation.load_acquire()
    }

    fn ensure_not_corrupted(&self) -> Result<(), FifoReservationCoreError> {
        if self.is_corrupted() {
            Err(FifoReservationCoreError::Corrupted)
        } else {
            Ok(())
        }
    }

    fn publish_wake(&self) -> Result<(), FifoReservationCoreError> {
        loop {
            let current = self.wake_generation.load_acquire();
            let Some(next) = current.checked_add(1) else {
                return Err(self.corrupt(FifoReservationCoreError::Exhausted));
            };
            if self.wake_generation.compare_release(current, next).is_ok() {
                return Ok(());
            }
        }
    }

    fn publish_wake_best_effort(&self) {
        loop {
            let current = self.wake_generation.load_acquire();
            let Some(next) = current.checked_add(1) else {
                return;
            };
            if self.wake_generation.compare_release(current, next).is_ok() {
                return;
            }
        }
    }

    fn corrupt(&self, error: FifoReservationCoreError) -> FifoReservationCoreError {
        self.corrupted.store_release(true);
        error
    }
}

const fn map_ticket_error(error: FifoTicketError) -> FifoReservationCoreError {
    match error {
        FifoTicketError::Exhausted => FifoReservationCoreError::Exhausted,
        FifoTicketError::OwnershipLost => FifoReservationCoreError::OwnershipLost,
        FifoTicketError::CancellationCorrupted => FifoReservationCoreError::CancellationCorrupted,
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests {
    use super::{FifoReservationLeaseV1, FifoReservationV1};
    use crate::allocation_test_support::count_allocations;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    #[test]
    #[doc = "pkthere-allocation-evidence|fifo-reservation-lease-v1|drop"]
    fn armed_fifo_lease_abandonment_poison_is_fixed_and_allocation_free() {
        let core = FifoReservationV1::new(
            AtomicU64::new(0),
            AtomicU64::new(0),
            [AtomicU64::new(u64::MAX)],
            AtomicBool::new(false),
            AtomicU64::new(0),
        );
        let ticket = core.allocate(false).expect("allocate FIFO ticket");
        let lease: FifoReservationLeaseV1<'_, AtomicU64, AtomicBool, 1> =
            FifoReservationLeaseV1::new(&core, ticket);
        let ((), allocations) = count_allocations(|| drop(lease));
        assert_eq!(allocations, 0, "FIFO lease Drop allocated");
        assert!(core.is_corrupted());
        assert_eq!(core.serving_ticket_for_test(), ticket);
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod fifo_core_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use super::{
        FifoReservationCoreError, FifoReservationLeaseV1, FifoReservationPoll, FifoReservationV1,
    };
    use loom::sync::atomic::{AtomicBool, AtomicU64};
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    fn core<const CAPACITY: usize>() -> FifoReservationV1<AtomicU64, AtomicBool, CAPACITY> {
        FifoReservationV1::new(
            AtomicU64::new(1),
            AtomicU64::new(1),
            std::array::from_fn(|_| AtomicU64::new(0)),
            AtomicBool::new(false),
            AtomicU64::new(0),
        )
    }

    fn check_immediate_retry_backpressure(immediate: bool) {
        loom::model(move || {
            let core = Arc::new(core::<2>());
            let first = core.allocate_immediate(false).unwrap().unwrap();
            let owner = FifoReservationLeaseV1::new(&core, first);
            let retry_core = Arc::clone(&core);
            let contender = thread::spawn(move || {
                for _ in 0..4 {
                    let result = if immediate {
                        retry_core.allocate_immediate(false)
                    } else {
                        retry_core.allocate(false).map(Some)
                    };
                    assert!(
                        result.is_ok(),
                        "nonblocking retry exhausted FIFO cancellation storage"
                    );
                    if let Some(ticket) = result.unwrap() {
                        assert!(matches!(
                            retry_core.poll(ticket, false),
                            Ok(FifoReservationPoll::Wait { .. })
                        ));
                        retry_core.cancel(ticket).unwrap();
                    }
                }
            });
            contender.join().unwrap();
            owner.validate().unwrap();
            owner.finish_recoverable().unwrap();
            let next = core.allocate_immediate(false).unwrap().unwrap();
            assert_eq!(
                next,
                first + 1,
                "failed immediate attempts consumed FIFO positions"
            );
            FifoReservationLeaseV1::new(&core, next)
                .finish_recoverable()
                .unwrap();
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-immediate-backpressure|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::nonblocking_retries_preserve_bounded_fifo_capacity"]
    fn nonblocking_retries_preserve_bounded_fifo_capacity() {
        check_immediate_retry_backpressure(true);
    }

    #[test]
    #[should_panic(expected = "nonblocking retry exhausted FIFO cancellation storage")]
    #[doc = "pkthere-evidence|fifo-immediate-backpressure-weakened|FIFO-RESERVATION-001|negative-control|loom|net::sock_mgr::fifo_core::fifo_core_loom::weakened_nonblocking_retries_exhaust_cancellation_storage"]
    fn weakened_nonblocking_retries_exhaust_cancellation_storage() {
        check_immediate_retry_backpressure(false);
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-lease-explicit-completion|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_lease_explicit_completion_cannot_double_release"]
    fn production_fifo_lease_explicit_completion_cannot_double_release() {
        loom::model(|| {
            let core = core::<3>();
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let lease = FifoReservationLeaseV1::new(&core, first);
            let ticket = lease.finish_recoverable().expect("recoverable completion");
            assert_eq!(ticket, first);
            assert_eq!(core.poll(second, false), Ok(FifoReservationPoll::Ready));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-lease-fatal-drop|FATAL-SHUTDOWN-LIVENESS|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_lease_armed_drop_poison_closes_without_serving_successor"]
    fn production_fifo_lease_armed_drop_poison_closes_without_serving_successor() {
        loom::model(|| {
            let core = core::<3>();
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let lease = FifoReservationLeaseV1::new(&core, first);
            lease.validate().expect("owned ticket");
            drop(lease);
            assert!(core.tickets().is_serving(first));
            assert!(core.is_corrupted());
            assert_eq!(
                core.poll(second, false),
                Err(FifoReservationCoreError::Corrupted)
            );
            assert_eq!(
                core.allocate(false),
                Err(FifoReservationCoreError::Corrupted)
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-fatal-cancelled-prefix|FATAL-SHUTDOWN-LIVENESS|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_fatal_abandon_never_drains_cancelled_successors"]
    fn production_fifo_fatal_abandon_never_drains_cancelled_successors() {
        loom::model(|| {
            let core = core::<4>();
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let third = core.allocate(false).expect("third ticket");
            core.cancel(third).expect("cancel later successor");
            core.cancel(second).expect("cancel immediate successor");

            drop(FifoReservationLeaseV1::new(&core, first));

            assert!(core.tickets().is_serving(first));
            assert!(core.is_corrupted());
            assert_eq!(
                core.poll(second, false),
                Err(FifoReservationCoreError::Corrupted)
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-fatal-waiter-wake|FATAL-SHUTDOWN-LIVENESS|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_waiter_racing_fatal_abandon_can_only_stop"]
    fn production_fifo_waiter_racing_fatal_abandon_can_only_stop() {
        loom::model(|| {
            let core = Arc::new(core::<3>());
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let FifoReservationPoll::Wait { wake_generation } =
                core.poll(second, false).expect("initial waiter poll")
            else {
                panic!("second ticket must wait behind the first");
            };

            let abandon_core = Arc::clone(&core);
            let abandon = thread::spawn(move || {
                assert_eq!(first, 1);
                abandon_core.fatal_abandon();
            });
            let wait_core = Arc::clone(&core);
            let waiter =
                thread::spawn(move || wait_core.wait_required(second, wake_generation, false));

            abandon.join().expect("fatal abandon actor");
            let recheck = waiter.join().expect("waiter actor");
            if matches!(recheck, Ok(true)) {
                assert_ne!(
                    core.wake_generation(),
                    wake_generation,
                    "a waiter that raced before fatal publication must observe a later wake generation"
                );
            }
            assert!(core.tickets().is_serving(first));
            assert_eq!(
                core.poll(second, false),
                Err(FifoReservationCoreError::Corrupted)
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-core-unique-ticket|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_core_allocates_unique_bounded_tickets"]
    fn production_fifo_core_allocates_unique_bounded_tickets() {
        loom::model(|| {
            let core = Arc::new(core::<2>());
            let first_core = Arc::clone(&core);
            let first = thread::spawn(move || first_core.allocate(false));
            let second_core = Arc::clone(&core);
            let second = thread::spawn(move || second_core.allocate(false));
            let first = first
                .join()
                .expect("first allocator")
                .expect("first ticket");
            let second = second
                .join()
                .expect("second allocator")
                .expect("second ticket");
            assert_ne!(first, second);
            assert_eq!(first.min(second), 1);
            assert_eq!(first.max(second), 2);
            assert_eq!(
                core.allocate(false),
                Err(FifoReservationCoreError::QueueFull)
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-cancellation-release|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_core_cancellation_and_release_cannot_strand_successor"]
    fn production_fifo_core_cancellation_and_release_cannot_strand_successor() {
        loom::model(|| {
            let core = Arc::new(core::<3>());
            let coordination = Arc::new(Mutex::new(()));
            let first = core.allocate(false).expect("first ticket");
            let cancelled = core.allocate(false).expect("cancelled ticket");
            assert_eq!((first, cancelled), (1, 2));

            let cancel_core = Arc::clone(&core);
            let cancel_coordination = Arc::clone(&coordination);
            let cancel = thread::spawn(move || {
                let _guard = cancel_coordination.lock().expect("cancel coordination");
                cancel_core.cancel(cancelled)
            });
            let release_core = Arc::clone(&core);
            let release = thread::spawn(move || {
                let _guard = coordination.lock().expect("release coordination");
                release_core.release(first)
            });
            cancel.join().expect("cancel actor").expect("cancel ticket");
            release
                .join()
                .expect("release actor")
                .expect("release ticket");
            assert!(core.tickets().is_serving(3));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-ticket-allocation|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_allocation_cannot_observe_a_false_exhaustion_during_progress"]
    fn production_fifo_allocation_cannot_observe_a_false_exhaustion_during_progress() {
        loom::model(|| {
            let core = Arc::new(core::<3>());
            let first = core.allocate(false).expect("first ticket");

            let progress_core = Arc::clone(&core);
            let progress = thread::spawn(move || {
                let ticket = progress_core.allocate(false)?;
                progress_core.release(first)?;
                progress_core.cancel(ticket)?;
                Ok::<_, FifoReservationCoreError>(ticket)
            });
            let allocate_core = Arc::clone(&core);
            let allocate = thread::spawn(move || allocate_core.allocate(false));

            let progressed = progress
                .join()
                .expect("progress actor")
                .expect("progress ticket");
            let allocated = allocate
                .join()
                .expect("allocation actor")
                .expect("concurrent ticket");
            assert_eq!(progressed.min(allocated), 2);
            assert_eq!(progressed.max(allocated), 3);
            assert!(!core.is_corrupted());
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-foreign-release|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_core_wrong_owner_cannot_release_current_ticket"]
    fn production_fifo_core_wrong_owner_cannot_release_current_ticket() {
        loom::model(|| {
            let core = core::<2>();
            let ticket = core.allocate(false).expect("ticket");
            assert_eq!(
                core.release(ticket + 1),
                Err(FifoReservationCoreError::OwnershipLost)
            );
            assert!(core.tickets().is_serving(ticket));
            assert!(core.is_corrupted());
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-contiguous-cancellation|FIFO-RESERVATION-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_core_current_cancellation_drains_cancelled_successor"]
    fn production_fifo_core_current_cancellation_drains_cancelled_successor() {
        loom::model(|| {
            let core = core::<4>();
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let third = core.allocate(false).expect("third ticket");

            core.release(first).expect("release first");
            core.cancel(third).expect("cancel successor");
            core.cancel(second).expect("cancel current");

            assert!(core.tickets().is_serving(4));
        });
    }

    #[test]
    #[should_panic(expected = "weakened non-atomic FIFO allocation duplicated a live ticket")]
    #[doc = "pkthere-evidence|fifo-ticket-allocation-weakened|FIFO-RESERVATION-001|negative-control|loom|net::sock_mgr::fifo_core::fifo_core_loom::weakened_non_atomic_ticket_allocation_duplicates_a_live_reservation"]
    fn weakened_non_atomic_ticket_allocation_duplicates_a_live_reservation() {
        loom::model(|| {
            let core = Arc::new(core::<2>());
            let first_core = Arc::clone(&core);
            let first = thread::spawn(move || {
                let ticket = first_core
                    .tickets
                    .next
                    .load(loom::sync::atomic::Ordering::Relaxed);
                thread::yield_now();
                first_core
                    .tickets
                    .next
                    .store(ticket + 1, loom::sync::atomic::Ordering::Relaxed);
                ticket
            });
            let second_core = Arc::clone(&core);
            let second = thread::spawn(move || {
                let ticket = second_core
                    .tickets
                    .next
                    .load(loom::sync::atomic::Ordering::Relaxed);
                thread::yield_now();
                second_core
                    .tickets
                    .next
                    .store(ticket + 1, loom::sync::atomic::Ordering::Relaxed);
                ticket
            });
            assert_ne!(
                first.join().expect("first allocator"),
                second.join().expect("second allocator"),
                "weakened non-atomic FIFO allocation duplicated a live ticket"
            );
        });
    }

    #[test]
    #[should_panic(expected = "weakened FIFO release lost the last-owner wake generation")]
    #[doc = "pkthere-evidence|fifo-wake-generation-weakened|WRITER-PROGRESS-001|negative-control|loom|net::sock_mgr::fifo_core::fifo_core_loom::weakened_release_without_wake_generation_strands_the_ready_successor"]
    fn weakened_release_without_wake_generation_strands_the_ready_successor() {
        loom::model(|| {
            let core = Arc::new(core::<2>());
            core.wake_generation
                .store(7, loom::sync::atomic::Ordering::Release);
            let observed_generation = core
                .wake_generation
                .load(loom::sync::atomic::Ordering::Acquire);
            let release_core = Arc::clone(&core);
            let release = thread::spawn(move || {
                release_core
                    .tickets
                    .serving
                    .store(2, loom::sync::atomic::Ordering::Release);
                // Weakened fact: the real core increments wake_generation
                // after advancing the serving ticket.
            });
            release.join().expect("release actor");
            let successor_is_ready = core
                .tickets
                .serving
                .load(loom::sync::atomic::Ordering::Acquire)
                == 2;
            let waiter_was_not_woken = core
                .wake_generation
                .load(loom::sync::atomic::Ordering::Acquire)
                == observed_generation;
            assert!(
                !(successor_is_ready && waiter_was_not_woken),
                "weakened FIFO release lost the last-owner wake generation"
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-wake-generation|WRITER-PROGRESS-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_reservation_wake_generation_closes_last_owner_race"]
    fn production_fifo_reservation_wake_generation_closes_last_owner_race() {
        loom::model(|| {
            let core = Arc::new(core::<3>());
            let first = core.allocate(false).expect("first ticket");
            let second = core.allocate(false).expect("second ticket");
            let FifoReservationPoll::Wait { wake_generation } =
                core.poll(second, false).expect("poll second")
            else {
                panic!("second reservation must initially wait");
            };

            let release_core = Arc::clone(&core);
            let release = thread::spawn(move || release_core.release(first));
            let wait_core = Arc::clone(&core);
            let recheck =
                thread::spawn(move || wait_core.wait_required(second, wake_generation, false));

            release
                .join()
                .expect("release actor")
                .expect("release first");
            let should_wait = recheck
                .join()
                .expect("recheck actor")
                .expect("recheck reservation");
            if should_wait {
                assert_eq!(
                    core.poll(second, false),
                    Ok(FifoReservationPoll::Ready),
                    "a waiter may sleep only before the releasing publication; its condition is then already ready"
                );
            }
            assert_eq!(core.poll(second, false), Ok(FifoReservationPoll::Ready));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|fifo-shutdown-cancellation|WRITER-PROGRESS-001|production-core|loom|net::sock_mgr::fifo_core::fifo_core_loom::production_fifo_reservation_shutdown_prevents_new_ownership"]
    fn production_fifo_reservation_shutdown_prevents_new_ownership() {
        loom::model(|| {
            let core = core::<2>();
            assert_eq!(core.allocate(true), Err(FifoReservationCoreError::Shutdown));
            let ticket = core.allocate(false).expect("ticket before shutdown");
            assert_eq!(core.poll(ticket, true), Ok(FifoReservationPoll::Shutdown));
            core.cancel(ticket).expect("shutdown cancellation");
            assert!(core.tickets().is_serving(2));
        });
    }
}
