use crate::authority::AtomicProtocolId::ReservationOwnership;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityInstance;
use crate::authority::AuthorityScope;
use crate::authority::AuthoritySpec;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::manager_reservation_emergency_failure_code;
use crate::authority::tags::ManagerTransaction;
use crate::net::sock_mgr::fifo_core::FifoReservationCoreError;
use crate::net::sock_mgr::fifo_core::FifoReservationLeaseV1;
use crate::net::sock_mgr::fifo_core::FifoReservationPoll::Ready;
use crate::net::sock_mgr::fifo_core::FifoReservationPoll::Shutdown;
use crate::net::sock_mgr::fifo_core::FifoReservationPoll::Wait;
use crate::net::sock_mgr::fifo_core::FifoReservationV1;
use crate::runtime_support::FailureClass;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::format_debug;
use crate::runtime_support::process_shutdown_requested;
use crate::runtime_support::publish_process_fatal_static;
use std::fmt;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

pub(super) const MAX_CANCELLED_TICKETS: usize = 256;
pub(crate) const MANAGER_RESERVATION_TIMEOUT: Duration = Duration::from_secs(1);
/// A topology publication that collides with a serving I/O lane retains its
/// exact prepared bundle and retries on this owned deadline. This is not an
/// event-loop fallback scan: no retry deadline exists without an owned,
/// contended publication transaction.
pub(crate) const TOPOLOGY_PUBLICATION_RETRY_DELAY: Duration = Duration::from_micros(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReservationError {
    TimedOut,
    Shutdown,
    QueueFull,
    TicketExhausted,
    OwnershipLost,
    CancellationCorrupted,
}

impl fmt::Display for ReservationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        format_debug(self, formatter)
    }
}

impl std::error::Error for ReservationError {}

impl ReservationError {
    pub(crate) const fn class(self) -> FailureClass {
        match self {
            Self::TimedOut => FailureClass::RetryableContention,
            Self::Shutdown => FailureClass::Shutdown,
            Self::QueueFull => FailureClass::OperationFailed,
            Self::TicketExhausted | Self::OwnershipLost | Self::CancellationCorrupted => {
                FailureClass::FatalInvariant
            }
        }
    }
}

/// FIFO manager reservation whose guard never retains a `MutexGuard`.
///
/// The serving ticket is both queue position and ownership authority. Keeping
/// those facts in one atomic prevents a release from exposing a split
/// `unowned/current-ticket` state. Production acquisition is nonblocking;
/// deterministic tests poll the same atomic state without a hidden condvar.
pub(crate) struct ManagerTransactionV1<Tag: AuthoritySpec = ManagerTransaction> {
    instance_key: u64,
    pub(super) core: FifoReservationV1<
        AuthorityAtomic<Tag, AtomicU64>,
        AuthorityAtomic<Tag, AtomicBool>,
        MAX_CANCELLED_TICKETS,
    >,
    _tag: PhantomData<Tag>,
}

type ManagerReservationLeaseV1<'a, Tag> = FifoReservationLeaseV1<
    'a,
    AuthorityAtomic<Tag, AtomicU64>,
    AuthorityAtomic<Tag, AtomicBool>,
    MAX_CANCELLED_TICKETS,
>;

#[must_use = "manager transaction authority must remain held until guard release"]
pub(crate) struct ManagerTransactionGuardV1<'a, Tag: AuthoritySpec = ManagerTransaction> {
    owner: &'a ManagerTransactionV1<Tag>,
    lease: ManuallyDrop<Option<ManagerReservationLeaseV1<'a, Tag>>>,
    authority: ManuallyDrop<Option<AuthorityScope<Tag>>>,
    terminal: bool,
}

/// A FIFO ticket retained while an orthogonal directional lifecycle owner is
/// claimed. Parking consumes the thread-local audit scope but does not release
/// or transfer the serving ticket.
#[must_use = "parked manager transaction must reach explicit FIFO release"]
pub(crate) struct ParkedManagerTransactionGuardV1<'a, Tag: AuthoritySpec = ManagerTransaction> {
    owner: &'a ManagerTransactionV1<Tag>,
    lease: ManuallyDrop<Option<ManagerReservationLeaseV1<'a, Tag>>>,
    terminal: bool,
}

/// An owning FIFO reservation used when a control-plane transaction must span
/// more than one event-loop turn. Unlike [`ManagerTransactionGuardV1`], this
/// token owns the reservation coordinator and therefore cannot borrow a stack
/// frame that is suspended while worker acknowledgements arrive.
#[must_use = "owned manager transaction authority must reach explicit release"]
pub(crate) struct OwnedManagerTransactionGuardV1<Tag: AuthoritySpec = ManagerTransaction> {
    owner: Option<ManuallyDrop<Arc<ManagerTransactionV1<Tag>>>>,
    ticket: NonZeroU64,
    armed: bool,
}

#[must_use]
pub(crate) struct CommittedReservationV1 {
    _ticket: NonZeroU64,
}

impl CommittedReservationV1 {
    pub(crate) const fn confirm(self) {}

    #[cfg(test)]
    pub(super) fn ticket(&self) -> NonZeroU64 {
        self._ticket
    }
}

impl ManagerTransactionV1<ManagerTransaction> {
    #[cfg(test)]
    pub(crate) fn new(instance_key: u64) -> Self {
        Self::new_tagged(instance_key)
    }
}

impl<Tag: AuthoritySpec> ManagerTransactionV1<Tag> {
    pub(crate) fn new_tagged(instance_key: u64) -> Self {
        Self {
            instance_key,
            core: FifoReservationV1::new(
                AuthorityAtomic::new_u64(1, ReservationOwnership),
                AuthorityAtomic::new_u64(1, ReservationOwnership),
                [const { AuthorityAtomic::new_u64(0, ReservationOwnership) };
                    MAX_CANCELLED_TICKETS],
                AuthorityAtomic::new_bool(false, ReservationOwnership),
                AuthorityAtomic::new_u64(0, ReservationOwnership),
            ),
            _tag: PhantomData,
        }
    }

    #[track_caller]
    pub(crate) fn try_reserve(
        &self,
    ) -> Result<ManagerTransactionGuardV1<'_, Tag>, ReservationError> {
        if self.core.is_corrupted() {
            return Err(ReservationError::CancellationCorrupted);
        }
        let ticket = self.allocate_immediate_ticket()?;
        match self
            .core
            .poll(ticket.get(), process_shutdown_requested())
            .map_err(|error| self.map_core_error(error))?
        {
            Ready => Ok(self.guard_for(ticket)),
            Shutdown => {
                self.cancel(ticket)?;
                Err(ReservationError::Shutdown)
            }
            Wait { .. } => {
                self.cancel(ticket)?;
                Err(ReservationError::TimedOut)
            }
        }
    }

    /// Reserves the same FIFO protocol as [`Self::try_reserve`], but returns a
    /// non-borrowing token suitable for an asynchronous control-plane phase.
    #[track_caller]
    pub(crate) fn try_reserve_owned(
        self: &Arc<Self>,
    ) -> Result<OwnedManagerTransactionGuardV1<Tag>, ReservationError> {
        if self.core.is_corrupted() {
            return Err(ReservationError::CancellationCorrupted);
        }
        let ticket = self.allocate_immediate_ticket()?;
        match self
            .core
            .poll(ticket.get(), process_shutdown_requested())
            .map_err(|error| self.map_core_error(error))?
        {
            Ready => Ok(OwnedManagerTransactionGuardV1 {
                owner: Some(ManuallyDrop::new(clone_shared_owner(self))),
                ticket,
                armed: true,
            }),
            Shutdown => {
                self.cancel(ticket)?;
                Err(ReservationError::Shutdown)
            }
            Wait { .. } => {
                self.cancel(ticket)?;
                Err(ReservationError::TimedOut)
            }
        }
    }

    #[cfg(test)]
    #[track_caller]
    pub(crate) fn reserve_until(
        &self,
        deadline: Instant,
    ) -> Result<ManagerTransactionGuardV1<'_, Tag>, ReservationError> {
        if self.core.is_corrupted() {
            publish_process_fatal_static("FIFO reservation authority was already corrupted");
            return Err(ReservationError::CancellationCorrupted);
        }
        let ticket = self.allocate_ticket()?;
        loop {
            match self
                .core
                .poll(ticket.get(), process_shutdown_requested())
                .map_err(|error| self.map_core_error(error))?
            {
                Ready => {
                    return Ok(self.guard_for(ticket));
                }
                Shutdown => {
                    self.cancel(ticket)?;
                    return Err(ReservationError::Shutdown);
                }
                Wait { .. } => {
                    if Instant::now() >= deadline {
                        self.cancel(ticket)?;
                        return Err(ReservationError::TimedOut);
                    }
                    std::thread::yield_now();
                }
            }
        }
    }

    #[track_caller]
    fn guard_for(&self, ticket: NonZeroU64) -> ManagerTransactionGuardV1<'_, Tag> {
        ManagerTransactionGuardV1 {
            owner: self,
            lease: ManuallyDrop::new(Some(FifoReservationLeaseV1::new(&self.core, ticket.get()))),
            authority: ManuallyDrop::new(Some(
                AuthorityScope::enter_at(
                    AuthorityInstance {
                        id: Tag::RECORD.id,
                        flow: self.instance_key,
                        direction: 0,
                        kind: 0,
                        session: ticket.get(),
                    },
                    std::panic::Location::caller(),
                )
                .unwrap_or_else(|error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "manager transaction authority order was violated: {error}"
                    ))
                }),
            )),
            terminal: false,
        }
    }

    #[cfg(test)]
    fn allocate_ticket(&self) -> Result<NonZeroU64, ReservationError> {
        let ticket = self
            .core
            .allocate(process_shutdown_requested())
            .map_err(|error| self.map_core_error(error))?;
        NonZeroU64::new(ticket).ok_or_else(|| self.corrupt(ReservationError::TicketExhausted))
    }

    fn allocate_immediate_ticket(&self) -> Result<NonZeroU64, ReservationError> {
        let ticket = self
            .core
            .allocate_immediate(process_shutdown_requested())
            .map_err(|error| self.map_core_error(error))?
            .ok_or(ReservationError::TimedOut)?;
        NonZeroU64::new(ticket).ok_or_else(|| self.corrupt(ReservationError::TicketExhausted))
    }

    fn cancel(&self, ticket: NonZeroU64) -> Result<(), ReservationError> {
        self.core
            .cancel(ticket.get())
            .map_err(|error| self.map_core_error(error))?;
        Ok(())
    }

    fn corrupt(&self, error: ReservationError) -> ReservationError {
        self.core.force_corrupted();
        publish_process_fatal_static("FIFO reservation authority corrupted");
        error
    }

    fn map_core_error(&self, error: FifoReservationCoreError) -> ReservationError {
        let mapped = match error {
            FifoReservationCoreError::QueueFull => return ReservationError::QueueFull,
            FifoReservationCoreError::Shutdown => return ReservationError::Shutdown,
            FifoReservationCoreError::Exhausted => ReservationError::TicketExhausted,
            FifoReservationCoreError::OwnershipLost => ReservationError::OwnershipLost,
            FifoReservationCoreError::CancellationCorrupted
            | FifoReservationCoreError::Corrupted => ReservationError::CancellationCorrupted,
        };
        self.corrupt(mapped)
    }
}

impl<Tag: AuthoritySpec> OwnedManagerTransactionGuardV1<Tag> {
    fn owner(&self) -> &ManagerTransactionV1<Tag> {
        self.owner.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("owned manager reservation lost its coordinator")
        })
    }

    pub(crate) const fn ticket(&self) -> NonZeroU64 {
        self.ticket
    }

    pub(crate) fn validate(&self) -> Result<(), ReservationError> {
        if !self.armed {
            return Err(ReservationError::OwnershipLost);
        }
        self.owner()
            .core
            .validate(self.ticket.get())
            .map_err(|error| self.owner().map_core_error(error))
    }

    pub(crate) fn commit(mut self) -> Result<CommittedReservationV1, ReservationError> {
        self.validate()?;
        self.armed = false;
        let result = self
            .owner()
            .core
            .release(self.ticket.get())
            .map_err(|error| self.owner().map_core_error(error));
        drop(self.owner.take().map(ManuallyDrop::into_inner));
        result?;
        Ok(CommittedReservationV1 {
            _ticket: self.ticket,
        })
    }

    pub(crate) fn abandon_fatally(mut self) {
        if self.armed {
            self.armed = false;
            self.owner().core.fatal_abandon();
            drop(self.owner.take().map(ManuallyDrop::into_inner));
        }
    }
}

impl<Tag: AuthoritySpec> Drop for OwnedManagerTransactionGuardV1<Tag> {
    #[doc = "pkthere-allocation-owner|owned-manager-transaction-guard-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            // Abandonment must never enter `owner()`: that accessor publishes
            // a formatted fatal error and parks the failing thread when the
            // coordinator is absent.  Drop is the last-resort path and may
            // only perform bounded fixed publication against custody that is
            // still present.
            if let Some(owner) = self.owner.as_ref() {
                owner.core.fatal_abandon();
            }
            #[cfg(not(test))]
            latch_emergency_failure_code(manager_reservation_emergency_failure_code(2));
        }
    }
}

impl<'a, Tag: AuthoritySpec> ManagerTransactionGuardV1<'a, Tag> {
    pub(crate) fn ticket(&self) -> NonZeroU64 {
        let ticket = self.lease.as_ref().map_or(0, |lease| lease.ticket());
        NonZeroU64::new(ticket).unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!(
                "manager transaction lease exposed a zero ticket"
            ))
        })
    }

    pub(crate) fn validate(&self) -> Result<(), ReservationError> {
        self.lease
            .as_ref()
            .ok_or(ReservationError::OwnershipLost)?
            .validate()
            .map_err(|error| self.owner.map_core_error(error))
    }

    pub(crate) fn park(
        mut self,
    ) -> Result<ParkedManagerTransactionGuardV1<'a, Tag>, ReservationError> {
        self.validate()?;
        let lease = self.lease.take().ok_or(ReservationError::OwnershipLost)?;
        let authority = self
            .authority
            .take()
            .ok_or(ReservationError::OwnershipLost)?;
        self.terminal = true;
        authority.terminal_release();
        Ok(ParkedManagerTransactionGuardV1 {
            owner: self.owner,
            lease: ManuallyDrop::new(Some(lease)),
            terminal: false,
        })
    }

    pub(crate) fn commit(mut self) -> Result<CommittedReservationV1, ReservationError> {
        let lease = self.lease.take().ok_or(ReservationError::OwnershipLost)?;
        let authority = self.authority.take();
        self.terminal = true;
        authority
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "manager transaction lost its exact authority scope",
                )
            })
            .terminal_release();
        let ticket = lease
            .finish_recoverable()
            .map_err(|error| self.owner.map_core_error(error))?;
        let ticket = NonZeroU64::new(ticket).ok_or(ReservationError::TicketExhausted)?;
        Ok(CommittedReservationV1 { _ticket: ticket })
    }

    #[cfg(test)]
    pub(crate) fn rollback(self) -> Result<(), ReservationError> {
        self.commit().map(CommittedReservationV1::confirm)
    }

    /// Consumes an armed reservation without serving a successor.
    ///
    /// This terminal is reserved for an already-fatal owning transaction. The
    /// lease destructor poisons the FIFO and preserves shutdown wakeability.
    pub(crate) fn abandon_fatally(mut self) {
        let authority = self.authority.take();
        let lease = self.lease.take();
        self.terminal = true;
        drop(authority);
        if let Some(lease) = lease {
            drop(lease);
        }
    }
}

impl<Tag: AuthoritySpec> ParkedManagerTransactionGuardV1<'_, Tag> {
    pub(crate) fn validate(&self) -> Result<(), ReservationError> {
        self.lease
            .as_ref()
            .ok_or(ReservationError::OwnershipLost)?
            .validate()
            .map_err(|error| self.owner.map_core_error(error))
    }

    pub(crate) fn commit(mut self) -> Result<CommittedReservationV1, ReservationError> {
        let lease = self.lease.take().ok_or(ReservationError::OwnershipLost)?;
        self.terminal = true;
        let ticket = lease
            .finish_recoverable()
            .map_err(|error| self.owner.map_core_error(error))?;
        let ticket = NonZeroU64::new(ticket).ok_or(ReservationError::TicketExhausted)?;
        Ok(CommittedReservationV1 { _ticket: ticket })
    }

    pub(crate) fn abandon_fatally(mut self) {
        let lease = self.lease.take();
        self.terminal = true;
        if let Some(lease) = lease {
            drop(lease);
        }
    }
}

impl<Tag: AuthoritySpec> Drop for ParkedManagerTransactionGuardV1<'_, Tag> {
    #[doc = "pkthere-allocation-owner|parked-manager-guard-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(manager_reservation_emergency_failure_code(3));
        }
    }
}

impl<Tag: AuthoritySpec> Drop for ManagerTransactionGuardV1<'_, Tag> {
    #[doc = "pkthere-allocation-owner|manager-transaction-guard-v1|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            self.owner.core.fatal_abandon();
            #[cfg(not(test))]
            latch_emergency_failure_code(manager_reservation_emergency_failure_code(2));
        }
    }
}
#[cfg(test)]
mod transaction_lock_unit_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::authority::AtomicProtocolId::ReservationOwnership;
    use crate::authority::{AuthorityAtomic, tags};
    use crate::net::sock_mgr::fifo_core::{FifoReservationCoreError, FifoReservationV1};
    use crate::net::sock_mgr::transaction_lock::{
        MANAGER_RESERVATION_TIMEOUT, MAX_CANCELLED_TICKETS, ManagerTransactionGuardV1,
        ManagerTransactionV1, OwnedManagerTransactionGuardV1, ParkedManagerTransactionGuardV1,
        ReservationError,
    };
    use crate::runtime_support::FailureClass;
    use crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT;
    use crate::test_timing::NO_PROGRESS_OBSERVATION_WAIT;
    use crate::test_timing::TOPOLOGY_RESERVATION_WAIT;
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Instant;

    #[test]
    #[doc = "pkthere-evidence|manager-immediate-backpressure|FIFO-RESERVATION-001|production-core|native|net::sock_mgr::transaction_lock::transaction_lock_unit_tests::repeated_immediate_reservations_do_not_consume_cancellation_capacity"]
    #[doc = "pkthere-allocation-supplement|manager-immediate-backpressure"]
    fn repeated_immediate_reservations_do_not_consume_cancellation_capacity() {
        let transaction = Arc::new(ManagerTransactionV1::new(1));
        let owner = transaction.try_reserve_owned().unwrap();
        let ((), allocations) = count_allocations(|| {
            for _ in 0..MAX_CANCELLED_TICKETS * 4 {
                assert!(matches!(
                    transaction.try_reserve(),
                    Err(ReservationError::TimedOut)
                ));
                assert!(matches!(
                    transaction.try_reserve_owned(),
                    Err(ReservationError::TimedOut)
                ));
            }
        });
        assert_eq!(allocations, 0);
        owner.commit().unwrap().confirm();
        let successor = transaction.try_reserve_owned().unwrap();
        assert_eq!(successor.commit().unwrap().ticket().get(), 2);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|parked-manager-guard-v1|drop"]
    fn parked_manager_abandonment_keeps_the_fifo_closed_without_allocating() {
        let transaction = ManagerTransactionV1::new(1);
        let guard = transaction.try_reserve().unwrap();
        let parked: ParkedManagerTransactionGuardV1<'_> = guard.park().unwrap();
        let ((), allocations) = count_allocations(|| drop(parked));
        assert_eq!(allocations, 0);
        assert!(matches!(
            transaction.try_reserve(),
            Err(ReservationError::TimedOut)
        ));
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|manager-transaction-guard-v1|drop"]
    fn borrowed_manager_guard_abandonment_is_allocation_free_and_retains_ticket() {
        let transaction = ManagerTransactionV1::new(1);
        let guard: ManagerTransactionGuardV1<'_> = transaction
            .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
            .expect("reserve borrowed manager ticket");
        let ((), allocations) = count_allocations(|| drop(guard));
        assert_eq!(allocations, 0, "borrowed manager guard Drop allocated");
        assert!(matches!(
            transaction.reserve_until(Instant::now()),
            Err(ReservationError::CancellationCorrupted | ReservationError::TimedOut)
        ));
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|owned-manager-transaction-guard-v1|drop"]
    fn owned_manager_guard_abandonment_is_allocation_free_and_retains_coordinator() {
        let transaction = Arc::new(ManagerTransactionV1::new(1));
        let guard: OwnedManagerTransactionGuardV1 = transaction
            .try_reserve_owned()
            .expect("reserve owned manager ticket");
        let ((), allocations) = count_allocations(|| drop(guard));
        assert_eq!(allocations, 0, "owned manager guard Drop allocated");
        assert_eq!(
            Arc::strong_count(&transaction),
            2,
            "armed Drop released the retained reservation coordinator"
        );
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|owned-manager-missing-coordinator-abandonment-v1"]
    fn owned_manager_guard_missing_coordinator_cannot_enter_fatal_park_path() {
        let guard: OwnedManagerTransactionGuardV1 = OwnedManagerTransactionGuardV1 {
            owner: None,
            ticket: NonZeroU64::new(1).expect("nonzero modeled ticket"),
            armed: true,
        };
        let ((), allocations) = count_allocations(|| drop(guard));
        assert_eq!(allocations, 0);
    }

    #[test]
    fn reservation_error_classification_is_exhaustive() {
        assert_eq!(
            ReservationError::TimedOut.class(),
            FailureClass::RetryableContention
        );
        assert_eq!(
            ReservationError::QueueFull.class(),
            FailureClass::OperationFailed
        );
        assert_eq!(ReservationError::Shutdown.class(), FailureClass::Shutdown);
        for error in [
            ReservationError::TicketExhausted,
            ReservationError::OwnershipLost,
            ReservationError::CancellationCorrupted,
        ] {
            assert_eq!(error.class(), FailureClass::FatalInvariant);
        }
    }

    #[test]
    fn reservation_is_fifo_and_consuming_completion_does_not_double_release() {
        let transaction = Arc::new(ManagerTransactionV1::new(1));
        let first = transaction
            .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
            .expect("first reservation");
        let barrier = Arc::new(Barrier::new(2));
        let contender_transaction = Arc::clone(&transaction);
        let contender_barrier = Arc::clone(&barrier);
        let contender = thread::spawn(move || {
            contender_barrier.wait();
            contender_transaction
                .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
                .expect("second reservation")
                .commit()
                .expect("commit second")
                .ticket()
        });
        barrier.wait();
        let first_ticket = first.commit().expect("commit first").ticket();
        let second_ticket = contender.join().expect("join contender");
        assert!(first_ticket < second_ticket);
    }

    #[test]
    fn explicit_consuming_completion_preserves_fifo_liveness() {
        let transaction = ManagerTransactionV1::new(1);
        let first = transaction
            .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
            .expect("first reservation");
        let first_ticket = first.ticket();
        first.commit().expect("explicit first terminal").confirm();

        let second = transaction
            .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
            .expect("second reservation after recoverable scope exit");
        assert!(second.ticket() > first_ticket);
        second.rollback().expect("release second reservation");
    }

    #[test]
    fn panic_with_live_guard_poisons_authority_and_never_serves_successor() {
        let transaction = ManagerTransactionV1::new(1);
        let first = transaction
            .reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT)
            .expect("first reservation");
        let first_ticket = first.ticket().get();
        let successor = transaction
            .core
            .allocate(false)
            .expect("successor ticket before panic");

        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _first = first;
            panic!("inject fatal manager unwind");
        }));
        assert!(unwind.is_err());
        assert!(transaction.core.is_corrupted());
        assert!(transaction.core.tickets().is_serving(first_ticket));
        assert!(matches!(
            transaction.core.poll(successor, false),
            Err(FifoReservationCoreError::Corrupted)
        ));
        assert!(matches!(
            transaction.reserve_until(Instant::now() + MANAGER_RESERVATION_TIMEOUT),
            Err(ReservationError::CancellationCorrupted)
        ));
    }

    #[test]
    fn timed_out_ticket_is_cancelled_without_blocking_its_successor() {
        let transaction = ManagerTransactionV1::new(1);
        let first = transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("first");
        assert!(matches!(
            transaction.reserve_until(Instant::now()),
            Err(ReservationError::TimedOut)
        ));
        first.rollback().expect("release first");
        transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("successor")
            .rollback()
            .expect("release successor");
    }

    #[test]
    fn queue_capacity_and_core_ticket_exhaustion_fail_before_reuse() {
        let queue_full = ManagerTransactionV1::new(1);
        for expected in 1..=MAX_CANCELLED_TICKETS as u64 {
            assert_eq!(queue_full.core.allocate(false), Ok(expected));
        }
        assert!(matches!(
            queue_full.reserve_until(Instant::now() + crate::test_timing::CONDITION_TIMEOUT_PROBE),
            Err(ReservationError::QueueFull)
        ));

        let exhausted = FifoReservationV1::<
            AuthorityAtomic<tags::ManagerTransaction, AtomicU64>,
            AuthorityAtomic<tags::ManagerTransaction, AtomicBool>,
            MAX_CANCELLED_TICKETS,
        >::new(
            AuthorityAtomic::new_u64(u64::MAX, ReservationOwnership),
            AuthorityAtomic::new_u64(u64::MAX, ReservationOwnership),
            std::array::from_fn(|_| AuthorityAtomic::new_u64(0, ReservationOwnership)),
            AuthorityAtomic::new_bool(false, ReservationOwnership),
            AuthorityAtomic::new_u64(0, ReservationOwnership),
        );
        assert_eq!(
            exhausted.allocate(false),
            Err(FifoReservationCoreError::Exhausted)
        );
    }

    #[test]
    fn contention_timeout_uses_the_original_deadline() {
        let transaction = ManagerTransactionV1::new(1);
        let held = transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("held reservation");
        let started = Instant::now();
        let deadline = started + NO_PROGRESS_OBSERVATION_WAIT;
        assert!(matches!(
            transaction.reserve_until(deadline),
            Err(ReservationError::TimedOut)
        ));
        assert!(
            started.elapsed() < crate::test_timing::CANCELLATION_COMPLETION_BOUND,
            "reservation retries must not restart the outer deadline"
        );
        held.rollback().expect("release held reservation");
    }

    #[test]
    fn armed_cleanup_never_clears_or_serves_after_ownership_corruption() {
        let transaction = ManagerTransactionV1::new(1);
        let reservation = transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("reservation");
        transaction
            .core
            .release(reservation.ticket().get())
            .expect("advance the production FIFO before stale guard cleanup");
        drop(reservation);
        assert!(
            transaction.core.tickets().is_serving(2),
            "fatal cleanup must not clear or advance the observed owner"
        );
        assert!(transaction.core.is_corrupted());
    }

    #[test]
    fn concurrent_short_reservations_and_cancellations_preserve_ownership() {
        const WORKERS: usize = 4;
        const ITERATIONS: usize = 500;

        let transaction = Arc::new(ManagerTransactionV1::new(1));
        let start = Arc::new(Barrier::new(WORKERS + 1));
        let workers = (0..WORKERS)
            .map(|worker| {
                let transaction = Arc::clone(&transaction);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    for iteration in 0..ITERATIONS {
                        let deadline = if (worker + iteration) % 17 == 0 {
                            Instant::now()
                        } else {
                            Instant::now() + BLOCKED_OPERATION_OBSERVATION_WAIT
                        };
                        match transaction.reserve_until(deadline) {
                            Ok(reservation) => {
                                reservation.validate().expect("reservation ownership");
                                reservation
                                    .commit()
                                    .expect("explicit reservation terminal")
                                    .confirm();
                            }
                            Err(ReservationError::TimedOut | ReservationError::QueueFull) => {}
                            Err(error) => panic!("unexpected reservation failure: {error}"),
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        start.wait();
        for worker in workers {
            worker.join().expect("join reservation worker");
        }
        assert!(
            !transaction.core.is_corrupted(),
            "valid contention must not corrupt reservation ownership"
        );
        transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("bounded rejections leave no stranded FIFO ticket")
            .rollback()
            .expect("final reservation releases cleanly");
    }

    #[test]
    fn cancelling_the_current_ticket_drains_an_already_cancelled_successor() {
        let transaction = ManagerTransactionV1::new(1);
        let first = transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("first reservation");
        let second = transaction.core.allocate(false).expect("second ticket");
        let third = transaction.core.allocate(false).expect("third ticket");

        first.rollback().expect("release first");
        transaction.core.cancel(third).expect("cancel successor");
        transaction.core.cancel(second).expect("cancel current");

        transaction
            .reserve_until(Instant::now() + TOPOLOGY_RESERVATION_WAIT)
            .expect("contiguous cancellation prefix is drained")
            .rollback()
            .expect("release final reservation");
    }
}
