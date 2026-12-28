use super::{WatchdogIdleAuthorizationV1, WatchdogIdleFailureV1};
use crate::net::sock_mgr::ClientFlowClearPreflightV1;
use std::mem::ManuallyDrop;

/// Explicit terminal for descriptor-bearing clear preparation when the exact
/// deadline authority declines or cannot authorize the transition.
#[must_use = "watchdog clear preflight must be consumed into clear or retirement"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundWatchdogPreflightCancellationV1 {
    preflight: ManuallyDrop<Option<ClientFlowClearPreflightV1>>,
}

impl BoundWatchdogPreflightCancellationV1 {
    pub(super) const fn bind(preflight: Option<ClientFlowClearPreflightV1>) -> Self {
        Self {
            preflight: ManuallyDrop::new(preflight),
        }
    }

    pub(super) fn terminalize(self) -> Result<(), WatchdogIdleFailureV1> {
        ManuallyDrop::into_inner(self.preflight).map_or(Ok(()), |preflight| {
            preflight
                .retire_unpublished()
                .map_err(|error| WatchdogIdleFailureV1::ClientFlowClear(error.diagnostic_code()))
        })
    }
}

/// Exact cancellation owner after deadline authorization but before a clear
/// publication commits. It owns both physical preparation and flow authority.
#[must_use = "authorized watchdog preclear must publish or cancel exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundWatchdogAuthorizedPreclearCancellationV1 {
    authorization: ManuallyDrop<WatchdogIdleAuthorizationV1>,
    preflight: ManuallyDrop<Option<ClientFlowClearPreflightV1>>,
}

impl BoundWatchdogAuthorizedPreclearCancellationV1 {
    pub(super) const fn bind(
        authorization: WatchdogIdleAuthorizationV1,
        preflight: Option<ClientFlowClearPreflightV1>,
    ) -> Self {
        Self {
            authorization: ManuallyDrop::new(authorization),
            preflight: ManuallyDrop::new(preflight),
        }
    }

    pub(super) fn terminalize(self) -> Result<(), WatchdogIdleFailureV1> {
        let authorization = ManuallyDrop::into_inner(self.authorization);
        let retirement = ManuallyDrop::into_inner(self.preflight).map_or(Ok(()), |preflight| {
            preflight
                .retire_unpublished()
                .map_err(|error| WatchdogIdleFailureV1::ClientFlowClear(error.diagnostic_code()))
        });
        let cancellation = authorization
            .reservation
            .cancel_unpublished()
            .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion);
        retirement.and(cancellation)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::super::WatchdogIdleAuthorizationV1;
    use super::{
        BoundWatchdogAuthorizedPreclearCancellationV1, BoundWatchdogPreflightCancellationV1,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::atomic_core::IdleTransitionAttempt::Authorized;
    use crate::atomic_core::{
        IdleTransitionBackend, MonotonicClockV1, RevalidatedDeadlineV1, attempt_idle_transition,
    };
    use crate::flow_state::{ClientFlowTransactionV1, FlowRuntimeStateV1};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct FixedClockV1(Instant);

    impl MonotonicClockV1 for FixedClockV1 {
        type Duration = Duration;
        type Instant = Instant;

        fn sample(&self) -> Self::Instant {
            self.0
        }

        fn checked_add(
            &self,
            instant: Self::Instant,
            duration: Self::Duration,
        ) -> Option<Self::Instant> {
            instant.checked_add(duration)
        }
    }

    #[must_use = "authorization fixture must enter the modeled timeout transition"]
    struct AuthorizationFixtureV1 {
        state: Arc<FlowRuntimeStateV1>,
    }

    impl IdleTransitionBackend for AuthorizationFixtureV1 {
        type Authorization = WatchdogIdleAuthorizationV1;
        type Error = ();
        type Instant = Instant;
        type Reservation = ClientFlowTransactionV1<'static>;

        fn tentative_timeout(&mut self, _now: Self::Instant) -> Result<bool, Self::Error> {
            Ok(true)
        }

        fn reserve_and_drain(&mut self) -> Result<Self::Reservation, Self::Error> {
            self.state.try_reserve_client_flow_owned().map_err(|_| ())
        }

        fn revalidate_after_drain(
            &mut self,
            _reservation: &Self::Reservation,
            _now: Self::Instant,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        fn authorize(
            self,
            reservation: Self::Reservation,
            deadline: RevalidatedDeadlineV1<Self::Instant>,
        ) -> Self::Authorization {
            WatchdogIdleAuthorizationV1 {
                reservation,
                deadline,
            }
        }
    }

    fn authorized_cancellation_fixture() -> (
        Arc<FlowRuntimeStateV1>,
        BoundWatchdogAuthorizedPreclearCancellationV1,
    ) {
        let state = Arc::new(FlowRuntimeStateV1::new());
        let attempt = attempt_idle_transition(
            &FixedClockV1(Instant::now()),
            AuthorizationFixtureV1 {
                state: Arc::clone(&state),
            },
        )
        .expect("authorize cancellation fixture");
        let Authorized(authorization) = attempt else {
            panic!("fixture must mint exact authorization")
        };
        (
            state,
            BoundWatchdogAuthorizedPreclearCancellationV1::bind(authorization, None),
        )
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|watchdog-preflight-cancellation-abandonment-v1"]
    fn watchdog_preflight_cancellation_abandonment_is_inert_and_allocation_free() {
        let cancellation = BoundWatchdogPreflightCancellationV1::bind(None);
        let ((), allocations) = count_allocations(|| {
            drop(cancellation);
        });
        assert_eq!(allocations, 0);
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|watchdog-authorized-cancellation-abandonment-v1"]
    fn watchdog_authorized_cancellation_abandonment_is_inert_and_allocation_free() {
        let (_state, cancellation) = authorized_cancellation_fixture();
        let ((), allocations) = count_allocations(|| {
            drop(cancellation);
        });
        assert_eq!(allocations, 0);
    }

    #[test]
    fn watchdog_authorized_cancellation_normal_terminal_releases_exact_reservation() {
        let (state, cancellation) = authorized_cancellation_fixture();
        assert!(cancellation.terminalize().is_ok());
        let successor = state
            .try_reserve_client_flow_owned()
            .expect("normal terminal released reservation");
        assert!(successor.cancel_unpublished().is_ok());
    }
}
