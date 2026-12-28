use super::{SocketStateSnapshot, StateVersion};
use crate::atomic_core::DeferredSpscConsumerV1;
use crate::atomic_core::DeferredSpscCoreOwnerV1;
use crate::atomic_core::DeferredSpscCreateErrorV1;
use crate::atomic_core::DeferredSpscProducerV1;
use crate::atomic_core::DeferredSpscPushErrorV1::Full;
use crate::atomic_core::deferred_spsc_owned_v1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::cli::MAX_WORKER_PAIRS;

pub(super) const SOCKET_OBSERVATION_QUEUE_CAPACITY: usize = MAX_WORKER_PAIRS;

pub(super) const fn workspace_bytes_v1(manager_count: usize) -> usize {
    deferred_spsc_workspace_bytes_v1::<
        SocketObservationUpdateV1,
        SOCKET_OBSERVATION_QUEUE_CAPACITY,
    >(true)
    .saturating_add(
        manager_count.saturating_mul(
            std::mem::size_of::<StateVersion>()
                .saturating_add(std::mem::size_of::<Option<SocketStateSnapshot>>())
                .saturating_add(std::mem::size_of::<SocketStateSnapshot>()),
        ),
    )
}

#[derive(Clone, Copy)]
struct SocketObservationUpdateV1 {
    manager: usize,
    snapshot: SocketStateSnapshot,
}

/// Bootstrap ownership retained outside both runtime endpoints.
#[must_use]
pub(crate) struct SocketObservationCoreOwnerV1 {
    core: DeferredSpscCoreOwnerV1<SocketObservationUpdateV1, SOCKET_OBSERVATION_QUEUE_CAPACITY>,
}

/// Unique control-plane publication capability. Queue saturation retains the
/// newest state in producer-owned storage until the consumer returns capacity.
#[must_use]
pub(crate) struct SocketObservationProducerV1 {
    producer: DeferredSpscProducerV1<SocketObservationUpdateV1, SOCKET_OBSERVATION_QUEUE_CAPACITY>,
    published: Box<[StateVersion]>,
    pending: Box<[Option<SocketStateSnapshot>]>,
    next_pending: usize,
}

/// Unique stats-thread consumer and ordinary thread-owned latest snapshots.
#[must_use]
pub(crate) struct SocketObservationConsumerV1 {
    consumer: DeferredSpscConsumerV1<SocketObservationUpdateV1, SOCKET_OBSERVATION_QUEUE_CAPACITY>,
    current: Box<[SocketStateSnapshot]>,
}

#[must_use = "socket observation ownership must be distributed to all three unique endpoints"]
pub(crate) struct SocketObservationLaneV1 {
    pub(crate) owner: SocketObservationCoreOwnerV1,
    pub(crate) producer: SocketObservationProducerV1,
    pub(crate) consumer: SocketObservationConsumerV1,
}

pub(crate) fn socket_observation_lane_v1(
    initial: Vec<SocketStateSnapshot>,
) -> Result<SocketObservationLaneV1, DeferredSpscCreateErrorV1> {
    let published = initial
        .iter()
        .map(|snapshot| snapshot.version)
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let pending = vec![None; initial.len()].into_boxed_slice();
    let current = initial.into_boxed_slice();
    let (core, producer, consumer) = deferred_spsc_owned_v1()?.into_parts();
    Ok(SocketObservationLaneV1 {
        owner: SocketObservationCoreOwnerV1 { core },
        producer: SocketObservationProducerV1 {
            producer,
            published,
            pending,
            next_pending: 0,
        },
        consumer: SocketObservationConsumerV1 { consumer, current },
    })
}

impl SocketObservationProducerV1 {
    pub(crate) fn terminal_release(self) {
        let Self {
            producer,
            published,
            pending,
            next_pending: _,
        } = self;
        producer.terminal_release();
        drop(published);
        drop(pending);
    }

    pub(crate) fn offer(
        &mut self,
        manager: usize,
        snapshot: SocketStateSnapshot,
    ) -> Result<bool, &'static str> {
        let published = self
            .published
            .get(manager)
            .ok_or("socket observation manager identity is out of range")?;
        let pending = self
            .pending
            .get_mut(manager)
            .ok_or("socket observation pending identity is out of range")?;
        if *published == snapshot.version
            && pending.is_none_or(|pending| pending.version == snapshot.version)
        {
            return Ok(false);
        }
        *pending = Some(snapshot);
        self.service()
    }

    pub(crate) fn service(&mut self) -> Result<bool, &'static str> {
        if self.pending.is_empty() {
            return Ok(false);
        }
        let mut progressed = false;
        for offset in 0..self.pending.len() {
            let manager = (self.next_pending + offset) % self.pending.len();
            let Some(snapshot) = self.pending[manager].take() else {
                continue;
            };
            let update = SocketObservationUpdateV1 { manager, snapshot };
            match self.producer.try_push(update) {
                Ok(()) => {
                    self.published[manager] = snapshot.version;
                    self.next_pending = (manager + 1) % self.pending.len();
                    progressed = true;
                }
                Err(Full(update)) => {
                    self.pending[manager] = Some(update.snapshot);
                    return Ok(progressed);
                }
                Err(error) => {
                    let update = error.into_value();
                    self.pending[manager] = Some(update.snapshot);
                    return Err("socket observation queue ownership was lost");
                }
            }
        }
        Ok(progressed)
    }
}

impl SocketObservationCoreOwnerV1 {
    pub(crate) fn terminal_release(self) {
        self.core.terminal_release();
    }
}

impl SocketObservationConsumerV1 {
    pub(crate) fn drain(&mut self) -> Result<usize, &'static str> {
        let mut drained = 0usize;
        loop {
            let update = self
                .consumer
                .try_pop()
                .map_err(|_| "socket observation queue cursor was corrupted")?;
            let Some(update) = update else {
                return Ok(drained);
            };
            let current = self
                .current
                .get_mut(update.manager)
                .ok_or("socket observation update identity is out of range")?;
            if update.snapshot.version >= current.version {
                *current = update.snapshot;
            }
            drained = drained
                .checked_add(1)
                .ok_or("socket observation drain count overflowed")?;
        }
    }

    pub(crate) fn snapshots(&self) -> &[SocketStateSnapshot] {
        &self.current
    }

    pub(crate) fn terminal_release(self) {
        let Self { consumer, current } = self;
        consumer.close();
        drop(current);
    }
}
#[cfg(all(test, not(miri)))]
mod observation_tests {
    use crate::net::sock_mgr::observation::{
        SOCKET_OBSERVATION_QUEUE_CAPACITY, SocketObservationLaneV1, socket_observation_lane_v1,
    };
    use crate::net::sock_mgr::{SocketStateSnapshot, StateVersion};
    use crate::worker_support::test_support::udp_socket;
    use crate::worker_support::test_support::unused_manager;

    fn initial_snapshot() -> SocketStateSnapshot {
        let socket = udp_socket();
        let upstream = socket
            .local_addr()
            .expect("test socket address")
            .as_socket()
            .expect("test IP socket address");
        unused_manager(upstream)
            .try_snapshot_state()
            .expect("initial manager snapshot")
    }

    #[test]
    fn saturation_retains_latest_manager_observation_until_capacity_returns() {
        let initial = initial_snapshot();
        let initial_snapshots = vec![initial; SOCKET_OBSERVATION_QUEUE_CAPACITY];
        let SocketObservationLaneV1 {
            owner,
            mut producer,
            mut consumer,
        } = socket_observation_lane_v1(initial_snapshots).expect("create observation lane");

        for manager in 0..SOCKET_OBSERVATION_QUEUE_CAPACITY {
            let mut snapshot = initial;
            snapshot.version = StateVersion(1);
            producer.offer(manager, snapshot).expect("fill lane");
        }
        let mut newest = initial;
        newest.version = StateVersion(2);
        assert!(!producer.offer(0, newest).expect("retain saturated update"));

        assert_eq!(
            consumer.drain().expect("drain first publication set"),
            SOCKET_OBSERVATION_QUEUE_CAPACITY
        );
        assert!(producer.service().expect("publish retained latest state"));
        assert_eq!(consumer.drain().expect("drain retained update"), 1);
        assert_eq!(consumer.snapshots()[0].version, StateVersion(2));
        drop(owner);
    }
}
pub(crate) mod version {
    use crate::atomic_core::ExpectedPublicationError::Changed;
    use crate::atomic_core::ExpectedPublicationError::Exhausted;
    use crate::atomic_core::publish_expected_u64;
    use crate::authority::AtomicProtocolId::ManagerPublication;
    use crate::authority::AuthorityAtomic;
    use crate::authority::tags::ManagerState;
    use crate::runtime_support::publish_process_fatal_static;
    use std::fmt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::net::sock_mgr::ManagerError;
    use crate::net::sock_mgr::manager_types::SocketManager;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    /// Monotonic version of manager-owned topology and socket identity.
    ///
    /// This clock deliberately excludes association changes within an existing
    /// `ManagedSocket`; those are ordered by that socket's `association_epoch`.
    pub(crate) struct StateVersion(pub(in crate::net::sock_mgr) u64);

    impl StateVersion {
        pub(crate) const INITIAL: Self = Self(0);

        #[cfg(all(test, not(miri)))]
        pub(crate) const fn get(self) -> u64 {
            self.0
        }
    }

    impl SocketManager {
        #[inline]
        pub(crate) const fn socket_slot(&self) -> u32 {
            self.socket_slot
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn precheck_version_capacity(
            &self,
        ) -> Result<VersionCapacityGuard, ManagerError> {
            self.version.precheck_capacity()
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn publish_prechecked(
            &self,
            capacity: VersionCapacityGuard,
        ) -> Result<StateVersion, ManagerError> {
            self.version.publish_prechecked(capacity)
        }
    }

    impl fmt::Display for StateVersion {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(formatter)
        }
    }

    pub(in crate::net::sock_mgr) struct VersionCapacityGuard {
        current: StateVersion,
    }

    pub(in crate::net::sock_mgr) struct VersionClock {
        value: AuthorityAtomic<ManagerState, AtomicU64>,
    }

    impl VersionClock {
        pub(in crate::net::sock_mgr) const fn new() -> Self {
            Self::with_initial(StateVersion::INITIAL)
        }

        pub(in crate::net::sock_mgr) const fn with_initial(initial: StateVersion) -> Self {
            Self {
                value: AuthorityAtomic::new_u64(initial.0, ManagerPublication),
            }
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn current(&self) -> StateVersion {
            StateVersion(self.value.load(Ordering::Acquire))
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn precheck_capacity(
            &self,
        ) -> Result<VersionCapacityGuard, ManagerError> {
            let current = self.current();
            if current.0 == u64::MAX {
                Err(ManagerError::VersionExhausted { current })
            } else {
                Ok(VersionCapacityGuard { current })
            }
        }

        #[inline]
        pub(in crate::net::sock_mgr) fn publish_prechecked(
            &self,
            capacity: VersionCapacityGuard,
        ) -> Result<StateVersion, ManagerError> {
            // Release publishes manager topology written while the transaction
            // mutex is held. Relaxed failure ordering observes no usable state.
            match publish_expected_u64(&self.value, capacity.current.0) {
                Ok(next) => Ok(StateVersion(next)),
                Err(Exhausted) => {
                    publish_process_fatal_static(
                        "prechecked manager version wrapped during publication",
                    );
                    Err(ManagerError::VersionPublicationFailed {
                        expected: capacity.current,
                        actual: None,
                    })
                }
                Err(Changed(actual)) => {
                    publish_process_fatal_static(
                        "manager version changed during reserved publication",
                    );
                    Err(ManagerError::VersionPublicationFailed {
                        expected: capacity.current,
                        actual: Some(StateVersion(actual)),
                    })
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{StateVersion, VersionClock};
        use crate::net::sock_mgr::ManagerError;

        #[test]
        fn stale_capacity_never_returns_a_usable_version() {
            let clock = VersionClock::new();
            let first = clock.precheck_capacity().expect("first capacity");
            let stale = clock.precheck_capacity().expect("stale capacity");
            assert_eq!(
                clock.publish_prechecked(first).expect("first publication"),
                StateVersion(1)
            );
            assert!(matches!(
                clock.publish_prechecked(stale),
                Err(ManagerError::VersionPublicationFailed {
                    expected: StateVersion::INITIAL,
                    actual: Some(StateVersion(1)),
                })
            ));
            assert_eq!(clock.current(), StateVersion(1));
        }
    }
}
