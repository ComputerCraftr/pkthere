//! Atomic backend selection for receive-announced statistics frontiers.

use crate::authority::AtomicProtocolId::StatsReceiveFrontier;
use crate::authority::AuthorityAtomic;
use crate::authority::tags::StatsPublication;
#[cfg(all(loom, test))]
pub(crate) type StatsFrontierAtomicV1 = loom::sync::atomic::AtomicU64;
#[cfg(not(all(loom, test)))]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) type StatsFrontierAtomicV1 =
    AuthorityAtomic<StatsPublication, std::sync::atomic::AtomicU64>;

#[cfg(all(loom, test))]
pub(crate) fn stats_frontier_atomic_v1(value: u64) -> StatsFrontierAtomicV1 {
    loom::sync::atomic::AtomicU64::new(value)
}

#[cfg(not(all(loom, test)))]
pub(crate) fn stats_frontier_atomic_v1(value: u64) -> StatsFrontierAtomicV1 {
    AuthorityAtomic::new_u64(value, StatsReceiveFrontier)
}
