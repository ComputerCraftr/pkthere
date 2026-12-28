use super::{
    IcmpSequenceArenaOwnerV1, MAX_TRACKED_TRANSMIT_SESSIONS, ProductionReceiveReplayCore,
    WorkerIcmpSequenceCapabilityV1, worker_capability_from_windows,
};
#[cfg(test)]
use super::{MAX_TRACKED_RECEIVE_SESSIONS, SequenceRejectionCounters, SessionId};
use crate::app_runtime::SequenceArenaDimensionV1;
use crate::authority::AtomicProtocolId::DiagnosticCounter;
use crate::authority::AtomicProtocolId::ReceiveReplay;
use crate::authority::AtomicProtocolId::TransmitCompletion;
use crate::authority::AuthorityAtomic;
use crate::authority::clone_shared_owner;
use crate::cli::MAX_FORWARDING_THREADS;
#[cfg(test)]
use crate::cli::default_icmp_ready_session_target;
#[cfg(test)]
use crate::flow_state::DEFAULT_FLOW_READER_LANES;
#[cfg(test)]
use crate::flow_state::DeferredPeerControl;
use crate::flow_state::FlowOwnershipIdV1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::initialize_global_reset_response_budget;
#[cfg(test)]
use crate::net::icmp_sequence::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1;
#[cfg(test)]
use crate::net::icmp_sequence::DeferredDataControlOutcome::Rejected;
#[cfg(test)]
use crate::net::icmp_sequence::IcmpCompletionRetentionPlanV1;
#[cfg(test)]
use crate::net::icmp_sequence::IcmpReplayWindowPlanV1;
use crate::net::icmp_sequence::IcmpSequenceObservationV1;
use crate::net::icmp_sequence::TransmitSequenceWindow;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::cell::Cell;
use std::thread::{self, ThreadId};

// Rust ThreadId is unique even after the constructor thread exits. The
// checked local ordinal separates replacements on the same thread. Neither
// the logical flow id nor the backing address is a physical incarnation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PhysicalArenaId {
    creator: ThreadId,
    ordinal: u64,
}

std::thread_local! {
    static LAST_ARENA: Cell<u64> = const { Cell::new(0) };
}

impl PhysicalArenaId {
    pub(super) fn issue() -> Self {
        let creator = thread::current().id();
        let ordinal = LAST_ARENA.with(|last| {
            let ordinal = last.get().checked_add(1).unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("physical transmit arena identity exhausted")
            });
            last.set(ordinal);
            ordinal
        });
        Self { creator, ordinal }
    }
}

#[cfg(test)]
#[must_use]
pub(crate) struct IcmpSequenceArenaLivenessProbeV1 {
    tx: std::sync::Weak<super::IcmpSequenceTxArenaV1>,
    rx: std::sync::Weak<super::IcmpSequenceRxArenaV1>,
}

#[cfg(test)]
impl IcmpSequenceArenaLivenessProbeV1 {
    pub(crate) fn arenas_are_live(&self) -> [bool; 2] {
        [self.tx.strong_count() != 0, self.rx.strong_count() != 0]
    }
}

impl IcmpSequenceArenaOwnerV1 {
    /// Consumes the pre-Ready construction bundle into physically directional
    /// control-plane owners.  There is no inverse operation.
    pub(crate) fn into_directional(
        self,
    ) -> (
        super::IcmpSequenceTxArenaOwnerV1,
        super::IcmpSequenceRxArenaOwnerV1,
    ) {
        (
            super::IcmpSequenceTxArenaOwnerV1 { tx: self.tx },
            super::IcmpSequenceRxArenaOwnerV1 { rx: self.rx },
        )
    }

    #[cfg(test)]
    pub(crate) fn directional_owners_for_test(
        &self,
    ) -> (
        super::IcmpSequenceTxArenaOwnerV1,
        super::IcmpSequenceRxArenaOwnerV1,
    ) {
        (
            super::IcmpSequenceTxArenaOwnerV1 {
                tx: clone_shared_owner(&self.tx),
            },
            super::IcmpSequenceRxArenaOwnerV1 {
                rx: clone_shared_owner(&self.rx),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn worker_shared(&self) -> super::WorkerIcmpSequenceSharedV1 {
        super::IcmpSequenceRxArenaOwnerV1 {
            rx: clone_shared_owner(&self.rx),
        }
        .worker_shared()
    }
    pub(crate) fn observation(&self) -> super::IcmpSequenceObservationV1 {
        IcmpSequenceObservationV1::new(clone_shared_owner(&self.tx), clone_shared_owner(&self.rx))
    }

    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::new_client_prepared_for_flow(
            ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
            MAX_FORWARDING_THREADS,
            FlowOwnershipIdV1::allocate_for_test(),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_prepared(
        active_completion_window_capacity: usize,
        deferred_capacity: usize,
    ) -> Self {
        Self::new_client_prepared_for_flow(
            active_completion_window_capacity,
            deferred_capacity,
            FlowOwnershipIdV1::allocate_for_test(),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_for_flow_for_test(flow: &FlowRuntimeStateV1) -> Self {
        Self::new_client_prepared_for_flow(
            super::ACTIVE_COMPLETION_WINDOW_CAPACITY_V1,
            MAX_FORWARDING_THREADS,
            flow.ownership_id(),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_client_prepared_for_flow(
        active_completion_window_capacity: usize,
        deferred_capacity: usize,
        flow_owner: FlowOwnershipIdV1,
    ) -> Self {
        let completion_plan = IcmpCompletionRetentionPlanV1::for_reply_horizon(
            deferred_capacity,
            IcmpReplayWindowPlanV1::default_receive_capacity().expect("fixture replay capacity"),
        )
        .unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!(
                "test completion retention capacity is invalid: {error}"
            ))
        });
        Self::new_prepared_for_flow(
            active_completion_window_capacity,
            completion_plan,
            flow_owner,
            None,
            0,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_upstream_prepared_for_flow(
        active_completion_window_capacity: usize,
        deferred_capacity: usize,
        flow_owner: FlowOwnershipIdV1,
    ) -> Self {
        let completion_plan = IcmpCompletionRetentionPlanV1::for_reply_horizon(
            deferred_capacity,
            IcmpReplayWindowPlanV1::default_receive_capacity().expect("fixture replay capacity"),
        )
        .unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!(
                "test completion retention capacity is invalid: {error}"
            ))
        });
        Self::new_prepared_for_flow(
            active_completion_window_capacity,
            completion_plan,
            flow_owner,
            None,
            1,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_client_prepared_with_replay_plan(
        active_completion_window_capacity: usize,
        completion_plan: IcmpCompletionRetentionPlanV1,
        flow_owner: FlowOwnershipIdV1,
        replay_plan: super::IcmpReplayWindowPlanV1,
    ) -> Self {
        Self::new_prepared_for_flow(
            active_completion_window_capacity,
            completion_plan,
            flow_owner,
            Some(replay_plan),
            0,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_client_prepared_with_reply_wake(
        active_completion_window_capacity: usize,
        completion_plan: IcmpCompletionRetentionPlanV1,
        flow: &std::sync::Arc<FlowRuntimeStateV1>,
        replay_plan: super::IcmpReplayWindowPlanV1,
    ) -> Self {
        Self::new_prepared_with_reply_wake(
            SequenceArenaDimensionV1::for_test(
                active_completion_window_capacity,
                completion_plan,
                replay_plan,
            ),
            flow,
            0,
        )
    }

    pub(super) fn new_prepared_with_reply_wake(
        dimension: SequenceArenaDimensionV1,
        flow: &std::sync::Arc<FlowRuntimeStateV1>,
        direction_discriminator: u64,
    ) -> Self {
        Self::new_sequence_storage(
            dimension,
            flow.ownership_id(),
            direction_discriminator,
            Some(crate::flow_state::WorkerFlowCapabilityV1::mint(flow)),
        )
    }

    #[cfg(test)]
    fn new_prepared_for_flow(
        active_completion_window_capacity: usize,
        completion_plan: IcmpCompletionRetentionPlanV1,
        flow_owner: FlowOwnershipIdV1,
        replay_plan: Option<super::IcmpReplayWindowPlanV1>,
        direction_discriminator: u64,
    ) -> Self {
        let replay_plan = replay_plan.unwrap_or_else(|| {
            IcmpReplayWindowPlanV1::default_receive_capacity().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "default ICMP replay capacity is invalid: {error}"
                ))
            })
        });
        Self::new_sequence_storage(
            SequenceArenaDimensionV1::for_bounded_test(
                active_completion_window_capacity,
                completion_plan,
                MAX_TRACKED_RECEIVE_SESSIONS,
                replay_plan,
            ),
            flow_owner,
            direction_discriminator,
            None,
        )
    }

    #[cfg(all(test, any(loom, miri)))]
    fn new_prepared_for_flow_with_sequence_count(
        active_completion_window_capacity: usize,
        deferred_capacity: usize,
        sequence_count: usize,
        receive_session_count: usize,
        replay_words: usize,
        flow_owner: FlowOwnershipIdV1,
        direction_discriminator: u64,
    ) -> Self {
        let completion = IcmpCompletionRetentionPlanV1 {
            maximum_outstanding_sends: deferred_capacity,
            retained_completions_per_owner: sequence_count,
        };
        let replay = IcmpReplayWindowPlanV1::for_storage_words_for_test(replay_words)
            .expect("bounded fixture replay words must be representable");
        Self::new_sequence_storage(
            SequenceArenaDimensionV1::for_bounded_test(
                active_completion_window_capacity,
                completion,
                receive_session_count,
                replay,
            ),
            flow_owner,
            direction_discriminator,
            None,
        )
    }

    fn new_sequence_storage(
        dimension: SequenceArenaDimensionV1,
        flow_owner: FlowOwnershipIdV1,
        direction_discriminator: u64,
        wake: Option<crate::flow_state::WorkerFlowCapabilityV1>,
    ) -> Self {
        let (
            active_completion_window_capacity,
            completion_plan,
            receive_session_count,
            replay_plan,
        ) = dimension.into_dimensions();
        initialize_global_reset_response_budget().unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!(
                "global reset response budget preinitialization failed: {error}"
            ))
        });
        let authority_id = sequence_authority_identity(flow_owner.get(), direction_discriminator)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!(
                    "ICMP sequence authority identity exhausted"
                ))
            });
        let physical_identity = PhysicalArenaId::issue();
        let active_completion_window_capacity =
            active_completion_window_capacity.min(MAX_TRACKED_TRANSMIT_SESSIONS);
        let deferred_capacity = completion_plan
            .maximum_outstanding_sends()
            .clamp(1, MAX_FORWARDING_THREADS);
        let sequence_count = completion_plan.retained_completions_per_owner();
        let transmit_windows = (0..active_completion_window_capacity)
            .map(|_| {
                TransmitSequenceWindow::new_unbound_with_wake(authority_id, deferred_capacity, sequence_count,
                    wake.as_ref().map(crate::flow_state::WorkerFlowCapabilityV1::duplicate_for_completion_bootstrap))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let receive_windows = (0..receive_session_count)
            .map(|_| ProductionReceiveReplayCore::new_with_words(flow_owner, replay_plan.words))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let tx = std::sync::Arc::new(super::IcmpSequenceTxArenaV1 {
            authority_id,
            physical_identity,
            flow_owner,
            transmit_windows,
            generation: AuthorityAtomic::new_u64(1, TransmitCompletion),
        });
        let rx = std::sync::Arc::new(super::IcmpSequenceRxArenaV1 {
            flow_owner,
            receive_windows,
            generation: AuthorityAtomic::new_u64(1, ReceiveReplay),
            active_session: AuthorityAtomic::new_u64(0, ReceiveReplay),
            future_rejections: AuthorityAtomic::new_u64(0, DiagnosticCounter),
            stale_rejections: AuthorityAtomic::new_u64(0, DiagnosticCounter),
            duplicate_rejections: AuthorityAtomic::new_u64(0, DiagnosticCounter),
        });
        Self { tx, rx }
    }

    #[cfg(all(test, any(loom, miri)))]
    pub(crate) fn new_bounded_for_model(flow: &FlowRuntimeStateV1) -> Self {
        Self::new_prepared_for_flow_with_sequence_count(1, 1, 8, 1, 1, flow.ownership_id(), 0)
    }

    #[cfg(all(test, miri))]
    pub(crate) fn new_bounded_for_miri() -> Self {
        Self::new_prepared_for_flow_with_sequence_count(
            1,
            1,
            8,
            1,
            1,
            FlowOwnershipIdV1::allocate_for_test(),
            0,
        )
    }

    #[cfg(all(test, miri))]
    pub(crate) fn new_receive_boundary_for_miri() -> Self {
        Self::new_prepared_for_flow_with_sequence_count(
            1,
            1,
            8,
            // Preserve the predecessor's draining replay owner while the
            // successor installs its independent sequence-zero namespace.
            2,
            1,
            FlowOwnershipIdV1::allocate_for_test(),
            0,
        )
    }

    #[inline]
    pub(crate) fn worker_capability(&self) -> WorkerIcmpSequenceCapabilityV1 {
        worker_capability_from_windows(&self.tx, &self.rx)
    }

    pub(crate) fn flow_owner(&self) -> FlowOwnershipIdV1 {
        if self.tx.flow_owner != self.rx.flow_owner {
            fatal_invariant_or_shutdown_static(
                "ICMP sequence transmit and receive arenas have different flow owners",
            );
        }
        self.tx.flow_owner
    }

    #[cfg(test)]
    pub(crate) fn rejection_counters(&self) -> SequenceRejectionCounters {
        self.observation().rejection_counters()
    }

    #[cfg(test)]
    pub(crate) fn strong_owner_count_for_test(&self) -> usize {
        std::sync::Arc::strong_count(&self.tx) + std::sync::Arc::strong_count(&self.rx)
    }

    #[cfg(test)]
    pub(crate) fn liveness_probe_for_test(&self) -> IcmpSequenceArenaLivenessProbeV1 {
        IcmpSequenceArenaLivenessProbeV1 {
            tx: std::sync::Arc::downgrade(&self.tx),
            rx: std::sync::Arc::downgrade(&self.rx),
        }
    }

    #[cfg(test)]
    pub(crate) fn identity_for_test(&self) -> u64 {
        self.tx.authority_id
    }

    #[cfg(test)]
    pub(crate) fn flow_owner_for_test(&self) -> FlowRuntimeStateV1 {
        FlowRuntimeStateV1::with_replay_owner_for_test(
            default_icmp_ready_session_target(),
            DEFAULT_FLOW_READER_LANES,
            self.flow_owner(),
        )
    }

    #[cfg(test)]
    pub(crate) fn remaining_outbound_sequences(
        &self,
        session_ids: impl IntoIterator<Item = SessionId>,
    ) -> Option<u64> {
        self.observation().remaining_outbound_sequences(session_ids)
    }

    #[cfg(test)]
    pub(crate) fn retire_outbound_sessions(&self, session_ids: &[SessionId]) -> usize {
        let mut retired = 0;
        for session in &self.tx.transmit_windows {
            if session
                .session_id()
                .is_some_and(|session_id| session_ids.contains(&session_id))
            {
                session.supersede();
                retired += 1;
            }
        }
        retired
    }

    #[cfg(test)]
    pub(crate) fn defer_outbound_data_control(
        &self,
        session_id: SessionId,
        control: DeferredPeerControl,
    ) -> super::DeferredDataControlOutcome {
        self.tx
            .transmit_windows
            .iter()
            .find(|session| session.session_id() == Some(session_id))
            .map_or(Rejected, |session| {
                session.defer_control(session_id, control)
            })
    }
}

const fn sequence_authority_identity(flow_owner: u64, direction_discriminator: u64) -> Option<u64> {
    match flow_owner.checked_mul(2) {
        Some(base) => base.checked_add(direction_discriminator + 1),
        None => None,
    }
}

impl super::IcmpSequenceRxArenaOwnerV1 {
    pub(crate) fn worker_shared(&self) -> super::WorkerIcmpSequenceSharedV1 {
        super::WorkerIcmpSequenceSharedV1 {
            rx: clone_shared_owner(&self.rx),
        }
    }
}

pub(crate) fn worker_capability_from_directional_owners(
    tx: &super::IcmpSequenceTxArenaOwnerV1,
    rx: &super::IcmpSequenceRxArenaOwnerV1,
) -> WorkerIcmpSequenceCapabilityV1 {
    worker_capability_from_windows(&tx.tx, &rx.rx)
}

#[cfg(test)]
mod deterministic_identity_tests {
    use super::{PhysicalArenaId, sequence_authority_identity};
    use std::collections::BTreeSet;
    use std::collections::HashSet;
    use std::thread;

    #[test]
    fn physical_incarnations_survive_constructor_thread_retirement() {
        let mut issued = HashSet::new();
        for _ in 0..4 {
            let pair = thread::spawn(|| [PhysicalArenaId::issue(), PhysicalArenaId::issue()])
                .join()
                .expect("arena constructor");
            assert!(issued.insert(pair[0]));
            assert!(issued.insert(pair[1]));
        }
    }

    #[test]
    fn concurrent_directional_identity_derivation_is_unique_without_shared_state() {
        let identities = std::thread::scope(|scope| {
            (1_u64..=16)
                .flat_map(|flow| {
                    (0_u64..=1).map(move |direction| {
                        scope.spawn(move || {
                            sequence_authority_identity(flow, direction)
                                .expect("fixture identity remains representable")
                        })
                    })
                })
                .map(|thread| thread.join().expect("identity worker did not panic"))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            identities.iter().copied().collect::<BTreeSet<_>>().len(),
            identities.len(),
        );
    }
}
