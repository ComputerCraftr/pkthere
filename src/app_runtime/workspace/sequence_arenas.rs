use super::RuntimeWorkspacePlanV1;
use crate::net::icmp_sequence::{
    IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1, MAX_TRACKED_RECEIVE_SESSIONS,
};
use std::io;

/// Exactly one physical arena's backing storage. Logical workers sharing a
/// directional arena never receive additional allocation dimensions.
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SequenceArenaDimensionV1 {
    active_windows: usize,
    completion: IcmpCompletionRetentionPlanV1,
    receive_sessions: usize,
    replay: IcmpReplayWindowPlanV1,
}

impl SequenceArenaDimensionV1 {
    pub(crate) fn into_dimensions(
        self,
    ) -> (
        usize,
        IcmpCompletionRetentionPlanV1,
        usize,
        IcmpReplayWindowPlanV1,
    ) {
        (
            self.active_windows,
            self.completion,
            self.receive_sessions,
            self.replay,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        active_windows: usize,
        completion: IcmpCompletionRetentionPlanV1,
        replay: IcmpReplayWindowPlanV1,
    ) -> Self {
        Self {
            active_windows,
            completion,
            receive_sessions: MAX_TRACKED_RECEIVE_SESSIONS,
            replay,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_bounded_test(
        active_windows: usize,
        completion: IcmpCompletionRetentionPlanV1,
        receive_sessions: usize,
        replay: IcmpReplayWindowPlanV1,
    ) -> Self {
        Self {
            active_windows,
            completion,
            receive_sessions,
            replay,
        }
    }
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn require_unissued_sequence_inventory(&self) -> io::Result<()> {
        self.validate_internal()?;
        if self.unissued_sequence_arenas != self.sequence_arena_count
            || self.unissued_flow_states != self.flow_count
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }

    pub(in crate::app_runtime) fn issue_sequence_arena_pair(
        &mut self,
    ) -> io::Result<[SequenceArenaDimensionV1; 2]> {
        self.validate_internal()?;
        self.unissued_sequence_arenas = self
            .unissued_sequence_arenas
            .checked_sub(2)
            .ok_or_else(|| io::Error::other("sequence arena dimensions already consumed"))?;
        Ok(std::array::from_fn(|_| SequenceArenaDimensionV1 {
            active_windows: self.active_completion_window_capacity,
            completion: self.completion_retention_plan,
            receive_sessions: MAX_TRACKED_RECEIVE_SESSIONS,
            replay: self.replay_plan,
        }))
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{MAX_TRACKED_RECEIVE_SESSIONS, RuntimeWorkspacePlanV1};
    use crate::allocation_test_support::count_allocation_bytes;
    use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::{FlowSequenceBootstrapV1, IcmpSequenceArenaOwnerV1};
    use crate::net::params::MAX_RECEIVE_CAPTURE;

    #[test]
    fn arena_dimensions_match_physical_plan_and_cannot_be_reissued() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
                3,
                mode,
                MAX_RECEIVE_CAPTURE * 6,
                false,
                default_icmp_ready_session_target(),
                0,
            )
            .unwrap();
            for _ in 0..plan.flow_count {
                for dimension in plan.issue_sequence_arena_pair().unwrap() {
                    let (windows, completion, receive_sessions, replay) =
                        dimension.into_dimensions();
                    assert_eq!(windows, plan.active_completion_window_capacity);
                    assert_eq!(completion, plan.completion_retention_plan);
                    assert_eq!(receive_sessions, MAX_TRACKED_RECEIVE_SESSIONS);
                    assert_eq!(replay, plan.replay_plan);
                }
            }
            assert_eq!(plan.unissued_sequence_arenas, 0);
            assert!(plan.issue_sequence_arena_pair().is_err());
            assert_eq!(plan.unissued_sequence_arenas, 0);
        }
    }

    #[test]
    fn malformed_arena_issuance_and_budget_are_rejected_before_partition() {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SingleFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        let original = plan.unissued_sequence_arenas;
        plan.unissued_sequence_arenas += 2;
        assert!(plan.issue_sequence_arena_pair().is_err());
        plan.unissued_sequence_arenas = 1;
        assert!(plan.issue_sequence_arena_pair().is_err());
        plan.unissued_sequence_arenas = original;
        plan.bytes.checked_total -= 1;
        assert!(plan.issue_sequence_arena_pair().is_err());
        assert_eq!(plan.unissued_sequence_arenas, original);
    }

    #[test]
    fn physical_arena_allocations_equal_the_complete_plan_dimensions() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
                3,
                mode,
                MAX_RECEIVE_CAPTURE * 6,
                false,
                default_icmp_ready_session_target(),
                0,
            )
            .unwrap();
            let mut allocated = 0;
            for _ in 0..plan.flow_count {
                let (flow, client, upstream) =
                    FlowSequenceBootstrapV1::new(FlowRuntimeStateV1::new()).into_parts();
                let [client_dimension, upstream_dimension] =
                    plan.issue_sequence_arena_pair().unwrap();
                let ((client, upstream), bytes) = count_allocation_bytes(|| {
                    (
                        IcmpSequenceArenaOwnerV1::new_client_from_bootstrap(
                            client,
                            client_dimension,
                        ),
                        IcmpSequenceArenaOwnerV1::new_upstream_from_bootstrap(
                            upstream,
                            upstream_dimension,
                        ),
                    )
                });
                allocated += bytes;
                drop((client, upstream, flow));
            }
            assert_eq!(
                allocated,
                plan.bytes.completion_storage + plan.bytes.replay_storage
            );
        }
    }
}
