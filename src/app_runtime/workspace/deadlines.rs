use super::RuntimeWorkspacePlanV1;
use crate::atomic_core::{MonotonicDeadlineV1, SystemMonotonicClockV1};
use std::io;

type ControlRetryStorageV1 = Box<[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>]>;

/// One issuance covers both the publication scratch storage and retry slots
/// already included in the whole-runtime plan. Neither child is duplicable.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlManagerWorkspaceDimensionV1 {
    manager_slots: usize,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ClientFlowWorkspaceDimensionV1 {
    manager_slots: usize,
}

impl ClientFlowWorkspaceDimensionV1 {
    pub(crate) const fn manager_slots(&self) -> usize {
        self.manager_slots
    }

    #[cfg(test)]
    pub(crate) const fn for_test(manager_slots: usize) -> Self {
        Self { manager_slots }
    }
}

impl ControlManagerWorkspaceDimensionV1 {
    pub(super) const fn retry_bytes(manager_slots: usize) -> Option<usize> {
        manager_slots.checked_mul(size_of::<Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>>())
    }

    pub(crate) fn allocate_retries(
        self,
        actual_managers: usize,
    ) -> io::Result<(ClientFlowWorkspaceDimensionV1, ControlRetryStorageV1)> {
        if actual_managers != self.manager_slots {
            return Err(io::Error::other(
                "control manager count differs from its issued workspace dimension",
            ));
        }
        let mut retries = Vec::new();
        retries
            .try_reserve_exact(self.manager_slots)
            .map_err(io::Error::other)?;
        retries.resize_with(self.manager_slots, || None);
        Ok((
            ClientFlowWorkspaceDimensionV1 {
                manager_slots: self.manager_slots,
            },
            retries.into_boxed_slice(),
        ))
    }

    #[cfg(test)]
    pub(crate) const fn for_test(manager_slots: usize) -> Self {
        Self { manager_slots }
    }
}

/// One logical control deadline index, including duplicate shared-flow entries.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlDeadlineWorkspaceDimensionV1 {
    flow_slots: usize,
}

impl ControlDeadlineWorkspaceDimensionV1 {
    pub(crate) const fn into_flow_slots(self) -> usize {
        self.flow_slots
    }

    #[cfg(test)]
    pub(crate) const fn for_test(flow_slots: usize) -> Self {
        Self { flow_slots }
    }
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_control_manager_dimension(
        &mut self,
    ) -> io::Result<ControlManagerWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_control_managers {
            return Err(io::Error::other(
                "control manager workspace was already consumed",
            ));
        }
        self.unissued_control_managers = false;
        Ok(ControlManagerWorkspaceDimensionV1 {
            manager_slots: self.worker_pairs,
        })
    }

    pub(in crate::app_runtime) fn issue_control_deadline_dimension(
        &mut self,
    ) -> io::Result<ControlDeadlineWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_control_deadlines {
            return Err(io::Error::other(
                "control deadline workspace was already consumed",
            ));
        }
        self.unissued_control_deadlines = false;
        Ok(ControlDeadlineWorkspaceDimensionV1 {
            flow_slots: self.worker_pairs,
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{ControlManagerWorkspaceDimensionV1, RuntimeWorkspacePlanV1};
    use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
    use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
    use crate::control_plane::control_deadline_workspace_bytes_v1;
    use crate::control_plane::control_thread_body_bytes_v1;
    use crate::net::params::MAX_RECEIVE_CAPTURE;

    #[test]
    #[doc = "pkthere-allocation-supplement|issued-manager-retry-workspace-bytes-v1"]
    fn manager_dimension_is_unique_and_retry_allocation_equals_the_budget() {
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
            let dimension = plan.issue_control_manager_dimension().unwrap();
            assert!(plan.issue_control_manager_dimension().is_err());
            let ((allocated, bytes), allocations) =
                count_allocations(|| count_allocation_bytes(|| dimension.allocate_retries(3)));
            assert_eq!(allocations, 1);
            let (scratch_dimension, retries) = allocated.unwrap();
            assert_eq!(retries.len(), 3);
            assert!(retries.iter().all(Option::is_none));
            assert_eq!(bytes, plan.bytes.control_manager_retries);
            assert_eq!(scratch_dimension.manager_slots(), 3);
            plan.validate_internal().unwrap();
        }
    }

    #[test]
    fn mismatched_manager_count_cannot_allocate_or_issue_scratch_authority() {
        for actual in [0, 2, 4] {
            let dimension = ControlManagerWorkspaceDimensionV1::for_test(3);
            assert!(dimension.allocate_retries(actual).is_err());
        }
        assert_eq!(
            ControlManagerWorkspaceDimensionV1::retry_bytes(usize::MAX),
            None
        );
    }

    #[test]
    fn altered_retry_budget_cannot_issue_constructor_authority() {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SharedFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        plan.bytes.control_manager_retries += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.issue_control_manager_dimension().is_err());
        assert!(plan.unissued_control_managers);
    }

    #[test]
    fn deadline_dimension_is_unique_and_budgets_logical_not_physical_flows() {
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
            assert_eq!(
                plan.bytes.control_deadlines,
                control_deadline_workspace_bytes_v1(3).unwrap()
            );
            assert_eq!(plan.bytes.control_task_body, control_thread_body_bytes_v1());
            assert_eq!(
                plan.issue_control_deadline_dimension()
                    .unwrap()
                    .into_flow_slots(),
                3
            );
            assert!(plan.issue_control_deadline_dimension().is_err());
            plan.validate_internal().unwrap();
        }
    }

    #[test]
    fn altered_deadline_budget_cannot_issue_constructor_authority() {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SharedFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        plan.bytes.control_deadlines += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.validate_internal().is_err());
        assert!(plan.issue_control_deadline_dimension().is_err());
        assert!(plan.unissued_control_deadlines);
    }

    #[test]
    fn altered_boxed_control_body_cannot_issue_constructor_authority() {
        let mut plan = RuntimeWorkspacePlanV1::resolve_dimensions(
            1,
            WorkerFlowMode::SharedFlow,
            MAX_RECEIVE_CAPTURE * 2,
            false,
            default_icmp_ready_session_target(),
            0,
        )
        .unwrap();
        plan.bytes.control_task_body += 1;
        plan.bytes.checked_total += 1;
        assert!(plan.validate_internal().is_err());
        assert!(plan.issue_control_deadline_dimension().is_err());
        assert!(plan.unissued_control_deadlines);
    }
}
