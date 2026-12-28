use super::{RuntimeWorkspaceCapacityV1, RuntimeWorkspacePlanV1};
use crate::runtime_support::readiness_workspace_bytes_v1;
use crate::runtime_support::shutdown_workspace_bytes_v1;
use crate::runtime_support::supervisor_inventory_bytes_v1;
use std::io;

/// One allocation authority for the supervisor's thread and audit inventories.
/// It cannot be copied, reconstructed from a raw count, or reissued by a plan.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SupervisorInventoryDimensionV1 {
    threads: usize,
    audit_workers: usize,
}

impl SupervisorInventoryDimensionV1 {
    pub(crate) const fn into_capacities(self) -> (usize, usize) {
        (self.threads, self.audit_workers)
    }

    #[cfg(test)]
    pub(crate) const fn for_test(threads: usize, audit_workers: usize) -> Self {
        Self {
            threads,
            audit_workers,
        }
    }
}

/// One complete readiness allocation family, issued by the checked runtime plan.
/// A socket/worker count cannot be substituted or copied to allocate another family.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ReadinessWorkspaceDimensionV1 {
    worker_pairs: usize,
}

/// A single shutdown-bootstrap family, not a reusable thread-count blueprint.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ShutdownWorkspaceDimensionV1 {
    thread_slots: usize,
}

impl ShutdownWorkspaceDimensionV1 {
    pub(crate) const fn into_capacity(self) -> RuntimeWorkspaceCapacityV1 {
        RuntimeWorkspaceCapacityV1::from_checked_plan(self.thread_slots)
    }

    #[cfg(test)]
    pub(crate) const fn for_test(thread_slots: usize) -> Self {
        Self { thread_slots }
    }
}

impl ReadinessWorkspaceDimensionV1 {
    pub(crate) const fn into_worker_pairs(self) -> usize {
        self.worker_pairs
    }

    #[cfg(test)]
    pub(crate) const fn for_test(worker_pairs: usize) -> Self {
        Self { worker_pairs }
    }
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_supervisor_inventory(
        &mut self,
    ) -> io::Result<SupervisorInventoryDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_supervisor_inventory {
            return Err(io::Error::other(
                "supervisor inventory dimension was already consumed",
            ));
        }
        self.unissued_supervisor_inventory = false;
        Ok(SupervisorInventoryDimensionV1 {
            threads: self.supervised_slots,
            audit_workers: self.forwarding_threads,
        })
    }

    pub(in crate::app_runtime) fn issue_shutdown_dimension(
        &mut self,
    ) -> io::Result<ShutdownWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_shutdown {
            return Err(io::Error::other(
                "shutdown workspace dimension was already consumed",
            ));
        }
        self.unissued_shutdown = false;
        Ok(ShutdownWorkspaceDimensionV1 {
            thread_slots: self.supervised_slots,
        })
    }

    pub(in crate::app_runtime) fn issue_readiness_dimension(
        &mut self,
    ) -> io::Result<ReadinessWorkspaceDimensionV1> {
        self.validate_internal()?;
        if !self.unissued_readiness {
            return Err(io::Error::other(
                "readiness workspace dimension was already consumed",
            ));
        }
        self.unissued_readiness = false;
        Ok(ReadinessWorkspaceDimensionV1 {
            worker_pairs: self.worker_pairs,
        })
    }
}

pub(super) fn supervisor_storage_bytes(
    worker_pairs: usize,
    supervised_slots: usize,
    forwarding_threads: usize,
) -> io::Result<usize> {
    shutdown_workspace_bytes_v1(supervised_slots)
        .and_then(|bytes| {
            bytes.checked_add(supervisor_inventory_bytes_v1(
                supervised_slots,
                forwarding_threads,
            )?)
        })
        .and_then(|bytes| bytes.checked_add(readiness_workspace_bytes_v1(worker_pairs)?))
        .ok_or_else(|| io::Error::other("supervisor/readiness storage overflowed"))
}
