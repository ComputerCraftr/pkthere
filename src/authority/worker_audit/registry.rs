#[cfg(any(test, feature = "authority-audit"))]
use super::{
    AUDIT_ABANDONED, AUDIT_TERMINAL, AUDIT_UNCLAIMED, AuditThreadRecord, AuditWorkerSlot,
    WorkerAuditAggregationError,
};
use super::{RegisteredAuditWorker, WorkerAuditIdentity};
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::clone_shared_owner;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::shared_owner_allocation_bytes_v1;
#[cfg(not(any(test, feature = "authority-audit")))]
use crate::runtime_support::acknowledge_unavailable_target_input;
use std::io;
#[cfg(any(test, feature = "authority-audit"))]
use std::mem::ManuallyDrop;
#[cfg(any(test, feature = "authority-audit"))]
use std::sync::Arc;

pub(crate) struct WorkerAuditRegistry {
    #[cfg(any(test, feature = "authority-audit"))]
    slots: Box<[Arc<AuditWorkerSlot>]>,
}

impl WorkerAuditRegistry {
    /// Exact registry bootstrap requests. Terminal records are reserved in the
    /// supervisor inventory, not allocated by this shared registry.
    pub(crate) fn bootstrap_workspace_bytes(capacity: usize) -> Option<usize> {
        #[cfg(any(test, feature = "authority-audit"))]
        {
            capacity.checked_mul(
                size_of::<Arc<AuditWorkerSlot>>()
                    .checked_add(shared_owner_allocation_bytes_v1::<AuditWorkerSlot>()?)?,
            )
        }
        #[cfg(not(any(test, feature = "authority-audit")))]
        {
            acknowledge_unavailable_target_input(capacity);
            Some(0)
        }
    }

    fn new_inner(capacity: RuntimeWorkspaceCapacityV1) -> io::Result<Self> {
        let capacity = capacity.get();
        #[cfg(any(test, feature = "authority-audit"))]
        {
            let mut slots = Vec::new();
            slots
                .try_reserve_exact(capacity)
                .map_err(|_| io::Error::other("could not allocate worker audit slots"))?;
            slots.resize_with(capacity, || Arc::new(AuditWorkerSlot::new()));
            Ok(Self {
                slots: slots.into_boxed_slice(),
            })
        }
        #[cfg(not(any(test, feature = "authority-audit")))]
        {
            acknowledge_unavailable_target_input(capacity);
            Ok(Self {})
        }
    }

    pub(crate) fn from_workspace(capacity: RuntimeWorkspaceCapacityV1) -> io::Result<Self> {
        Self::new_inner(capacity)
    }

    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> io::Result<Self> {
        Self::new_inner(RuntimeWorkspaceCapacityV1::for_test(capacity))
    }

    pub(crate) fn register(
        &self,
        slot: usize,
        identity: WorkerAuditIdentity,
    ) -> Result<RegisteredAuditWorker, &'static str> {
        #[cfg(any(test, feature = "authority-audit"))]
        let target =
            clone_shared_owner(self.slots.get(slot).ok_or("worker audit slot is missing")?);
        #[cfg(any(test, feature = "authority-audit"))]
        target.publication.register(identity)?;
        #[cfg(not(any(test, feature = "authority-audit")))]
        acknowledge_unavailable_target_input((slot, identity));
        Ok(RegisteredAuditWorker {
            #[cfg(any(test, feature = "authority-audit"))]
            slot: Some(ManuallyDrop::new(target)),
            #[cfg(any(test, feature = "authority-audit"))]
            identity,
            armed: true,
        })
    }

    #[cfg(any(test, feature = "authority-audit"))]
    fn records_into(&self, records: &mut Vec<AuditThreadRecord>) -> Result<(), &'static str> {
        if !records.is_empty() {
            return Err("worker audit aggregation destination is not empty");
        }
        for slot in &self.slots {
            let state = slot.publication.state();
            if state == AUDIT_UNCLAIMED {
                continue;
            }
            if state == AUDIT_ABANDONED {
                return Err(
                    "registered worker audit slot was abandoned before terminal publication",
                );
            }
            if state != AUDIT_TERMINAL {
                return Err("registered worker audit slot is not terminal");
            }
            let record = slot
                .publication
                .terminal_record()?
                .ok_or("terminal worker audit slot has no record")?;
            if records
                .iter()
                .any(|previous| previous.identity == record.identity)
            {
                return Err("duplicate worker audit identity reached terminal aggregation");
            }
            if records.len() == records.capacity() {
                return Err("planned worker audit record storage is exhausted");
            }
            records.push(record);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> Result<Vec<AuditThreadRecord>, &'static str> {
        let mut records = Vec::with_capacity(self.slots.len());
        self.records_into(&mut records)?;
        Ok(records)
    }

    #[cfg(any(test, feature = "authority-audit"))]
    pub(crate) fn aggregate_into(
        &self,
        expected: &[WorkerAuditIdentity],
        records: &mut Vec<AuditThreadRecord>,
    ) -> Result<(), WorkerAuditAggregationError> {
        self.records_into(records)
            .map_err(WorkerAuditAggregationError::Registry)?;
        // This bounded terminal inventory is tiny relative to serving traffic.
        // Slice comparisons preserve duplicate/set checks without allocating
        // a second unplanned tree for each identity collection.
        for (index, identity) in expected.iter().enumerate() {
            if expected[..index].contains(identity) {
                return Err(WorkerAuditAggregationError::DuplicateExpectedIdentity(
                    *identity,
                ));
            }
        }
        if let Some(identity) = expected
            .iter()
            .filter(|identity| !records.iter().any(|record| record.identity == **identity))
            .min()
        {
            return Err(WorkerAuditAggregationError::MissingExpectedIdentity(
                *identity,
            ));
        }
        if let Some(identity) = records
            .iter()
            .map(|record| record.identity)
            .filter(|identity| !expected.contains(identity))
            .min()
        {
            return Err(WorkerAuditAggregationError::UnexpectedIdentity(identity));
        }
        if records.len() != expected.len() {
            return Err(WorkerAuditAggregationError::Count {
                expected: expected.len(),
                actual: records.len(),
            });
        }
        if let Some((identity, error)) = records.iter().find_map(|record| {
            record
                .validate()
                .err()
                .map(|error| (record.identity, error))
        }) {
            return Err(WorkerAuditAggregationError::Worker { identity, error });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn aggregate(
        &self,
        expected: &[WorkerAuditIdentity],
    ) -> Result<Vec<AuditThreadRecord>, WorkerAuditAggregationError> {
        let mut records = Vec::with_capacity(self.slots.len());
        self.aggregate_into(expected, &mut records)?;
        Ok(records)
    }
}
