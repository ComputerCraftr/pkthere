use super::{
    ControlSyncPayloadLaneV1, ControlSyncPayloadsV1, PendingIcmpDatagramV1, SyncPayloadBootstrapV1,
    SyncRetirementWakeV1,
};
use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::deferred_spsc_v1;
use crate::authority::clone_shared_owner;
use crate::flow_state::FlowRuntimeStateV1;
use crate::runtime_support::RuntimeFailure;
use std::sync::Arc;
use std::time::Duration;

fn sync_payload_lanes_inner_v1(
    flow_capacity: RuntimeWorkspaceCapacityV1,
    freshness: Duration,
    flows: impl ExactSizeIterator<Item = SyncRetirementWakeV1>,
) -> Result<SyncPayloadBootstrapV1, RuntimeFailure> {
    let flow_count = flow_capacity.get();
    if flow_count != flows.len() {
        return Err(RuntimeFailure::fatal_static(
            "sync reset lanes must bind every exact worker flow before startup",
        ));
    }
    let mut workers = Vec::with_capacity(flow_count);
    let mut control = Vec::with_capacity(flow_count);
    for (lane, wake) in flows.enumerate() {
        let (reset_tx, reset_rx) = deferred_spsc_v1()
            .map_err(|_| RuntimeFailure::fatal_static("could not create sync reset lane"))?;
        workers.push(Some(PendingIcmpDatagramV1 {
            lane,
            reset: reset_rx,
            pending: None,
            retired: None,
            completed_retired: None,
            sending: None,
            sending_admission: None,
            reset_sending: None,
            next_token: 0,
            freshness,
            replacements: 0,
            expirations: 0,
        }));
        control.push(ControlSyncPayloadLaneV1 {
            reset: reset_tx,
            wake,
        });
    }
    Ok(SyncPayloadBootstrapV1 {
        workers: workers.into_boxed_slice(),
        control: Some(control.into_boxed_slice()),
    })
}

pub(crate) fn sync_payload_lanes_from_workspace_v1(
    flow_count: RuntimeWorkspaceCapacityV1,
    freshness: Duration,
    flows: &[Arc<FlowRuntimeStateV1>],
) -> Result<SyncPayloadBootstrapV1, RuntimeFailure> {
    sync_payload_lanes_inner_v1(
        flow_count,
        freshness,
        flows
            .iter()
            .map(|flow| SyncRetirementWakeV1::Bound(clone_shared_owner(flow))),
    )
}

#[cfg(test)]
pub(crate) fn sync_payload_lanes_v1(
    flow_count: usize,
    freshness: Duration,
) -> Result<SyncPayloadBootstrapV1, RuntimeFailure> {
    sync_payload_lanes_inner_v1(
        RuntimeWorkspaceCapacityV1::for_test(flow_count),
        freshness,
        (0..flow_count).map(|_| SyncRetirementWakeV1::IsolatedQueue),
    )
}

impl SyncPayloadBootstrapV1 {
    pub(crate) fn validate_control_plane_transfer(&self) -> Result<(), RuntimeFailure> {
        if self.workers.iter().any(Option::is_some) || self.control.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "sync payload control transfer is not ready",
            ));
        }
        Ok(())
    }

    pub(crate) fn take_worker(
        &mut self,
        flow: usize,
    ) -> Result<PendingIcmpDatagramV1, RuntimeFailure> {
        self.workers
            .get_mut(flow)
            .and_then(Option::take)
            .ok_or_else(|| RuntimeFailure::fatal_static("sync payload worker owner was reused"))
    }

    pub(crate) fn take_control_plane(&mut self) -> Result<ControlSyncPayloadsV1, RuntimeFailure> {
        self.control
            .take()
            .map(|lanes| ControlSyncPayloadsV1 { lanes })
            .ok_or_else(|| RuntimeFailure::fatal_static("sync reset owner was reused"))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use std::time::Duration;

    #[test]
    fn control_transfer_preflight_requires_workers_moved_and_exact_control_present() {
        let mut bootstrap = super::sync_payload_lanes_v1(1, Duration::from_secs(1))
            .expect("sync payload bootstrap");
        assert!(bootstrap.validate_control_plane_transfer().is_err());
        let worker = bootstrap.take_worker(0).expect("worker owner");
        assert!(bootstrap.validate_control_plane_transfer().is_ok());
        let control = bootstrap.take_control_plane().expect("control owner");
        assert!(bootstrap.validate_control_plane_transfer().is_err());
        worker
            .cancel_before_worker_start()
            .expect("empty worker startup cancellation");
        control.finish_for_shutdown();
    }
}
