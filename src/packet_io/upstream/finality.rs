use super::{
    CompleteUpstreamWorkerV1, UpstreamPacketRunFailureV1, UpstreamServingActionV1,
    UpstreamWorkerResourcesV1, report_upstream_publication_failure,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::ResourceRetirement;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::net::packet_transaction::worker_state_publication::{
    retire_worker_send_participant_v1, upstream_resource_retirement_failure,
};
use crate::runtime_support::{RuntimeFailure, fatal_invariant_or_shutdown_static};
use std::mem::ManuallyDrop;

impl CompleteUpstreamWorkerV1<'_, '_> {
    fn begin_serving(&mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        if resources.state.active_serving.is_some() {
            fatal_invariant_or_shutdown_static("upstream serving owner already active");
        }
        let permit = resources
            .state
            .send
            .begin_serving_iteration()
            .map_err(|error| {
                report_upstream_publication_failure(error);
                RuntimeFailure::fatal_static("upstream send publication failed")
            })?;
        resources.state.active_serving = Some(ManuallyDrop::new(permit));
        Ok(())
    }

    fn finish_serving(&mut self) {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let permit =
            ManuallyDrop::into_inner(resources.state.active_serving.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("upstream serving owner already consumed")
            }));
        resources.state.send = permit.finish();
    }

    fn finish_pending_reply_for_shutdown(&mut self) {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let payload = resources.state.pending_reply.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream shutdown lost its pending packet owner")
        });
        payload
            .bind_retire_without_send(resources.context.stats)
            .terminalize();
    }

    pub(super) fn run_iteration(
        &mut self,
    ) -> Result<UpstreamServingActionV1, UpstreamPacketRunFailureV1> {
        if let Err(error) = self.begin_serving() {
            return Err(UpstreamPacketRunFailureV1::from_runtime_failure(error));
        }
        let pending = self
            .resources
            .as_ref()
            .is_some_and(|resources| resources.state.pending_reply.is_some());
        let action = if pending {
            match self.resume_pending_reply() {
                Ok(())
                    if self
                        .resources
                        .as_ref()
                        .is_some_and(|resources| resources.state.pending_reply.is_some()) =>
                {
                    Ok(UpstreamServingActionV1::WaitForReply)
                }
                Ok(()) => Ok(UpstreamServingActionV1::Continue),
                Err(error) => Err(UpstreamPacketRunFailureV1::from_runtime_failure(error)),
            }
        } else if let Err(error) = self.service_stale_association_transition() {
            Err(UpstreamPacketRunFailureV1::from_runtime_failure(error))
        } else {
            self.receive_iteration()
        };
        self.finish_serving();
        action
    }

    pub(super) fn finish(mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let control_send_finality = resources
            .state
            .tx_pool_control
            .finish_control_send_for_worker_shutdown();
        if resources.state.pending_reply.is_some() {
            self.finish_pending_reply_for_shutdown();
        }
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        if let Some(transition) = resources.state.stale_association_transitions.take()
            && let Some(payload) = transition.finish_for_worker_shutdown()
        {
            resources.state.pending_reply = Some(payload);
            self.finish_pending_reply_for_shutdown();
        }
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(ResourceRetirement);
        let UpstreamWorkerResourcesV1 { context: _, state } =
            ManuallyDrop::into_inner(self.resources.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
            }));
        let resource_finality = retire_worker_send_participant_v1(state.send)
            .map_err(upstream_resource_retirement_failure);
        state.deferred_upstream_control.terminal_release();
        let control_lane_finality = state.tx_pool_control.terminal_release();
        match (
            control_send_finality,
            resource_finality,
            control_lane_finality,
        ) {
            (Err(error), _, _) | (Ok(()), Err(error), _) | (Ok(()), Ok(()), Err(error)) => {
                Err(error)
            }
            (Ok(()), Ok(()), Ok(())) => Ok(()),
        }
    }
}
