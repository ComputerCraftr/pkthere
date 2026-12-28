//! A reply that beats its request's completion stays on its receiving worker.
//! It retains original freshness and the complete receive/statistics owner.
use super::{
    CompleteUpstreamWorkerV1, UpstreamForwardOutcome, UpstreamLoopState, UpstreamPacketStateV1,
    UpstreamPacketTransactionV1,
};
use crate::cli::RuntimeConfig;
use crate::net::icmp_sequence::{
    ReplyWaitRegistrationV1, SequenceAdmissionError, register_pending_reply_completion,
    validate_request_submission,
};
use crate::net::managed_socket::wait_until_wake;
use crate::net::packet_transaction::SequenceContext;
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerCompletionV1::{
    Recovered, Rejected as StaleTransitionRejected,
};
use crate::net::packet_transaction::client_loop::StaleAssociationWorkerProgressV1::{
    Complete, Failed, Pending, Ready,
};
use crate::runtime_support::{
    RuntimeFailure, acknowledge_unavailable_target_input, fatal_invariant_or_shutdown_static,
};
use std::mem::ManuallyDrop;
use std::time::{Duration, Instant};

impl CompleteUpstreamWorkerV1<'_, '_> {
    pub(super) fn discard_pending_reply(&mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let payload = resources.state.pending_reply.take().ok_or_else(|| {
            RuntimeFailure::fatal_static("upstream finality lost its retained packet")
        })?;
        resources
            .state
            .active_serving
            .as_deref_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("upstream finality lost its serving owner")
            })
            .installed()
            .receiver
            .bind_terminal_payload_v1(payload, resources.context.stats)
            .terminalize()
            .map_err(|_| RuntimeFailure::fatal_static("pending reply duplicated receive ownership"))
    }

    pub(super) fn resume_pending_reply(&mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let context = &mut *resources.context;
        let state = &mut resources.state;
        let send = state.active_serving.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pending reply lost its serving owner")
        });
        let payload = state
            .pending_reply
            .take()
            .ok_or_else(|| RuntimeFailure::fatal_static("missing pending reply owner"))?;
        let received_at = payload.received_at();
        let Some(deadline) = received_at.checked_add(Duration::from_millis(
            context.cfg.buffered_datagram_freshness_ms,
        )) else {
            state.pending_reply = Some(payload);
            self.discard_pending_reply()?;
            return Err(RuntimeFailure::fatal_static(
                "pending reply freshness overflow",
            ));
        };
        if context.exit_code_set.is_requested() || Instant::now() >= deadline {
            state.pending_reply = Some(payload);
            return self.discard_pending_reply();
        }
        let Some(trace) = payload.trace() else {
            state.pending_reply = Some(payload);
            self.discard_pending_reply()?;
            return Err(RuntimeFailure::fatal_static("pending reply lost trace"));
        };
        let identity = payload.admitted_identity();
        let packet = payload.into_send_transaction();
        let event = packet.event();
        let Some(meta) = event.icmp_meta() else {
            state.pending_reply = Some(packet.defer());
            self.discard_pending_reply()?;
            return Err(RuntimeFailure::fatal_static(
                "pending reply lost ICMP identity",
            ));
        };
        let sequence = &send.installed().upstream_sequence;
        let registered =
            register_pending_reply_completion(sequence, meta, &state.worker_command_wake);
        let completion = validate_request_submission(sequence, meta.session_id(), meta.seq());
        if matches!(registered, ReplyWaitRegistrationV1::Duplicate) {
            state.pending_reply = Some(packet.defer());
            return self.discard_pending_reply();
        }
        if completion == Err(SequenceAdmissionError::SubmissionPending) {
            if matches!(registered, ReplyWaitRegistrationV1::RecheckTerminal) {
                state.pending_reply = Some(packet.defer());
                self.discard_pending_reply()?;
                return Err(RuntimeFailure::fatal_static(
                    "pending request has no exact completion wake registration",
                ));
            }
            state.pending_reply = Some(packet.defer());
            return Ok(());
        }
        if completion.is_err() {
            state.pending_reply = Some(packet.defer());
            return self.discard_pending_reply();
        }
        let read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(error) => {
                if error.class().is_fatal() {
                    state.pending_reply = Some(packet.defer());
                    self.discard_pending_reply()?;
                    return Err(RuntimeFailure::fatal_static(
                        "pending reply lost topology owner",
                    ));
                }
                state.pending_reply = Some(packet.defer());
                return Ok(());
            }
        };
        let snapshot = match context.flow_state.admission_snapshot_with_read(&read) {
            Ok(view) => view.for_packet(Some(meta.session_id())),
            Err(_) => {
                read.release();
                state.pending_reply = Some(packet.defer());
                return self.discard_pending_reply();
            }
        };
        if !identity.is_some_and(|identity| {
            identity.matches_retained_upstream_publication(&snapshot, &send.installed().bundle)
        }) {
            read.release();
            state.pending_reply = Some(packet.defer());
            return self.discard_pending_reply();
        }
        let installed = send.installed();
        let (payload, outcome) = UpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                context,
                handles: &installed.bundle,
                send_capability: &mut installed.primary,
                sequences: SequenceContext::new(
                    &mut installed.client_sequence,
                    &mut installed.upstream_sequence,
                ),

                flow_read: read,
                flow_snapshot: snapshot,
                packet,
                trace,
                received_at,
            })),
        }
        .execute();
        state.pending_reply = Some(payload);
        self.discard_pending_reply()?;
        if matches!(
            outcome,
            UpstreamForwardOutcome::Fatal
                | UpstreamForwardOutcome::AssociationStale(_)
                | UpstreamForwardOutcome::SubmissionPending
        ) {
            return Err(RuntimeFailure::fatal_static(
                "pending reply retry lost completed request authority",
            ));
        }
        Ok(())
    }

    pub(super) fn service_stale_association_transition(&mut self) -> Result<(), RuntimeFailure> {
        let resources = self.resources.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("complete upstream resources already consumed")
        });
        let context = &mut *resources.context;
        let state = &mut resources.state;
        let send_permit = state.active_serving.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("upstream retry lost its serving owner")
        });
        let transition = state.stale_association_transitions.take().ok_or_else(|| {
            RuntimeFailure::fatal_static("upstream stale-association transition state was missing")
        })?;
        let completion = match transition.poll() {
            Failed(failure) => return Err(failure.terminalize(context.stats)),
            Ready { transition, .. } | Pending { transition, .. } => {
                state.stale_association_transitions = Some(transition);
                return Ok(());
            }
            Complete {
                transition,
                completion,
            } => {
                state.stale_association_transitions = Some(transition);
                completion
            }
        };
        let payload = match completion {
            StaleTransitionRejected(payload) => {
                state.pending_reply = Some(payload);
                self.discard_pending_reply()?;
                return Ok(());
            }
            Recovered(payload) => payload,
        };
        let received_at = payload.received_at();
        let trace = payload.trace().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "upstream stale-association retry lost trace identity",
            )
        });
        let packet = payload.into_send_transaction();
        let flow_read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(flow_read) => flow_read,
            Err(error) => {
                acknowledge_unavailable_target_input(error);
                packet
                    .defer()
                    .bind_retire_without_send(context.stats)
                    .terminalize();
                return Err(RuntimeFailure::fatal_static(
                    "upstream stale-association retry could not enter flow topology",
                ));
            }
        };
        let snapshot = match context.flow_state.admission_snapshot_with_read(&flow_read) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                flow_read.release();
                acknowledge_unavailable_target_input(error);
                packet
                    .defer()
                    .bind_retire_without_send(context.stats)
                    .terminalize();
                return Err(RuntimeFailure::fatal_static(
                    "upstream stale-association retry could not read flow publication",
                ));
            }
        }
        .for_packet(
            packet
                .event()
                .icmp_meta()
                .map(|metadata| metadata.session_id()),
        );
        let send = send_permit.installed();
        let (payload, outcome) = UpstreamPacketTransactionV1 {
            owned: ManuallyDrop::new(Some(UpstreamPacketStateV1 {
                context,
                handles: &send.bundle,
                send_capability: &mut send.primary,
                sequences: SequenceContext::new(
                    &mut send.client_sequence,
                    &mut send.upstream_sequence,
                ),

                flow_read,
                flow_snapshot: snapshot,
                packet,
                trace,
                received_at,
            })),
        }
        .execute();
        if matches!(outcome, UpstreamForwardOutcome::SubmissionPending) {
            state.pending_reply = Some(payload);
            return Ok(());
        }
        state.pending_reply = Some(payload);
        self.discard_pending_reply()?;
        if matches!(outcome, UpstreamForwardOutcome::AssociationStale(_)) {
            return Err(RuntimeFailure::fatal_static(
                "managed association remained stale after one control-plane reconciliation",
            ));
        }
        if matches!(outcome, UpstreamForwardOutcome::Fatal) {
            return Err(RuntimeFailure::fatal_static(
                "upstream stale-association retry failed fatally",
            ));
        }
        Ok(())
    }
}

pub(super) fn wait_without_serving_authority(
    state: &UpstreamLoopState<'_>,
    cfg: &RuntimeConfig,
) -> Result<(), RuntimeFailure> {
    if let Some(payload) = state.pending_reply.as_ref() {
        let deadline = payload
            .received_at()
            .checked_add(Duration::from_millis(cfg.buffered_datagram_freshness_ms))
            .ok_or_else(|| RuntimeFailure::fatal_static("pending reply expiry overflow"))?;
        // A completion, publication or shutdown event resumes this worker.
        // No installed-resource, topology, or descriptor permit is held here.
        wait_until_wake(
            state.worker_command_wake.receiver(),
            deadline.saturating_duration_since(Instant::now()),
        )
        .map_err(|_| RuntimeFailure::fatal_static("pending reply completion wait failed"))?;
        state
            .worker_command_wake
            .drain()
            .map_err(|_| RuntimeFailure::fatal_static("pending reply wake drain failed"))?;
    }
    Ok(())
}
