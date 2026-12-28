use crate::flow_state::FlowAuthorityError;
use crate::flow_state::FlowMutationError;
#[cfg(test)]
use crate::flow_state::FlowTopologyError;
use crate::flow_state::OwnedRxCandidateObservationV1;
use crate::flow_state::OwnedRxGenerationObservationV1;
use crate::flow_state::PendingIcmpClientLock;
#[cfg(test)]
use crate::flow_state::PendingIcmpClientLockSet;
use crate::flow_state::SessionKey;
use crate::flow_state::observations::OwnedRxGenerationObservationPartsV1;
use crate::flow_state::session_lifecycles::ReceiveCandidateAckPermitV1;
use crate::flow_state::{FlowRuntimeStateV1, PendingIcmpClientLockMismatch};
use crate::net::icmp_sequence::WorkerIcmpSequenceSharedV1;
use crate::net::icmp_sequence::prepare_receive_candidate_registration;
use crate::net::icmp_sequence::retain_admitted_receive_sessions;
use crate::net::icmp_sequence::unregister_receive_candidate_under;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::worker_support::SessionControlSendEvidenceV1;
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) struct ClientCandidateAckLeaseV1 {
    pub(super) session_key: SessionKey,
    pub(super) permit: ReceiveCandidateAckPermitV1,
}

#[must_use = "candidate reply ownership must return sealed send evidence"]
pub(crate) struct RxCandidateReplyOwnerV1 {
    lease: Option<ClientCandidateAckLeaseV1>,
    newly_started: bool,
    initial_activation: Option<RxInitialCandidateActivationV1>,
}

/// Sealed proof that the actual candidate ACK send completed for the pending
/// client-flow candidate.  It carries no packet bytes: the receive worker must
/// consume it against the exact worker-local retained datagram.
#[derive(Debug)]
#[must_use = "initial candidate activation evidence must be consumed by its receive worker"]
pub(crate) struct RxInitialCandidateActivationV1 {
    session_key: SessionKey,
}

#[must_use = "candidate completion must be returned to the receive worker or terminally consumed"]
pub(crate) enum RxCandidateCompletionV1 {
    Complete,
    InitialActivation(RxInitialCandidateActivationV1),
}

#[must_use]
pub(crate) struct RxCandidateControlOutcomeV1 {
    #[cfg(test)]
    pub(crate) status: PendingIcmpClientLockSet,
    pub(crate) reply_owner: RxCandidateReplyOwnerV1,
}

pub(crate) type RxCandidateControlAttemptV1 =
    Result<RxCandidateControlOutcomeV1, OwnedRxCandidateObservationV1>;

impl OwnedRxCandidateObservationV1 {
    pub(crate) fn try_execute_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        sequence_state: &WorkerIcmpSequenceSharedV1,
    ) -> Result<RxCandidateControlAttemptV1, FlowMutationError<PendingIcmpClientLockMismatch>> {
        let transition = match state.try_reserve_client_flow() {
            Ok(transition) => transition,
            Err(error) if !error.class().is_fatal() => {
                return Ok(Err(self));
            }
            Err(error) => {
                return Err(FlowMutationError::Authority(FlowAuthorityError::from(
                    error,
                )));
            }
        };
        let (expected_epoch, transaction_key, observed_at, pending, trace) = self.parts();
        let mutation = (|| {
            if !transition
                .revalidate_observed_epoch(expected_epoch)
                .map_err(FlowMutationError::Authority)?
            {
                return Err(FlowMutationError::Operation(PendingIcmpClientLockMismatch));
            }
            let deadline = observed_at
                .checked_add(state.handshake_timeout())
                .ok_or(FlowMutationError::Operation(PendingIcmpClientLockMismatch))?;
            let session_id = pending
                .session_id()
                .ok_or(FlowMutationError::Operation(PendingIcmpClientLockMismatch))?;
            retain_admitted_receive_sessions(
                &transition,
                sequence_state,
                state.client_session_admission(Instant::now()),
            );
            let registration =
                prepare_receive_candidate_registration(&transition, sequence_state, session_id)
                    .map_err(|_| FlowMutationError::Operation(PendingIcmpClientLockMismatch))?;
            let admitted = (|| {
                let flow_active = state
                    .flow_active_under(&transition)
                    .map_err(FlowAuthorityError::from)
                    .map_err(FlowMutationError::Authority)?;
                let mut owner =
                    lock_authority_or_shutdown(&state.session_pool_rx, "receive session pool");
                // The ordinal-zero negotiation remains the unique client-flow
                // lock candidate.  Its later ordinals are independent reserve
                // generations for that exact peer flow and generation, so they
                // must enter the bounded receive pool even before the first user
                // datagram activates the flow.  Otherwise a sender that correctly
                // gates service on its full reserve can never activate the peer's
                // ordinal-zero candidate.
                let receive_pool_authorized =
                    flow_active || owner.authorizes_prelock_receive_reserve(pending, observed_at);
                let admitted = (|| {
                    let status = owner
                        .admit_client_candidate(super::RxPoolCandidateAdmissionV1 {
                            pending,
                            transaction_key,
                            started_s: state.control_plane_elapsed_seconds(observed_at),
                            trace,
                            observed_at,
                            deadline,
                            flow_active: receive_pool_authorized,
                            observations: &state.control_observations,
                        })
                        .map_err(FlowMutationError::Operation)?;
                    let lease = if receive_pool_authorized {
                        owner
                            .begin_candidate_ack(
                                pending.session_key.ok_or(FlowMutationError::Operation(
                                    PendingIcmpClientLockMismatch,
                                ))?,
                                observed_at,
                            )
                            .map_err(FlowMutationError::Operation)?
                    } else {
                        None
                    };
                    Ok(RxCandidateControlOutcomeV1 {
                        #[cfg(test)]
                        status,
                        reply_owner: RxCandidateReplyOwnerV1 {
                            lease,
                            newly_started: matches!(
                                status,
                                super::super::PendingIcmpClientLockSet::Started
                            ),
                            initial_activation: (!receive_pool_authorized).then_some(
                                RxInitialCandidateActivationV1 {
                                    session_key: pending.session_key.ok_or(
                                        FlowMutationError::Operation(PendingIcmpClientLockMismatch),
                                    )?,
                                },
                            ),
                        },
                    })
                })();
                owner.terminal_release();
                admitted
            })();
            match admitted {
                Ok(outcome) => {
                    registration.commit();
                    Ok(Ok(outcome))
                }
                Err(error) => {
                    registration.rollback();
                    Err(error)
                }
            }
        })();
        let release = transition
            .cancel_rx_unpublished()
            .map_err(FlowMutationError::Authority);
        release.and(mutation)
    }

    #[cfg(test)]
    pub(crate) fn execute_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        sequence_state: &WorkerIcmpSequenceSharedV1,
    ) -> Result<RxCandidateControlOutcomeV1, FlowMutationError<PendingIcmpClientLockMismatch>> {
        match self.try_execute_control_plane(state, sequence_state)? {
            Ok(outcome) => Ok(outcome),
            Err(_) => Err(FlowMutationError::Authority(FlowAuthorityError::Topology(
                FlowTopologyError::Busy,
            ))),
        }
    }
}

impl RxCandidateReplyOwnerV1 {
    pub(crate) fn complete_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        sequence_state: &WorkerIcmpSequenceSharedV1,
        completion: SessionControlSendEvidenceV1,
    ) -> Result<RxCandidateCompletionV1, FlowMutationError<PendingIcmpClientLockMismatch>> {
        if let Some(lease) = self.lease {
            let mut owner = lock_authority_or_shutdown(
                &state.session_pool_rx,
                "receive session pool candidate completion",
            );
            let completion = owner.complete_candidate_ack(lease, completion);
            owner.terminal_release();
            completion.map_err(FlowMutationError::Operation)?;
            return Ok(RxCandidateCompletionV1::Complete);
        }
        let submitted = completion.was_submitted();
        if !completion.requires_new_candidate_rollback(self.newly_started) {
            return Ok(if submitted {
                self.initial_activation.map_or(
                    RxCandidateCompletionV1::Complete,
                    RxCandidateCompletionV1::InitialActivation,
                )
            } else {
                RxCandidateCompletionV1::Complete
            });
        }
        let transition = state
            .try_reserve_client_flow()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        let mutation = state
            .clear_pending_icmp_client_lock_under(&transition)
            .map_err(FlowMutationError::Authority)
            .map(|session| {
                if let Some(session) = session {
                    unregister_receive_candidate_under(&transition, sequence_state, session);
                }
            });
        let release = transition
            .cancel_rx_unpublished()
            .map_err(FlowMutationError::Authority);
        release.and(mutation)?;
        Ok(RxCandidateCompletionV1::Complete)
    }
}

impl RxInitialCandidateActivationV1 {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn modeled_from_successful_ack(session_key: SessionKey) -> Self {
        Self { session_key }
    }

    pub(crate) fn matches_retained_candidate(&self, candidate: PendingIcmpClientLock) -> bool {
        candidate.session_key == Some(self.session_key)
    }
}

impl OwnedRxGenerationObservationV1 {
    pub(crate) fn execute_control_plane(
        self,
        state: &FlowRuntimeStateV1,
    ) -> Result<bool, FlowMutationError<PendingIcmpClientLockMismatch>> {
        let OwnedRxGenerationObservationPartsV1 {
            expected_epoch,
            advance,
            observed_at,
        } = self.parts().map_err(FlowMutationError::Operation)?;
        let transition = state
            .try_reserve_client_flow()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        let mutation = (|| {
            if !transition
                .revalidate_observed_epoch(expected_epoch)
                .map_err(FlowMutationError::Authority)?
            {
                return Err(FlowMutationError::Operation(PendingIcmpClientLockMismatch));
            }
            let expires_at = observed_at
                .checked_add(state.handshake_timeout())
                .ok_or(FlowMutationError::Operation(PendingIcmpClientLockMismatch))?;
            let flow_active = state
                .flow_active_under(&transition)
                .map_err(FlowAuthorityError::from)
                .map_err(FlowMutationError::Authority)?;
            let mut owner = lock_authority_or_shutdown(
                &state.session_pool_rx,
                "receive session pool generation authorization",
            );
            let authorization =
                owner.authorize_generation_advance(advance, observed_at, expires_at, flow_active);
            owner.terminal_release();
            Ok(authorization)
        })();
        let release = transition
            .cancel_rx_unpublished()
            .map_err(FlowMutationError::Authority);
        release.and(mutation)
    }
}
