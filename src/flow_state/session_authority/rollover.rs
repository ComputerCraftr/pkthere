#[cfg(not(test))]
use crate::authority::handshake_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::RuntimeConfig;
use crate::flow_state::ReplyIdHandshakeBegin;
use crate::flow_state::SessionKey;
use crate::flow_state::runtime::BoundTxSessionIdentityV1;
use crate::flow_state::runtime::PreparedTxSessionIdentityV1;
use crate::flow_state::runtime::UpstreamRekeyRequestV1;
use crate::flow_state::session_authority::FlowPhase;
use crate::flow_state::session_authority::SessionPoolRxLifecycleV1;
use crate::flow_state::session_authority::SessionPoolTxLifecycleV1;
use crate::flow_state::session_authority::TxPoolExhaustionV1;
use crate::flow_state::{
    ClientFlowTransactionV1, FlowAuthorityError, FlowMutationError, FlowRuntimeStateV1,
    PendingIcmpClientLockMismatch, ReplyIdHandshakeInvariantError, RxPromotableCandidateV1,
};
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::OwnedTxSequenceExhaustionV1;
use crate::net::icmp_sequence::TxSequenceExhaustionV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::icmp_sequence::WorkerIcmpSequenceSharedV1;
use crate::net::icmp_sequence::activate_receive_session;
use crate::net::payload::ControlPacketProxyV1;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use crate::worker_support::ExpectedUpstreamAckDestinationV1;
use std::time::{Duration, Instant};

#[must_use = "an Rx promotion transaction must execute its owned flow writer"]
pub(crate) struct RxSessionPromotionV1<'state, 'sequence> {
    state: &'state FlowRuntimeStateV1,
    transition: ClientFlowTransactionV1<'state>,
    candidate: RxPromotableCandidateV1,
    sequence_state: &'sequence WorkerIcmpSequenceSharedV1,
}

impl RxSessionPromotionV1<'_, '_> {
    pub(crate) fn execute(self) -> Result<bool, FlowMutationError<PendingIcmpClientLockMismatch>> {
        let Self {
            state,
            transition,
            candidate,
            sequence_state,
        } = self;
        let (session_id, expected_epoch) = candidate.parts();
        let mutation = 'mutation: {
            if let Err(error) = transition
                .assert_current()
                .map_err(FlowAuthorityError::from)
                .map_err(FlowMutationError::Authority)
            {
                break 'mutation Err(error);
            }
            let epoch_matches = match transition.revalidate_observed_epoch(expected_epoch) {
                Ok(matches) => matches,
                Err(error) => break 'mutation Err(FlowMutationError::Authority(error)),
            };
            if !epoch_matches {
                break 'mutation Err(FlowMutationError::Operation(PendingIcmpClientLockMismatch));
            }
            let flow_owner = lock_authority_or_shutdown(&state.sessions, "flow session");
            let flow_active = flow_owner.authority.flow == FlowPhase::Active;
            flow_owner.terminal_release();
            if !flow_active {
                break 'mutation Err(FlowMutationError::Operation(PendingIcmpClientLockMismatch));
            }
            let promoted = {
                let mut owner = lock_authority_or_shutdown(
                    &state.session_pool_rx,
                    "receive session pool promotion",
                );
                owner.expire_candidates(Instant::now(), &state.control_observations);
                let promoted =
                    SessionPoolRxLifecycleV1::consume_promotable_session(&mut owner, session_id)
                        .map_err(FlowMutationError::Operation);
                owner.terminal_release();
                match promoted {
                    Ok(promoted) => promoted,
                    Err(error) => break 'mutation Err(error),
                }
            };
            if promoted {
                activate_receive_session(&transition, sequence_state, session_id);
                if let Err(error) = state
                    .invalidate_flow_authority_under(&transition)
                    .map_err(FlowMutationError::Authority)
                {
                    break 'mutation Err(error);
                }
            } else {
                state.invalidate_maintenance_schedule();
            }
            Ok(promoted)
        };
        let release = transition
            .cancel_unpublished()
            .map_err(FlowMutationError::Authority);
        match release {
            Err(error) => Err(error),
            Ok(()) => mutation,
        }
    }
}

impl RxPromotableCandidateV1 {
    pub(crate) fn execute_control_plane(
        self,
        state: &FlowRuntimeStateV1,
        sequence_state: &WorkerIcmpSequenceSharedV1,
    ) -> Result<Option<SessionKey>, FlowMutationError<PendingIcmpClientLockMismatch>> {
        let transition = state
            .try_reserve_client_flow()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        let promoted = RxSessionPromotionV1 {
            state,
            transition,
            candidate: self,
            sequence_state,
        }
        .execute()?;
        if !promoted {
            return Ok(None);
        }
        let owner = lock_authority_or_shutdown(
            &state.session_pool_rx,
            "receive session pool promoted identity",
        );
        let active = owner.pool.client_active_key;
        owner.terminal_release();
        let active = active.ok_or(FlowMutationError::Operation(PendingIcmpClientLockMismatch))?;
        Ok(Some(active))
    }
}

#[must_use]
struct TxSessionRolloverOutcomeV1 {
    disposition: super::TxPoolExhaustionV1,
}

#[must_use]
pub(in crate::net::flow_state) enum TxSessionRolloverExecutionV1<'state, 'sequence, 'cache> {
    Activated,
    Depleted(TxSessionDepletionV1<'state, 'sequence, 'cache>),
    DepletionOwnedByAnotherPacket,
    Superseded,
}

#[cfg(test)]
impl TxSessionRolloverExecutionV1<'_, '_, '_> {
    pub(in crate::net::flow_state) const fn is_activated(&self) -> bool {
        matches!(self, Self::Activated)
    }

    pub(in crate::net::flow_state) const fn is_depleted(&self) -> bool {
        matches!(self, Self::Depleted(_))
    }

    pub(in crate::net::flow_state) const fn is_depletion_owned_by_another_packet(&self) -> bool {
        matches!(self, Self::DepletionOwnedByAnotherPacket)
    }

    #[cfg(loom)]
    pub(in crate::net::flow_state) const fn is_superseded(&self) -> bool {
        matches!(self, Self::Superseded)
    }
}

/// Sealed result of the control-plane rollover operation. The worker can only
/// resume an activated payload or observe that the control owner consumed it;
/// it cannot select a terminal pool disposition.
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use = "buffered rollover completion must determine the packet terminal path"]
pub(crate) enum TxBufferedRolloverCompletionV1 {
    Activated(TxRolloverActivatedEvidenceV1),
    AwaitingHandshake(TxRolloverHandshakeEvidenceV1),
    Discarded(TxRolloverDiscardedEvidenceV1),
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct TxRolloverActivatedEvidenceV1 {
    _private: (),
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct TxRolloverHandshakeEvidenceV1 {
    _private: (),
}

#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct TxRolloverDiscardedEvidenceV1 {
    _private: (),
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a prepared buffered rollover request must bind its execution authority"]
pub(crate) struct PreparedBufferedTxRolloverRequestV1 {
    exhaustion: OwnedTxSequenceExhaustionV1,
    identity: BoundTxSessionIdentityV1,
    expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    payload: ControlPacketProxyV1,
}

impl PreparedBufferedTxRolloverRequestV1 {
    pub(crate) fn new(
        exhaustion: OwnedTxSequenceExhaustionV1,
        identity: PreparedTxSessionIdentityV1,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
        payload: ControlPacketProxyV1,
    ) -> Result<Self, ReplyIdHandshakeInvariantError> {
        let identity = identity.bind_owner(exhaustion.session_id())?;
        Ok(Self {
            exhaustion,
            identity,
            expected_ack_destination,
            payload,
        })
    }

    pub(crate) fn exhausted_session(&self) -> SessionId {
        self.exhaustion.session_id()
    }

    pub(crate) fn finish_for_shutdown(self) {
        let Self {
            exhaustion,
            identity: _,
            expected_ack_destination: _,
            payload,
        } = self;
        payload.finish();
        drop(exhaustion);
    }

    pub(crate) fn bind_execution<'state, 'sequence>(
        self,
        state: &'state FlowRuntimeStateV1,
        transition: ClientFlowTransactionV1<'state>,
        sequence: &'sequence WorkerIcmpSequenceCapabilityV1,
        cfg: &RuntimeConfig,
    ) -> BoundBufferedTxRolloverExecutionV1<'state, 'sequence> {
        BoundBufferedTxRolloverExecutionV1 {
            state,
            transition,
            sequence,
            request: self,
            handshake_timeout: Duration::from_secs(cfg.icmp_handshake_timeout_secs),
            reflect_receive_session: cfg.debug_behavior.icmp_kernel_echo_self_handshake,
        }
    }
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound buffered rollover must execute exactly once"]
pub(crate) struct BoundBufferedTxRolloverExecutionV1<'state, 'sequence> {
    state: &'state FlowRuntimeStateV1,
    transition: ClientFlowTransactionV1<'state>,
    sequence: &'sequence WorkerIcmpSequenceCapabilityV1,
    request: PreparedBufferedTxRolloverRequestV1,
    handshake_timeout: Duration,
    reflect_receive_session: bool,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a bound depleted rekey must execute exactly once"]
struct BoundTxDepletionRekeyV1<'state, 'sequence, 'cache> {
    depletion: TxSessionDepletionV1<'state, 'sequence, 'cache>,
    identity: BoundTxSessionIdentityV1,
    expected_ack_destination: ExpectedUpstreamAckDestinationV1,
    payload: ControlPacketProxyV1,
}

enum TxRekeyExecutionObservationV1 {
    Complete(ReplyIdHandshakeBegin),
    Failed(FlowMutationError<ReplyIdHandshakeInvariantError>),
}

impl TxRekeyExecutionObservationV1 {
    fn from_execution(
        result: Result<ReplyIdHandshakeBegin, FlowMutationError<ReplyIdHandshakeInvariantError>>,
    ) -> Self {
        result.map_or_else(Self::Failed, Self::Complete)
    }
}

/// Unique continuation for total transmit-pool depletion.
///
/// The exhausted identity never escapes this token. Consuming `execute_rekey`
/// owns flow-writer reacquisition, fresh identity allocation, deadline
/// construction, handshake publication, and old sequence retirement.
#[must_use = "depleted rollover ownership must be consumed by rekey or dropped"]
pub(in crate::net::flow_state) struct TxSessionDepletionV1<'state, 'sequence, 'cache> {
    state: &'state FlowRuntimeStateV1,
    claim: std::mem::ManuallyDrop<Option<super::TxDepletionClaimV1>>,
    exhaustion: std::mem::ManuallyDrop<Option<TxSequenceExhaustionV1<'sequence, 'cache>>>,
    handshake_timeout: Duration,
}

impl<'state, 'sequence, 'cache> TxSessionDepletionV1<'state, 'sequence, 'cache> {
    fn terminalize_rejected(mut self) -> Result<(), ReplyIdHandshakeInvariantError> {
        let claim = self.claim.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "rejected transmit depletion lost its exact pool claim",
            )
        });
        let mut owner = lock_authority_or_shutdown(
            &self.state.session_pool_tx,
            "rejected transmit depletion claim",
        );
        let exhausted = owner.consume_depletion_claim(claim);
        owner.terminal_release();
        exhausted?;
        let exhaustion = self.exhaustion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "rejected transmit depletion lost its sequence owner",
            )
        });
        exhaustion.retire();
        Ok(())
    }

    fn bind_rekey(
        self,
        identity: BoundTxSessionIdentityV1,
        expected_ack_destination: ExpectedUpstreamAckDestinationV1,
        payload: ControlPacketProxyV1,
    ) -> BoundTxDepletionRekeyV1<'state, 'sequence, 'cache> {
        BoundTxDepletionRekeyV1 {
            depletion: self,
            identity,
            expected_ack_destination,
            payload,
        }
    }
}

impl BoundTxDepletionRekeyV1<'_, '_, '_> {
    fn execute(
        self,
    ) -> Result<TxBufferedRolloverCompletionV1, FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let Self {
            mut depletion,
            identity,
            expected_ack_destination,
            payload,
        } = self;
        let transition = match depletion.state.try_reserve_client_flow() {
            Ok(transition) => transition,
            Err(error) => {
                let cleanup = depletion.terminalize_rejected();
                payload.finish();
                return match cleanup {
                    Ok(()) => Err(FlowMutationError::Authority(FlowAuthorityError::from(
                        error,
                    ))),
                    Err(cleanup_error) => Err(FlowMutationError::Operation(cleanup_error)),
                };
            }
        };
        let claim = depletion.claim.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("transmit depletion lost its exact pool claim")
        });
        let received_at = payload.received_at();
        let absolute_deadline = received_at + depletion.handshake_timeout;
        let exhausted = {
            let mut owner = lock_authority_or_shutdown(
                &depletion.state.session_pool_tx,
                "transmit session pool depletion claim",
            );
            let exhausted = owner
                .consume_depletion_claim(claim)
                .map_err(FlowMutationError::Operation);
            owner.terminal_release();
            match exhausted {
                Ok(exhausted) => exhausted,
                Err(error) => {
                    let cancellation = transition.cancel_unpublished();
                    let exhaustion = depletion.exhaustion.take().unwrap_or_else(|| {
                        fatal_invariant_or_shutdown_static(
                            "failed depletion claim lost its sequence owner",
                        )
                    });
                    exhaustion.retire();
                    payload.finish();
                    return match cancellation {
                        Ok(()) => Err(error),
                        Err(cancel_error) => Err(FlowMutationError::Authority(cancel_error)),
                    };
                }
            }
        };
        let started_s = received_at
            .saturating_duration_since(depletion.state.maintenance_origin)
            .as_secs()
            .max(1);
        let exhaustion = depletion.exhaustion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "transmit depletion lost its sequence owner after consuming its claim",
            )
        });
        let outcome = UpstreamRekeyRequestV1::new(
            exhausted,
            identity,
            expected_ack_destination.into_id(),
            started_s,
            absolute_deadline,
            payload,
        )
        .bind_execution(transition)
        .execute();
        if exhausted != exhaustion.session_id() {
            fatal_invariant_or_shutdown_static(
                "transmit depletion claim no longer matches its sequence owner",
            );
        }
        exhaustion.retire();
        let outcome = match TxRekeyExecutionObservationV1::from_execution(outcome) {
            TxRekeyExecutionObservationV1::Complete(outcome) => outcome,
            TxRekeyExecutionObservationV1::Failed(error) => return Err(error),
        };
        match outcome {
            ReplyIdHandshakeBegin::Started { .. } => {
                Ok(TxBufferedRolloverCompletionV1::AwaitingHandshake(
                    TxRolloverHandshakeEvidenceV1 { _private: () },
                ))
            }
            ReplyIdHandshakeBegin::PendingReused { .. } | ReplyIdHandshakeBegin::Ignored => {
                Err(FlowMutationError::Operation(ReplyIdHandshakeInvariantError))
            }
        }
    }
}

impl BoundBufferedTxRolloverExecutionV1<'_, '_> {
    pub(crate) fn execute(
        self,
    ) -> Result<TxBufferedRolloverCompletionV1, FlowMutationError<ReplyIdHandshakeInvariantError>>
    {
        let Self {
            state,
            transition,
            sequence,
            request,
            handshake_timeout,
            reflect_receive_session,
        } = self;
        let PreparedBufferedTxRolloverRequestV1 {
            exhaustion,
            identity,
            expected_ack_destination,
            payload,
        } = request;
        let exhaustion = exhaustion
            .bind(sequence)
            .map_err(|_| FlowMutationError::Operation(ReplyIdHandshakeInvariantError))?;
        let execution = match (TxSessionRolloverV1 {
            state,
            transition,
            exhaustion: Some(exhaustion),
            drain_until: Instant::now() + handshake_timeout,
            handshake_timeout,
            reflect_receive_session,
        })
        .execute()
        {
            Ok(execution) => execution,
            Err(error) => {
                payload.finish();
                return Err(error);
            }
        };
        match execution {
            TxSessionRolloverExecutionV1::Activated => {
                payload.finish();
                Ok(TxBufferedRolloverCompletionV1::Activated(
                    TxRolloverActivatedEvidenceV1 { _private: () },
                ))
            }
            TxSessionRolloverExecutionV1::Depleted(depletion) => depletion
                .bind_rekey(identity, expected_ack_destination, payload)
                .execute(),
            TxSessionRolloverExecutionV1::DepletionOwnedByAnotherPacket
            | TxSessionRolloverExecutionV1::Superseded => {
                payload.finish();
                Ok(TxBufferedRolloverCompletionV1::Discarded(
                    TxRolloverDiscardedEvidenceV1 { _private: () },
                ))
            }
        }
    }
}

impl Drop for TxSessionDepletionV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-session-authority-rollover-txsessiondepletion-drop|drop"]
    fn drop(&mut self) {
        if self.claim.is_some() || self.exhaustion.is_some() {
            // The exact claim remains installed. Unwind cannot unlock the
            // protocol for a successor after partially executing this owner.
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(10));
        }
    }
}

/// Closed runtime transaction for one allocator-produced exhaustion token.
#[must_use = "a Tx rollover transaction must execute while its flow writer is owned"]
pub(crate) struct TxSessionRolloverV1<'state, 'sequence, 'cache> {
    state: &'state FlowRuntimeStateV1,
    transition: ClientFlowTransactionV1<'state>,
    exhaustion: Option<TxSequenceExhaustionV1<'sequence, 'cache>>,
    drain_until: Instant,
    handshake_timeout: Duration,
    reflect_receive_session: bool,
}

impl<'state, 'sequence, 'cache> TxSessionRolloverV1<'state, 'sequence, 'cache> {
    #[cfg(test)]
    pub(super) fn new(
        state: &'state FlowRuntimeStateV1,
        transition: ClientFlowTransactionV1<'state>,
        exhaustion: TxSequenceExhaustionV1<'sequence, 'cache>,
        cfg: &RuntimeConfig,
    ) -> Self {
        Self {
            state,
            transition,
            exhaustion: Some(exhaustion),
            drain_until: Instant::now() + Duration::from_secs(cfg.icmp_handshake_timeout_secs),
            handshake_timeout: Duration::from_secs(cfg.icmp_handshake_timeout_secs),
            reflect_receive_session: cfg.debug_behavior.icmp_kernel_echo_self_handshake,
        }
    }

    fn execute_core(
        &mut self,
    ) -> Result<TxSessionRolloverOutcomeV1, FlowMutationError<ReplyIdHandshakeInvariantError>> {
        self.transition
            .assert_current()
            .map_err(FlowAuthorityError::from)
            .map_err(FlowMutationError::Authority)?;
        let exhausted = self
            .exhaustion
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!(
                    "transmit session rollover lost its sequence owner"
                ))
            })
            .session_id();
        let disposition = {
            let mut owner = lock_authority_or_shutdown(
                &self.state.session_pool_tx,
                "transmit session pool rollover",
            );
            let disposition = SessionPoolTxLifecycleV1::consume_exhausted_session(
                &mut owner,
                exhausted,
                self.drain_until,
            )
            .map_err(FlowMutationError::Operation);
            owner.terminal_release();
            disposition?
        };
        if matches!(
            disposition,
            super::TxPoolExhaustionV1::Active(session)
                if session != exhausted
        ) {
            self.state
                .invalidate_flow_authority_under(&self.transition)
                .map_err(FlowMutationError::Authority)?;
        } else {
            self.state.invalidate_maintenance_schedule();
        }
        Ok(TxSessionRolloverOutcomeV1 { disposition })
    }

    pub(in crate::net::flow_state) fn execute(
        mut self,
    ) -> Result<
        TxSessionRolloverExecutionV1<'state, 'sequence, 'cache>,
        FlowMutationError<ReplyIdHandshakeInvariantError>,
    > {
        let outcome = self.execute_core()?;
        let exhaustion = self.exhaustion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("transmit session rollover lost its sequence owner")
        });
        let active = match outcome.disposition {
            TxPoolExhaustionV1::Active(active) => active,
            TxPoolExhaustionV1::Claimed(claim) => {
                let depletion = TxSessionDepletionV1 {
                    state: self.state,
                    claim: std::mem::ManuallyDrop::new(Some(claim)),
                    exhaustion: std::mem::ManuallyDrop::new(Some(exhaustion)),
                    handshake_timeout: self.handshake_timeout,
                };
                self.transition
                    .cancel_unpublished()
                    .map_err(FlowMutationError::Authority)?;
                return Ok(TxSessionRolloverExecutionV1::Depleted(depletion));
            }
            TxPoolExhaustionV1::OwnedByAnotherPacket => {
                self.transition
                    .cancel_unpublished()
                    .map_err(FlowMutationError::Authority)?;
                return Ok(TxSessionRolloverExecutionV1::DepletionOwnedByAnotherPacket);
            }
            TxPoolExhaustionV1::Superseded => {
                self.transition
                    .cancel_unpublished()
                    .map_err(FlowMutationError::Authority)?;
                return Ok(TxSessionRolloverExecutionV1::Superseded);
            }
        };
        let receive = if self.reflect_receive_session {
            self.state
                .use_reflected_upstream_session_for_debug_under(&self.transition)
                .map_err(FlowMutationError::Authority)?;
            active
        } else {
            active
                .response_session_id()
                .ok_or(FlowMutationError::Operation(ReplyIdHandshakeInvariantError))?
        };
        let receive_admission = self.state.upstream_session_admission(Instant::now());
        if exhaustion
            .activate_next_and_retire(&self.transition, active, receive, receive_admission)
            .is_err()
        {
            self.transition.abandon_fatally();
            fatal_invariant_or_shutdown_static(
                "transmit rollover selected a session without an installed sequence resource",
            );
        }
        self.transition
            .cancel_unpublished()
            .map_err(FlowMutationError::Authority)?;
        Ok(TxSessionRolloverExecutionV1::Activated)
    }
}

impl FlowRuntimeStateV1 {
    #[cfg(test)]
    pub(crate) fn begin_tx_session_rollover<'state, 'sequence, 'cache>(
        &'state self,
        transition: ClientFlowTransactionV1<'state>,
        exhaustion: TxSequenceExhaustionV1<'sequence, 'cache>,
        cfg: &RuntimeConfig,
    ) -> TxSessionRolloverV1<'state, 'sequence, 'cache> {
        TxSessionRolloverV1::new(self, transition, exhaustion, cfg)
    }
}
