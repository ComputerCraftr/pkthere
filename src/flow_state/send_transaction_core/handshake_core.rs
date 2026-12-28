#[cfg(all(test, not(loom)))]
#[path = "handshake_core/allocation_tests.rs"]
mod allocation_tests;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "handshake_core/loom_tests.rs"]
mod loom_tests;
#[path = "handshake_core/transactions.rs"]
mod transactions;
pub(in crate::net::flow_state) use transactions::{
    BoundReplyIdPayloadSendLeaseV1, lease_due_handshake_payload, rollback_handshake,
};

#[cfg(not(test))]
use crate::authority::handshake_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::HandshakeAsyncCauseOwnerV1;
use crate::flow_state::HandshakeAsyncCauseOwnerV1::Reset;
use crate::flow_state::HandshakeAsyncCauseOwnerV1::Timeout;
use crate::flow_state::ReplyIdHandshakeTransitionError;
use crate::flow_state::ReplyIdHandshakeTransitionError::InvalidPhase;
use crate::flow_state::session_lifecycles::ControlSendV1;
use crate::flow_state::take_retained_owner_v1;
use crate::runtime_support::HandshakeShutdownEvidenceV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::ReplyPayloadSendCompletionV1;
use std::mem::ManuallyDrop;

#[cfg(test)]
std::thread_local! {
    static HANDSHAKE_RESOLUTION_ABANDONMENTS_V1: std::cell::Cell<[u64; 2]> = const {
        std::cell::Cell::new([0, 0])
    };
}

fn record_handshake_resolution_abandonment_v1(kind: usize) {
    #[cfg(not(test))]
    latch_emergency_failure_code(handshake_emergency_failure_code(match kind {
        0 => 10,
        _ => 11,
    }));
    #[cfg(test)]
    HANDSHAKE_RESOLUTION_ABANDONMENTS_V1.with(|counts| {
        let mut next = counts.get();
        next[kind] = next[kind].saturating_add(1);
        counts.set(next);
    });
}

#[cfg(test)]
pub(super) fn reset_handshake_resolution_abandonments_v1() {
    HANDSHAKE_RESOLUTION_ABANDONMENTS_V1.with(|counts| counts.set([0, 0]));
}

#[cfg(test)]
pub(super) fn handshake_resolution_abandonments_v1() -> [u64; 2] {
    HANDSHAKE_RESOLUTION_ABANDONMENTS_V1.with(std::cell::Cell::get)
}

pub(super) fn retained_ref<'a, T>(
    slot: &'a ManuallyDrop<Option<T>>,
    message: &'static str,
) -> &'a T {
    slot.as_ref()
        .unwrap_or_else(|| fatal_invariant_or_shutdown_static(message))
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a committing handshake must publish or roll back"]
pub(in crate::net::flow_state) struct CommittingHandshakeV1<Payload> {
    pub(super) identity: u64,
    payload: ManuallyDrop<Option<Payload>>,
    absolute_deadline: std::time::Instant,
    terminal: bool,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "manager-published ownership must be handed to the worker"]
pub(in crate::net::flow_state) struct ManagerPublishedHandshakeV1<Payload> {
    identity: u64,
    payload: ManuallyDrop<Option<Payload>>,
    absolute_deadline: std::time::Instant,
    terminal: bool,
}

#[cfg(test)]
pub(super) const fn manager_identity_for_test<Payload>(
    owner: &ManagerPublishedHandshakeV1<Payload>,
) -> u64 {
    owner.identity
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "retryable handshake ownership must send or terminate"]
pub(in crate::net::flow_state) struct RetryableHandshakeV1<Payload> {
    identity: u64,
    payload: ManuallyDrop<Option<Payload>>,
    absolute_deadline: std::time::Instant,
    evaluated_at: std::time::Instant,
    terminal: bool,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a shutdown-bound committing handshake must terminalize"]
pub(in crate::net::flow_state) struct ShutdownCommittingHandshakeV1<Payload> {
    owner: CommittingHandshakeV1<Payload>,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "a cause-bound retryable handshake must terminalize"]
pub(in crate::net::flow_state) struct TerminalRetryableHandshakeV1<Payload> {
    owner: RetryableHandshakeV1<Payload>,
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "sending handshake ownership must consume its exact send lease"]
pub(crate) struct SendingHandshakeV1<Payload> {
    identity: u64,
    payload: ManuallyDrop<Option<Payload>>,
    absolute_deadline: std::time::Instant,
    evaluated_at: std::time::Instant,
    terminal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::net::flow_state) struct HandshakeIdentityMismatch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum HandshakeTerminalCauseV1 {
    Timeout,
    Reset,
}

enum HandshakeRollbackClockResolutionV1 {
    Retryable { evaluated_at: std::time::Instant },
    Expired,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct HandshakeRetryPreparationV1<Payload> {
    owner: ManuallyDrop<Option<RetryableHandshakeV1<Payload>>>,
    control: ManuallyDrop<Option<ControlSendV1>>,
    terminal: bool,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::flow_state) struct PreparedHandshakeRetryV1<Payload> {
    payload: ManuallyDrop<Option<Payload>>,
    control: ManuallyDrop<Option<ControlSendV1>>,
    terminal: bool,
}

#[must_use = "handshake retry preparation resolution must be consumed"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum HandshakeRetryPreparationResolutionV1<Payload> {
    Prepared(PreparedHandshakeRetryV1<Payload>),
    Failed(HandshakeRetryPreparationV1<Payload>),
}

impl<Payload> HandshakeRetryPreparationV1<Payload> {
    fn prepare(mut self) -> HandshakeRetryPreparationResolutionV1<Payload> {
        let owner = retained_ref(&self.owner, "handshake retry lost its exact owner");
        let evaluated_at = owner.evaluated_at;
        let absolute_deadline = owner.absolute_deadline;
        if self
            .control
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("handshake retry lost control storage")
            })
            .reset_for_new_transaction(evaluated_at, absolute_deadline)
            .is_err()
        {
            return HandshakeRetryPreparationResolutionV1::Failed(self);
        }
        self.terminal = true;
        // SAFETY: both fields are extracted exactly once after disarming this
        // outer transaction; each extracted owner is then explicitly consumed.
        let owner = take_retained_owner_v1(&mut self.owner, "handshake retry lost its exact owner");
        let control =
            take_retained_owner_v1(&mut self.control, "handshake retry lost control storage");
        HandshakeRetryPreparationResolutionV1::Prepared(PreparedHandshakeRetryV1 {
            payload: ManuallyDrop::new(Some(owner.into_payload())),
            control: ManuallyDrop::new(Some(control)),
            terminal: false,
        })
    }
}

impl<Payload> HandshakeRetryPreparationResolutionV1<Payload> {
    fn terminalize_failed_retained(self) -> ReplyIdHandshakeTransitionError {
        let Self::Failed(mut owner) = self else {
            fatal_invariant_or_shutdown_static(
                "successful handshake retry preparation was terminalized as failure",
            );
        };
        owner.terminal = true;
        InvalidPhase
    }
}

impl<Payload> PreparedHandshakeRetryV1<Payload> {
    fn into_pending_parts(mut self) -> (Payload, ControlSendV1) {
        self.terminal = true;
        (
            take_retained_owner_v1(&mut self.payload, "prepared handshake retry lost payload"),
            take_retained_owner_v1(
                &mut self.control,
                "prepared handshake retry lost control storage",
            ),
        )
    }
}

impl HandshakeRollbackClockResolutionV1 {
    fn sample(deadline: std::time::Instant) -> Self {
        let evaluated_at = std::time::Instant::now();
        if evaluated_at >= deadline {
            Self::Expired
        } else {
            Self::Retryable { evaluated_at }
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum HandshakeRollbackResolutionV1<Payload> {
    Retryable(ManuallyDrop<Option<RetryableHandshakeV1<Payload>>>),
    Terminal(ManuallyDrop<Option<TerminalizedHandshakeV1<Payload>>>),
    Consumed,
}

#[must_use = "consumed handshake rollback must publish terminal or retry ownership"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum ConsumedHandshakeRollbackResolutionV1<Payload> {
    Retryable(RetryableHandshakeV1<Payload>),
    Terminal(TerminalizedHandshakeV1<Payload>),
}

impl<Payload> HandshakeRollbackResolutionV1<Payload> {
    fn consume(mut self) -> ConsumedHandshakeRollbackResolutionV1<Payload> {
        let consumed = match &mut self {
            Self::Terminal(owner) => ConsumedHandshakeRollbackResolutionV1::Terminal(
                take_retained_owner_v1(owner, "terminal rollback lost owner"),
            ),
            Self::Retryable(owner) => ConsumedHandshakeRollbackResolutionV1::Retryable(
                take_retained_owner_v1(owner, "retryable rollback lost owner"),
            ),
            Self::Consumed => fatal_invariant_or_shutdown_static(
                "handshake rollback resolution was consumed twice",
            ),
        };
        self = Self::Consumed;
        consumed
    }
}

impl<Payload> Drop for HandshakeRollbackResolutionV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-handshakerollbackresolution-drop|drop"]
    fn drop(&mut self) {
        if match self {
            Self::Retryable(owner) => owner.is_some(),
            Self::Terminal(owner) => owner.is_some(),
            Self::Consumed => false,
        } {
            record_handshake_resolution_abandonment_v1(0);
        }
    }
}

/// Payload custody after the rollback core has consumed the exact terminal
/// cause.  Callers may route this result, but cannot choose or replace its
/// disposition before extracting the already-terminalized payload.
#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(in crate::net::flow_state) struct TerminalizedHandshakeV1<Payload> {
    payload: ManuallyDrop<Option<Payload>>,
    cause: HandshakeTerminalCauseV1,
    terminal: bool,
}

impl<Payload> TerminalizedHandshakeV1<Payload> {
    fn into_parts(mut self) -> (Payload, HandshakeTerminalCauseV1) {
        self.terminal = true;
        (
            take_retained_owner_v1(&mut self.payload, "terminal handshake lost payload"),
            self.cause,
        )
    }
}

#[derive(Debug)]
#[must_use = "handshake activation evidence must be consumed by its published owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct HandshakeActivationLeaseV1 {
    identity: u64,
    terminal: bool,
}

impl HandshakeActivationLeaseV1 {
    pub(in crate::net::flow_state) fn abandon_fatally(mut self) {
        self.terminal = true;
    }
}

impl Drop for HandshakeActivationLeaseV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-handshakeactivationlease-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(1));
        }
    }
}

impl<Payload> SendingHandshakeV1<Payload> {
    pub(in crate::net::flow_state) const fn identity(&self) -> u64 {
        self.identity
    }
    pub(in crate::net::flow_state) fn payload(&self) -> &Payload {
        self.payload.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("handshake payload lease lost its owned payload")
        })
    }
    fn resolve(
        mut self,
        completion: ReplyPayloadSendCompletionV1,
    ) -> HandshakeSendResolutionV1<Payload> {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "handshake send transaction resolved without its owned payload",
            )
        });
        self.terminal = true;
        if !matches!(
            completion.terminal,
            super::ReplyPayloadSendTerminalV1::NotSubmitted
        ) {
            HandshakeSendResolutionV1::Terminal(ManuallyDrop::new(Some(TerminalHandshakeSendV1 {
                payload: ManuallyDrop::new(Some(payload)),
                terminal: false,
            })))
        } else {
            HandshakeSendResolutionV1::Retryable(ManuallyDrop::new(Some(RetryableHandshakeV1 {
                identity: self.identity,
                payload: ManuallyDrop::new(Some(payload)),
                absolute_deadline: self.absolute_deadline,
                evaluated_at: self.evaluated_at,
                terminal: false,
            })))
        }
    }
}

#[must_use = "handshake send resolution must publish terminal or retry ownership"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
enum HandshakeSendResolutionV1<Payload> {
    Terminal(ManuallyDrop<Option<TerminalHandshakeSendV1<Payload>>>),
    Retryable(ManuallyDrop<Option<RetryableHandshakeV1<Payload>>>),
    Consumed,
}

/// Exact send outcome produced by consuming `HandshakeSendResolutionV1`.
/// The caller can route the owned typestate but cannot choose or manufacture
/// its terminal disposition.
#[must_use = "consumed handshake send ownership must publish terminal or retry ownership"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
enum ConsumedHandshakeSendResolutionV1<Payload> {
    Terminal(TerminalHandshakeSendV1<Payload>),
    Retryable(RetryableHandshakeV1<Payload>),
}

impl<Payload> HandshakeSendResolutionV1<Payload> {
    fn consume(mut self) -> ConsumedHandshakeSendResolutionV1<Payload> {
        let consumed = match &mut self {
            Self::Terminal(owner) => ConsumedHandshakeSendResolutionV1::Terminal(
                take_retained_owner_v1(owner, "terminal send lost payload owner"),
            ),
            Self::Retryable(owner) => ConsumedHandshakeSendResolutionV1::Retryable(
                take_retained_owner_v1(owner, "retryable send lost payload owner"),
            ),
            Self::Consumed => {
                fatal_invariant_or_shutdown_static("handshake send resolution was consumed twice")
            }
        };
        self = Self::Consumed;
        consumed
    }
}

impl<Payload> Drop for HandshakeSendResolutionV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-handshakesendresolution-drop|drop"]
    fn drop(&mut self) {
        if match self {
            Self::Terminal(owner) => owner.is_some(),
            Self::Retryable(owner) => owner.is_some(),
            Self::Consumed => false,
        } {
            record_handshake_resolution_abandonment_v1(1);
        }
    }
}

#[must_use = "terminal handshake payload custody must be consumed"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(in crate::net::flow_state) struct TerminalHandshakeSendV1<Payload> {
    payload: ManuallyDrop<Option<Payload>>,
    terminal: bool,
}

impl<Payload> TerminalHandshakeSendV1<Payload> {
    fn into_payload(mut self) -> Payload {
        self.terminal = true;
        take_retained_owner_v1(&mut self.payload, "terminal send lost payload")
    }
}

impl<Payload> Drop for SendingHandshakeV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-sendinghandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(2));
        }
    }
}

impl<Payload> Drop for CommittingHandshakeV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-committinghandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(3));
        }
    }
}

impl<Payload> Drop for ManagerPublishedHandshakeV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-managerpublishedhandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(4));
        }
    }
}

impl<Payload> Drop for RetryableHandshakeV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-retryablehandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(5));
        }
    }
}

impl<Payload> Drop for HandshakeRetryPreparationV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-handshakeretrypreparation-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(6));
        }
    }
}

impl<Payload> Drop for PreparedHandshakeRetryV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-preparedhandshakeretry-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(7));
        }
    }
}

impl<Payload> Drop for TerminalizedHandshakeV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-terminalizedhandshake-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(8));
        }
    }
}

impl<Payload> Drop for TerminalHandshakeSendV1<Payload> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-handshake-commit-core-terminalhandshakesend-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

impl<Payload> std::ops::Deref for SendingHandshakeV1<Payload> {
    type Target = Payload;
    fn deref(&self) -> &Self::Target {
        self.payload()
    }
}

impl<Payload> CommittingHandshakeV1<Payload> {
    pub(in crate::net::flow_state) const fn new(
        identity: u64,
        payload: Payload,
        absolute_deadline: std::time::Instant,
    ) -> Self {
        Self {
            identity,
            payload: ManuallyDrop::new(Some(payload)),
            absolute_deadline,
            terminal: false,
        }
    }
    pub(in crate::net::flow_state) const fn identity(&self) -> u64 {
        self.identity
    }
    pub(in crate::net::flow_state) fn payload(&self) -> &Payload {
        retained_ref(&self.payload, "committing handshake lost payload")
    }
    pub(in crate::net::flow_state) fn manager_published(
        mut self,
    ) -> (
        ManagerPublishedHandshakeV1<Payload>,
        HandshakeActivationLeaseV1,
    ) {
        let identity = self.identity;
        self.terminal = true;
        let payload =
            take_retained_owner_v1(&mut self.payload, "committing handshake lost payload");
        (
            ManagerPublishedHandshakeV1 {
                identity,
                payload: ManuallyDrop::new(Some(payload)),
                absolute_deadline: self.absolute_deadline,
                terminal: false,
            },
            HandshakeActivationLeaseV1 {
                identity,
                terminal: false,
            },
        )
    }
    fn resolve_rollback(mut self) -> HandshakeRollbackResolutionV1<Payload> {
        let resolution = HandshakeRollbackClockResolutionV1::sample(self.absolute_deadline);
        self.terminal = true;
        let payload = take_retained_owner_v1(&mut self.payload, "rollback handshake lost payload");
        match resolution {
            HandshakeRollbackClockResolutionV1::Expired => HandshakeRollbackResolutionV1::Terminal(
                ManuallyDrop::new(Some(TerminalizedHandshakeV1 {
                    payload: ManuallyDrop::new(Some(payload)),
                    cause: HandshakeTerminalCauseV1::Timeout,
                    terminal: false,
                })),
            ),
            HandshakeRollbackClockResolutionV1::Retryable { evaluated_at } => {
                HandshakeRollbackResolutionV1::Retryable(ManuallyDrop::new(Some(
                    RetryableHandshakeV1 {
                        identity: self.identity,
                        payload: ManuallyDrop::new(Some(payload)),
                        absolute_deadline: self.absolute_deadline,
                        evaluated_at,
                        terminal: false,
                    },
                )))
            }
        }
    }

    fn resolve_cancellation(
        mut self,
        cancellation: HandshakeAsyncCauseOwnerV1,
    ) -> HandshakeRollbackResolutionV1<Payload> {
        let cause = match cancellation {
            Timeout => HandshakeTerminalCauseV1::Timeout,
            Reset => HandshakeTerminalCauseV1::Reset,
        };
        self.terminal = true;
        let payload = take_retained_owner_v1(&mut self.payload, "cancelled handshake lost payload");
        HandshakeRollbackResolutionV1::Terminal(ManuallyDrop::new(Some(TerminalizedHandshakeV1 {
            payload: ManuallyDrop::new(Some(payload)),
            cause,
            terminal: false,
        })))
    }

    fn terminalize(mut self) -> Payload {
        self.terminal = true;
        take_retained_owner_v1(&mut self.payload, "terminal handshake lost payload")
    }

    pub(in crate::net::flow_state) fn bind_shutdown(
        self,
        evidence: HandshakeShutdownEvidenceV1,
    ) -> ShutdownCommittingHandshakeV1<Payload> {
        evidence.consume();
        ShutdownCommittingHandshakeV1 { owner: self }
    }

    /// Exact weakened control: production never permits duplication of the
    /// committing owner. Loom removes only that fact to demonstrate duplicate
    /// rollback finality.
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_duplicate_owner_for_test(&self) -> Self
    where
        Payload: Clone,
    {
        Self {
            identity: self.identity,
            payload: ManuallyDrop::new(Some(self.payload().clone())),
            absolute_deadline: self.absolute_deadline,
            terminal: false,
        }
    }
}

impl<Payload> ManagerPublishedHandshakeV1<Payload> {
    pub(in crate::net::flow_state) fn payload(&self) -> &Payload {
        retained_ref(&self.payload, "published handshake lost payload")
    }
    pub(in crate::net::flow_state) fn defer_to_worker(
        mut self,
        mut activation: HandshakeActivationLeaseV1,
    ) -> Result<RetryableHandshakeV1<Payload>, HandshakeIdentityMismatch> {
        if self.identity != activation.identity {
            return Err(HandshakeIdentityMismatch);
        }
        activation.terminal = true;
        self.terminal = true;
        let payload = take_retained_owner_v1(&mut self.payload, "published handshake lost payload");
        Ok(RetryableHandshakeV1 {
            identity: self.identity,
            payload: ManuallyDrop::new(Some(payload)),
            absolute_deadline: self.absolute_deadline,
            evaluated_at: std::time::Instant::now(),
            terminal: false,
        })
    }
}

impl<Payload> RetryableHandshakeV1<Payload> {
    pub(crate) fn payload(&self) -> &Payload {
        retained_ref(&self.payload, "retryable handshake lost payload")
    }
    fn into_payload(mut self) -> Payload {
        self.terminal = true;
        take_retained_owner_v1(&mut self.payload, "retryable handshake lost payload")
    }

    pub(in crate::net::flow_state) fn begin_send(mut self) -> SendingHandshakeV1<Payload> {
        self.terminal = true;
        let payload = take_retained_owner_v1(&mut self.payload, "sending handshake lost payload");
        SendingHandshakeV1 {
            identity: self.identity,
            payload: ManuallyDrop::new(Some(payload)),
            absolute_deadline: self.absolute_deadline,
            evaluated_at: self.evaluated_at,
            terminal: false,
        }
    }
    fn bind_control(self, control: ControlSendV1) -> HandshakeRetryPreparationV1<Payload> {
        HandshakeRetryPreparationV1 {
            owner: ManuallyDrop::new(Some(self)),
            control: ManuallyDrop::new(Some(control)),
            terminal: false,
        }
    }
    fn terminalize(self) -> Payload {
        self.into_payload()
    }

    pub(in crate::net::flow_state) fn bind_terminal_cause(
        self,
        cancellation: HandshakeAsyncCauseOwnerV1,
    ) -> TerminalRetryableHandshakeV1<Payload> {
        match cancellation {
            Timeout | Reset => {}
        }
        TerminalRetryableHandshakeV1 { owner: self }
    }

    pub(in crate::net::flow_state) fn terminalize_expired(
        self,
    ) -> Result<Payload, HandshakeIdentityMismatch> {
        if std::time::Instant::now() < self.absolute_deadline {
            return Err(HandshakeIdentityMismatch);
        }
        Ok(self.terminalize())
    }

    pub(in crate::net::flow_state) fn bind_shutdown(
        self,
        evidence: HandshakeShutdownEvidenceV1,
    ) -> TerminalRetryableHandshakeV1<Payload> {
        evidence.consume();
        TerminalRetryableHandshakeV1 { owner: self }
    }
}

impl<Payload> ShutdownCommittingHandshakeV1<Payload> {
    pub(in crate::net::flow_state) fn terminalize(self) -> Payload {
        self.owner.terminalize()
    }
}

impl<Payload> TerminalRetryableHandshakeV1<Payload> {
    pub(in crate::net::flow_state) fn terminalize(self) -> Payload {
        self.owner.terminalize()
    }
}
