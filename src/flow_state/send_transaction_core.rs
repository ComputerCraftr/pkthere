//! Private causal boundary shared by synchronized packet and handshake finality.
#[path = "send_transaction_core/handshake_core.rs"]
pub(crate) mod handshake_core;
#[path = "send_transaction_core/handshake_payload.rs"]
pub(crate) mod handshake_payload;
#[path = "send_transaction_core/recovery_send.rs"]
pub(crate) mod recovery_send;
#[path = "send_transaction_core/sync_payload.rs"]
pub(crate) mod sync_payload;

#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::{handshake_emergency_failure_code, latch_emergency_failure_code};
pub(crate) use crate::flow_state::RecoveryPayloadRetentionV1;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::OutboundDataSendIdentityV1;
#[cfg(test)]
use crate::net::payload::ControlPacketProxyV1;
use crate::net::session::{HandledSendOutcome, PacketSendFinalityV1};
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::PayloadSendFailureV1;
use crate::worker_support::PayloadSendResult;
use handshake_core::BoundReplyIdPayloadSendLeaseV1;
use std::mem::ManuallyDrop;
use std::time::Instant;
use sync_payload::WorkerSyncSendTaskV1;

/// The actual backend result and the exact packet task cannot be separated.
#[must_use = "completed sync send must terminalize its worker-local owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct CompletedWorkerSyncSendV1 {
    task: WorkerSyncSendTaskV1,
    result: PayloadSendResult,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ReplyPayloadSendCompletionV1 {
    terminal: ReplyPayloadSendTerminalV1,
}

enum ReplyPayloadSendTerminalV1 {
    Submitted,
    TransferredToRecovery,
    NotSubmitted,
}

#[must_use = "task-bound reply payload terminal evidence must reach control ownership"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct CompletedReplyPayloadSendV1 {
    task: ReplyPayloadSendTaskV1,
    completion: ReplyPayloadSendCompletionV1,
    recovery: Option<RecoveryPayloadRetentionV1>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReplyPayloadSendTaskV1 {
    lease: ManuallyDrop<Option<BoundReplyIdPayloadSendLeaseV1>>,
    terminal: bool,
}

impl Drop for ReplyPayloadSendTaskV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-runtime-handshake-reply-payload-replypayloadsendtask-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(6));
        }
    }
}

#[cfg(test)]
impl ReplyPayloadSendTaskV1 {
    pub(crate) fn payload(&self) -> &ControlPacketProxyV1 {
        self.lease
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "reply payload send attempt lost its owned lease",
                )
            })
            .payload()
    }

    pub(crate) fn payload_len(&self) -> usize {
        self.payload().payload_len()
    }
}

/// Ownership-bearing stable-send ordering shared by production and Loom.
///
/// The type sequence makes flow authority precede socket authority and socket
/// authority precede direction-local protocol authority. `perform` retains all
/// three until the nonblocking syscall and its protocol disposition complete.
#[must_use]
pub(crate) struct StableSendV1<Flow> {
    flow: Flow,
    _order: std::marker::PhantomData<fn() -> Flow>,
}

#[must_use]
pub(crate) struct StableSocketPhaseV1<Flow, Socket> {
    socket: Socket,
    flow: Flow,
}

#[must_use]
pub(crate) struct StableProtocolPhaseV1<Flow, Socket, Protocol> {
    protocol: Protocol,
    socket: Socket,
    flow: Flow,
}

#[must_use = "the bound stable-send execution must consume flow, socket, and protocol together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundStableSendExecutionV1<Transaction, Flow, Socket, Protocol> {
    transaction: ManuallyDrop<Option<Transaction>>,
    flow: ManuallyDrop<Option<Flow>>,
    socket: ManuallyDrop<Option<Socket>>,
    protocol: ManuallyDrop<Option<Protocol>>,
}

impl<Transaction, Flow, Socket, Protocol> Drop
    for BoundStableSendExecutionV1<Transaction, Flow, Socket, Protocol>
{
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-context-bound-stable-send-execution-drop|drop"]
    fn drop(&mut self) {
        if self.transaction.is_some()
            || self.flow.is_some()
            || self.socket.is_some()
            || self.protocol.is_some()
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(47));
        }
    }
}

trait StableSendOperation {}

pub(crate) trait StableFlowTerminalV1 {
    fn finish(self);
}

pub(crate) trait StableSocketTerminalV1 {
    fn finish(self);
}

trait ClosedStableSendTransactionV1<Flow, Socket, Protocol>: StableSendOperation {
    type Output;

    fn execute_bound(
        bound: BoundStableSendExecutionV1<Self, Flow, Socket, Protocol>,
    ) -> Self::Output
    where
        Self: Sized;
}

/// A protocol reservation that may be executed only after flow and socket
/// authority have been acquired by [`StableSendV1`].
///
/// Implementations own the protocol-specific send_capability validation and mutation.
/// Callers can construct a request before entering the authority chain, but
/// cannot execute it directly or obtain its reserved value out of order.
pub(crate) trait StableProtocolReservationV1 {
    type Protocol;
    type Error;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error>;
}

impl<Flow> StableSendV1<Flow> {
    pub(crate) const fn new(flow: Flow) -> Self {
        Self {
            flow,
            _order: std::marker::PhantomData,
        }
    }

    #[doc = "pkthere-authority-operation|socket-authority-bound"]
    pub(crate) fn acquire_socket<Socket>(
        self,
        socket: Socket,
    ) -> StableSocketPhaseV1<Flow, Socket> {
        StableSocketPhaseV1 {
            socket,
            flow: self.flow,
        }
    }
}

impl<Flow, Socket> StableSocketPhaseV1<Flow, Socket> {
    #[doc = "pkthere-authority-operation|protocol-authority-reserved"]
    pub(crate) fn reserve_protocol<Reservation>(
        self,
        reservation: Reservation,
    ) -> Result<StableProtocolPhaseV1<Flow, Socket, Reservation::Protocol>, Reservation::Error>
    where
        Reservation: StableProtocolReservationV1,
        Flow: StableFlowTerminalV1,
        Socket: StableSocketTerminalV1,
    {
        match reservation.acquire_protocol() {
            Ok(protocol) => Ok(StableProtocolPhaseV1 {
                protocol,
                socket: self.socket,
                flow: self.flow,
            }),
            Err(error) => {
                self.socket.finish();
                self.flow.finish();
                Err(error)
            }
        }
    }
}

impl<Flow, Socket, Protocol> StableProtocolPhaseV1<Flow, Socket, Protocol> {
    pub(crate) const fn protocol(&self) -> &Protocol {
        &self.protocol
    }

    #[doc = "pkthere-authority-operation|bounded-send-terminal"]
    fn perform<Transaction>(self, transaction: Transaction) -> Transaction::Output
    where
        Transaction: ClosedStableSendTransactionV1<Flow, Socket, Protocol>,
        Flow: StableFlowTerminalV1,
    {
        Transaction::execute_bound(BoundStableSendExecutionV1 {
            transaction: ManuallyDrop::new(Some(transaction)),
            flow: ManuallyDrop::new(Some(self.flow)),
            socket: ManuallyDrop::new(Some(self.socket)),
            protocol: ManuallyDrop::new(Some(self.protocol)),
        })
    }
}

#[path = "send_transaction_core/control_send.rs"]
pub(crate) mod control_send;
#[path = "send_transaction_core/listener_send.rs"]
pub(crate) mod listener_send;
#[path = "send_transaction_core/ordinary_backend.rs"]
pub(crate) mod ordinary_backend;
#[path = "send_transaction_core/stable_send.rs"]
pub(crate) mod stable_send;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "send_transaction_core/stable_send_loom.rs"]
pub(crate) mod stable_send_loom;
#[must_use = "backend failure evidence must be consumed by packet or sync finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[derive(Debug)]
pub(crate) struct PayloadBackendFailureV1 {
    failure: PayloadSendFailureV1,
}

impl PayloadBackendFailureV1 {
    pub(crate) fn into_failure(self) -> PayloadSendFailureV1 {
        self.failure
    }
}

/// Ordinary send result can only be minted by the bound stable-send backend.
#[must_use]
pub(crate) struct OrdinaryPayloadSendResultV1 {
    outcome: HandledSendOutcome,
    attempted_at: Instant,
    completed_at: Instant,
    recovery: Option<RecoveryPayloadRetentionV1>,
    deferred_control: Option<CompletedDeferredPeerControlV1>,
    send_identity: Option<OutboundDataSendIdentityV1>,
}
impl OrdinaryPayloadSendResultV1 {
    pub(crate) const fn outcome(&self) -> HandledSendOutcome {
        self.outcome
    }
    pub(crate) const fn attempted_at(&self) -> Instant {
        self.attempted_at
    }
    pub(crate) const fn completed_at(&self) -> Instant {
        self.completed_at
    }
    pub(crate) fn into_dispatch_continuations(
        self,
    ) -> (
        Option<RecoveryPayloadRetentionV1>,
        Option<CompletedDeferredPeerControlV1>,
    ) {
        (self.recovery, self.deferred_control)
    }
    pub(crate) const fn send_identity(&self) -> Option<OutboundDataSendIdentityV1> {
        self.send_identity
    }
    pub(crate) const fn has_recovery(&self) -> bool {
        self.recovery.is_some()
    }
    pub(crate) fn take_recovery(&mut self) -> Option<RecoveryPayloadRetentionV1> {
        self.recovery.take()
    }
}
#[must_use]
pub(crate) struct OrdinaryPayloadBackendTerminalV1 {
    result: OrdinaryPayloadSendResultV1,
    finality: PacketSendFinalityV1,
}
impl OrdinaryPayloadBackendTerminalV1 {
    pub(crate) fn into_parts(self) -> (PayloadSendResult, PacketSendFinalityV1) {
        (PayloadSendResult::Ordinary(self.result), self.finality)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl
    BoundStableSendExecutionV1<
        std::sync::Arc<()>,
        std::sync::Arc<()>,
        std::sync::Arc<()>,
        std::sync::Arc<()>,
    >
{
    pub(crate) fn retained_only_for_allocation_test(probe: &std::sync::Arc<()>) -> Self {
        Self {
            transaction: ManuallyDrop::new(Some(probe.clone())),
            flow: ManuallyDrop::new(Some(probe.clone())),
            socket: ManuallyDrop::new(Some(probe.clone())),
            protocol: ManuallyDrop::new(Some(probe.clone())),
        }
    }
}
