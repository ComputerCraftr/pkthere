//! Exact ACK identity and physical activation preparation share one privacy
//! domain. The matched request is minted by the actual observation below,
//! never by a public constructor accepting a session scalar and another token.
use crate::app_runtime::SequenceControlWorkspaceDimensionV1;
use crate::control_plane::{
    BoundTxPoolMaintenanceExecutionV1, BoundTxPoolMaintenanceInstallationV1,
    TxPoolMaintenanceInstallationOutcomeV1,
};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::weakened_cancel_without_snapshot_for_loom;
use crate::flow_state::{PreparedControlSessionInstallationV1, TxPoolMaintenanceOutcomeV1};
#[cfg(all(test, loom))]
use crate::net::framing_shim::SessionId;
use crate::net::icmp_sequence::ReserveControlSendPreparationV1::{
    CompletionWindowPending, Installed,
};
use crate::net::icmp_sequence::{
    IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1, SequenceResetDirectionV1,
    WorkerIcmpSequenceSharedV1, worker_capability_from_directional_owners,
};
use crate::net::payload::IcmpPayloadMeta;
use crate::net::sock_mgr::{SequencePairResetPublicationV1, SocketManager};
use std::sync::atomic::Ordering;

use super::{
    PendingReadySessionAckV1, PreparedTxSessionActivationV1, StagedMatchedTxPublicationV1,
    TxHandshakeAckPublicationV1, UpstreamHandshakeCommitRequestV1, WorkerSequenceCapabilitySetV1,
};
#[cfg(not(test))]
use crate::authority::{handshake_emergency_failure_code, latch_emergency_failure_code};
use crate::cli::RuntimeConfig;
use crate::deferred_observability::{
    DiagnosticLevelV1::Error,
    DiagnosticReasonV1::{FlowTransition, ProtocolState},
    publish_worker_reason,
};
use crate::flow_state::ReplyIdHandshakeCommitTokenV1;
use crate::flow_state::{
    ClientFlowTransactionV1, FlowRuntimeStateV1, PostManagerHandshakeV1,
    PreparedBufferedTxRolloverRequestV1, TxBufferedRolloverCompletionV1,
};
use crate::flow_state::{
    FlowMutationError::{Authority, Operation},
    ReplyIdHandshakeTransitionError::{InvalidPhase, StaleToken},
};
use crate::net::icmp_sequence::{
    IcmpSequenceRxArenaOwnerV1, IcmpSequenceTxArenaOwnerV1, IcmpSequenceTxLifecycleV1,
    WorkerIcmpSequenceCapabilityV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::{RuntimeFailure, lock_authority_or_shutdown};
use std::mem::ManuallyDrop;
use std::sync::Arc;

#[path = "../../flow_state/session_authority/handshake_ack.rs"]
mod handshake_ack;

#[cfg(all(test, not(loom), not(miri)))]
#[path = "session_installation_tests.rs"]
mod tests;

impl UpstreamHandshakeCommitRequestV1 {
    fn into_token(mut self) -> ReplyIdHandshakeCommitTokenV1 {
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("handshake transition lost its commit token")
        });
        self.armed = false;
        token
    }

    fn prepare_sequence<'arena, 'flow>(
        self,
        state: &'flow FlowRuntimeStateV1,
        flow_anchor: Option<Arc<FlowRuntimeStateV1>>,
        lifecycle: &mut IcmpSequenceTxLifecycleV1,
        tx: &'arena IcmpSequenceTxArenaOwnerV1,
        rx: &'arena IcmpSequenceRxArenaOwnerV1,
    ) -> Result<PreparedMatchedTxActivationV1<'arena, 'flow>, RuntimeFailure> {
        if self.flow_owner != state.ownership_id()
            || tx.tx.flow_owner != self.flow_owner
            || rx.rx.flow_owner != self.flow_owner
        {
            return Err(RuntimeFailure::fatal_static(
                "matched activation directional owner mismatch",
            ));
        }
        let pool =
            lock_authority_or_shutdown(&state.session_pool_tx, "matched activation preparation");
        let current = pool.control.upstream_pending_key == Some(self.session_key)
            && self
                .token
                .as_ref()
                .is_some_and(|token| token.instance == self.session_key.session_id().get());
        pool.terminal_release();
        if !current {
            return Err(RuntimeFailure::fatal_static(
                "matched activation full key changed before preparation",
            ));
        }
        let prepared = lifecycle
            .prepare_tx_session_activation_inner(tx, rx, self.session_key.session_id())
            .map_err(|_| {
                RuntimeFailure::fatal_static("matched activation physical preparation failed")
            })?;
        Ok(PreparedMatchedTxActivationV1 {
            request: self,
            prepared,
            state,
            flow_anchor: flow_anchor.map(ManuallyDrop::new),
            flow_index: None,
            workers: None,
        })
    }

    pub(crate) fn rollback(self, state: &FlowRuntimeStateV1) -> Result<(), RuntimeFailure> {
        if self.flow_owner != state.ownership_id() {
            fatal_invariant_or_shutdown_static("matched handshake rollback targeted another flow");
        }
        state
            .own_upstream_reply_id_handshake_commit(self.into_token())
            .rollback()
            .map(|outcome| outcome.dispose_control_plane())
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "control-plane handshake cancellation failed: {error:?}"
                ))
            })
    }

    #[cfg(test)]
    pub(crate) fn into_token_for_test(self) -> ReplyIdHandshakeCommitTokenV1 {
        self.into_token()
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedMatchedTxActivationV1<'arena, 'flow> {
    request: UpstreamHandshakeCommitRequestV1,
    prepared: PreparedTxSessionActivationV1<'arena>,
    state: &'flow FlowRuntimeStateV1,
    flow_anchor: Option<ManuallyDrop<Arc<FlowRuntimeStateV1>>>,
    flow_index: Option<usize>,
    workers: Option<ManuallyDrop<WorkerSequenceCapabilitySetV1>>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundMatchedTxActivationV1<'arena, 'flow, 'transaction, 'config> {
    prepared: PreparedMatchedTxActivationV1<'arena, 'flow>,
    transition: ClientFlowTransactionV1<'transaction>,
    config: &'config RuntimeConfig,
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct InstalledMatchedTxActivationV1<'flow, 'transaction> {
    owned: Option<ManuallyDrop<InstalledMatchedTxActivationFieldsV1<'flow, 'transaction>>>,
}

struct InstalledMatchedTxActivationFieldsV1<'flow, 'transaction> {
    post_manager: PostManagerHandshakeV1<'flow, 'transaction>,
    observed_topology_epoch: u64,
    flow_index: Option<usize>,
    workers: ManuallyDrop<WorkerSequenceCapabilitySetV1>,
    flow_anchor: Option<ManuallyDrop<Arc<FlowRuntimeStateV1>>>,
}

impl<'arena, 'flow> PreparedMatchedTxActivationV1<'arena, 'flow> {
    fn bind_flow_index(
        mut self,
        flow_index: usize,
        workers: WorkerSequenceCapabilitySetV1,
    ) -> Self {
        self.flow_index = Some(flow_index);
        self.workers = Some(ManuallyDrop::new(workers));
        self
    }

    pub(crate) fn cancel_for_retry(self) -> UpstreamHandshakeCommitRequestV1 {
        self.prepared.cancel();
        if let Some(workers) = self.workers {
            ManuallyDrop::into_inner(workers).retire_control_plane();
        }
        if let Some(flow_anchor) = self.flow_anchor {
            drop(ManuallyDrop::into_inner(flow_anchor));
        }
        self.request
    }

    pub(crate) fn bind_manager<'transaction, 'config>(
        self,
        transition: ClientFlowTransactionV1<'transaction>,
        config: &'config RuntimeConfig,
    ) -> BoundMatchedTxActivationV1<'arena, 'flow, 'transaction, 'config> {
        BoundMatchedTxActivationV1 {
            prepared: self,
            transition,
            config,
        }
    }
}

impl<'flow, 'transaction> BoundMatchedTxActivationV1<'_, 'flow, 'transaction, '_> {
    pub(crate) fn execute(
        self,
    ) -> Result<InstalledMatchedTxActivationV1<'flow, 'transaction>, RuntimeFailure> {
        let PreparedMatchedTxActivationV1 {
            request,
            prepared,
            state,
            flow_anchor,
            flow_index,
            workers,
        } = self.prepared;
        let key = request.session_key;
        let observed_topology_epoch = request.observed_topology_epoch;
        if self.transition.ownership_id() != request.flow_owner {
            return Err(RuntimeFailure::fatal_static(
                "matched activation transition owner mismatch",
            ));
        }
        let post_manager = state
            .own_upstream_reply_id_handshake_commit(request.into_token())
            .enter_manager_phase(self.transition)
            .commit()
            .map_err(|error| {
                let diagnostic_code = match &error {
                    Operation(StaleToken) => 1,
                    Operation(InvalidPhase) => 2,
                    Authority(authority) => 100 + authority.diagnostic_code(),
                };
                publish_worker_reason(
                    Error,
                    ProtocolState,
                    [102, diagnostic_code, observed_topology_epoch, 0],
                )
                .discard_observational();
                RuntimeFailure::fatal(format_args!(
                    "control-plane handshake session commit failed: {error:?}"
                ))
            })?;
        let pool =
            lock_authority_or_shutdown(&state.session_pool_tx, "matched activation publication");
        let current = pool.pool.upstream_active_key == Some(key);
        pool.terminal_release();
        if !current {
            return Err(RuntimeFailure::fatal_static(
                "matched activation full key changed before publication",
            ));
        }
        let receive = if self.config.debug_behavior.icmp_kernel_echo_self_handshake {
            state
                .use_reflected_upstream_session_for_debug_under(post_manager.flow_transaction())
                .map_err(|_| RuntimeFailure::fatal_static("reflected activation session failed"))?;
            key.session_id()
        } else {
            key.response_session_id()
        };
        let worker = prepared
            .bind_control_plane_inner(post_manager.flow_transaction(), receive)
            .commit()
            .map_err(|_| {
                RuntimeFailure::fatal_static("matched activation sequence commit failed")
            })?;
        let mut workers = ManuallyDrop::into_inner(workers.ok_or_else(|| {
            RuntimeFailure::fatal_static("matched activation lost its bound worker capabilities")
        })?);
        workers.install_bound_upstream(
            flow_index.ok_or_else(|| {
                RuntimeFailure::fatal_static("installed handshake lost its prepared flow identity")
            })?,
            worker,
        )?;
        Ok(InstalledMatchedTxActivationV1 {
            owned: Some(ManuallyDrop::new(InstalledMatchedTxActivationFieldsV1 {
                post_manager,
                observed_topology_epoch,
                flow_index,
                workers: ManuallyDrop::new(workers),
                flow_anchor,
            })),
        })
    }
}

impl<'transaction> InstalledMatchedTxActivationV1<'_, 'transaction> {
    pub(crate) fn into_staged_publication(
        mut self,
    ) -> Result<StagedMatchedTxPublicationV1<'transaction>, RuntimeFailure> {
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("installed handshake lost its whole owner")
        }));
        if owned.flow_index.is_none() {
            return Err(RuntimeFailure::fatal_static(
                "staged handshake lost its prepared flow identity",
            ));
        }
        let (staged, pending) = owned
            .post_manager
            .into_staged_metadata_worker_publication(ManuallyDrop::into_inner(
                owned.flow_anchor.ok_or_else(|| {
                    RuntimeFailure::fatal_static("staged handshake lost its exact flow anchor")
                })?,
            ))
            .map_err(|error| {
                publish_worker_reason(
                    Error,
                    FlowTransition,
                    [
                        201,
                        error.diagnostic_code(),
                        owned.observed_topology_epoch,
                        0,
                    ],
                )
                .discard_observational();
                RuntimeFailure::fatal(format_args!(
                    "handshake worker publication lost staged flow visibility: {error}"
                ))
            })?;
        Ok(StagedMatchedTxPublicationV1::new(
            staged,
            pending,
            ManuallyDrop::into_inner(owned.workers),
        ))
    }
}

impl Drop for InstalledMatchedTxActivationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|matched-installed-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

/// An inert borrowed input bundle; it grants no mutation before a real request
/// binds and validates every arena against its retained flow transaction.
struct SequenceActivationOwnersV1<'owners> {
    lifecycle: &'owners mut IcmpSequenceTxLifecycleV1,
    transmit: &'owners IcmpSequenceTxArenaOwnerV1,
    receive: &'owners IcmpSequenceRxArenaOwnerV1,
    worker: &'owners WorkerIcmpSequenceCapabilityV1,
}

impl<'owners> SequenceActivationOwnersV1<'owners> {
    fn bind(
        lifecycle: &'owners mut IcmpSequenceTxLifecycleV1,
        transmit: &'owners IcmpSequenceTxArenaOwnerV1,
        receive: &'owners IcmpSequenceRxArenaOwnerV1,
        worker: &'owners WorkerIcmpSequenceCapabilityV1,
    ) -> Self {
        Self {
            lifecycle,
            transmit,
            receive,
            worker,
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReadyTxSequenceInstallationV1<'state, 'owners, 'config> {
    owned: Option<ManuallyDrop<ReadyTxSequenceInstallationFieldsV1<'state, 'owners, 'config>>>,
}

struct ReadyTxSequenceInstallationFieldsV1<'state, 'owners, 'config> {
    request: PreparedBufferedTxRolloverRequestV1,
    state: &'state FlowRuntimeStateV1,
    transition: ClientFlowTransactionV1<'state>,
    owners: SequenceActivationOwnersV1<'owners>,
    config: &'config RuntimeConfig,
}

impl PreparedBufferedTxRolloverRequestV1 {
    fn bind_sequence_installation<'state, 'owners, 'config>(
        self,
        state: &'state FlowRuntimeStateV1,
        transition: ClientFlowTransactionV1<'state>,
        owners: SequenceActivationOwnersV1<'owners>,
        config: &'config RuntimeConfig,
    ) -> BoundReadyTxSequenceInstallationV1<'state, 'owners, 'config> {
        BoundReadyTxSequenceInstallationV1 {
            owned: Some(ManuallyDrop::new(ReadyTxSequenceInstallationFieldsV1 {
                request: self,
                state,
                transition,
                owners,
                config,
            })),
        }
    }
}

impl BoundReadyTxSequenceInstallationV1<'_, '_, '_> {
    pub(crate) fn execute(mut self) -> Result<TxBufferedRolloverCompletionV1, RuntimeFailure> {
        // Keep the packet-bearing request retained until every fallible
        // preparation has succeeded; error/abandonment cannot drop its payload.
        let owned = self.owned.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready sequence installation lost its whole owner")
        });
        let flow_owner = owned.state.ownership_id();
        if owned.transition.ownership_id() != flow_owner
            || owned.owners.transmit.tx.flow_owner != flow_owner
            || owned.owners.receive.rx.flow_owner != flow_owner
            || owned.owners.worker.tx().flow_owner != flow_owner
            || owned.owners.worker.rx().flow_owner != flow_owner
        {
            return Err(RuntimeFailure::fatal_static(
                "ready activation directional owner mismatch",
            ));
        }
        owned.transition.assert_current().map_err(|_| {
            RuntimeFailure::fatal_static("ready activation lost its exact flow transaction")
        })?;
        let pool = lock_authority_or_shutdown(
            &owned.state.session_pool_tx,
            "ready activation preparation",
        );
        let ready_key = if pool.active.transmit == Some(owned.request.exhausted_session()) {
            pool.pool
                .upstream_ready_sessions
                .front()
                .map(|ready| ready.session_key)
        } else {
            None
        };
        pool.terminal_release();
        if let Some(key) = ready_key {
            let prepared = owned
                .owners
                .lifecycle
                .prepare_tx_session_activation_inner(
                    owned.owners.transmit,
                    owned.owners.receive,
                    key.session_id(),
                )
                .map_err(|_| {
                    RuntimeFailure::fatal_static("ready activation physical preparation failed")
                })?;
            let receive = if owned.config.debug_behavior.icmp_kernel_echo_self_handshake {
                key.session_id()
            } else {
                key.response_session_id()
            };
            prepared
                .bind_control_plane_inner(&owned.transition, receive)
                .commit()
                .map_err(|_| {
                    RuntimeFailure::fatal_static("ready activation sequence commit failed")
                })?
                .retire_control_plane();
        }
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready installation lost its execution owner")
        }));
        owned
            .request
            .bind_execution(
                owned.state,
                owned.transition,
                owned.owners.worker,
                owned.config,
            )
            .execute()
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!("control-plane Tx rollover failed: {error:?}"))
            })
    }
}

impl Drop for BoundReadyTxSequenceInstallationV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|bound-ready-installation-abandonment-v1|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}

impl Drop for UpstreamHandshakeCommitRequestV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-transitions-upstreamhandshakecommitrequest-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(8));
        }
    }
}

#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
#[must_use = "complete sequence storage must remain bound to its control owner"]
pub(crate) struct SequenceControlCoreV1 {
    tx_arenas: Vec<IcmpSequenceTxArenaOwnerV1>,
    rx_arenas: Vec<IcmpSequenceRxArenaOwnerV1>,
    receive_shared: Vec<WorkerIcmpSequenceSharedV1>,
    receive_capabilities: Vec<WorkerIcmpSequenceCapabilityV1>,
    tx_owners: Vec<IcmpSequenceTxLifecycleV1>,
    rx_owners: Vec<IcmpSequenceRxLifecycleV1>,
    flow_pairs: Box<[[usize; 2]]>,
}

impl SequenceControlCoreV1 {
    pub(crate) fn retire_control_plane(self) {
        let Self {
            tx_arenas,
            rx_arenas,
            receive_shared,
            receive_capabilities,
            tx_owners,
            rx_owners,
            flow_pairs,
        } = self;
        for capability in receive_capabilities {
            capability.retire_control_plane();
        }
        drop(receive_shared);
        drop(tx_owners);
        drop(rx_owners);
        drop(flow_pairs);
        drop(tx_arenas);
        drop(rx_arenas);
    }

    pub(crate) fn bind_pending_ready_ack<'owners, 'flow>(
        &'owners mut self,
        flow_index: usize,
        receipt: PendingReadySessionAckV1,
        transaction: ClientFlowTransactionV1<'flow>,
    ) -> BoundReadyAckPublicationV1<'owners, 'flow> {
        BoundReadyAckPublicationV1 {
            owned: Some(ManuallyDrop::new(ReadyAckPublicationFieldsV1 {
                core: self,
                flow_index,
                receipt,
                transaction,
            })),
        }
    }

    pub(crate) fn bind_ready_sequence_installation<'owners, 'state, 'config>(
        &'owners mut self,
        flow: usize,
        request: PreparedBufferedTxRolloverRequestV1,
        state: &'state FlowRuntimeStateV1,
        transition: ClientFlowTransactionV1<'state>,
        config: &'config RuntimeConfig,
    ) -> Result<BoundReadyTxSequenceInstallationV1<'state, 'owners, 'config>, RuntimeFailure> {
        let [_, upstream] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        let owners = SequenceActivationOwnersV1::bind(
            &mut self.tx_owners[upstream],
            &self.tx_arenas[upstream],
            &self.rx_arenas[upstream],
            &self.receive_capabilities[upstream],
        );
        Ok(request.bind_sequence_installation(state, transition, owners, config))
    }

    pub(crate) fn from_workspace(
        dimension: SequenceControlWorkspaceDimensionV1,
        owners: Vec<IcmpSequenceArenaOwnerV1>,
        flow_pairs: Vec<[usize; 2]>,
    ) -> Result<Self, RuntimeFailure> {
        let (owner_count, worker_pairs) = dimension.into_counts();
        if flow_pairs.len() != worker_pairs || owners.len() != owner_count || owner_count == 0 {
            return Err(RuntimeFailure::fatal_static(
                "ICMP sequence owner mapping does not cover every flow",
            ));
        }
        for [client, upstream] in &flow_pairs {
            if client == upstream || *client >= owners.len() || *upstream >= owners.len() {
                return Err(RuntimeFailure::fatal_static(
                    "ICMP sequence owner mapping aliases or escapes its owner set",
                ));
            }
        }
        let mut tx_arenas = Vec::with_capacity(owner_count);
        let mut rx_arenas = Vec::with_capacity(owner_count);
        for owner in owners {
            let (tx, rx) = owner.into_directional();
            tx_arenas.push(tx);
            rx_arenas.push(rx);
        }
        let receive_shared = rx_arenas
            .iter()
            .map(IcmpSequenceRxArenaOwnerV1::worker_shared)
            .collect();
        let receive_capabilities = tx_arenas
            .iter()
            .zip(&rx_arenas)
            .map(|(tx, rx)| worker_capability_from_directional_owners(tx, rx))
            .collect();
        Ok(Self {
            tx_arenas,
            rx_arenas,
            receive_shared,
            receive_capabilities,
            tx_owners: (0..owner_count)
                .map(|_| IcmpSequenceTxLifecycleV1::new())
                .collect(),
            rx_owners: (0..owner_count)
                .map(|_| IcmpSequenceRxLifecycleV1::new())
                .collect(),
            flow_pairs: flow_pairs.into_boxed_slice(),
        })
    }

    fn pair_indices(&self, flow: usize) -> Result<[usize; 2], RuntimeFailure> {
        self.flow_pairs
            .get(flow)
            .copied()
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))
    }

    pub(crate) fn reserve_tx_maintenance<'owners, 'state, 'manager, 'config>(
        &'owners mut self,
        flow: usize,
        state: &'state FlowRuntimeStateV1,
        manager: &'manager SocketManager,
        config: &'config RuntimeConfig,
    ) -> Result<BoundTxPoolMaintenanceExecutionV1<'owners, 'state, 'manager, 'config>, RuntimeFailure>
    {
        let [_, upstream] = self.pair_indices(flow)?;
        Ok(BoundTxPoolMaintenanceExecutionV1 {
            owners: self,
            upstream,
            state,
            manager,
            config,
        })
    }
}

impl BoundTxPoolMaintenanceInstallationV1<'_, '_> {
    pub(crate) fn install(self) -> Result<TxPoolMaintenanceInstallationOutcomeV1, RuntimeFailure> {
        let TxPoolMaintenanceOutcomeV1 {
            added,
            packet_retired,
            candidate_sessions,
            retired_sessions,
        } = self.outcome;
        let lifecycle = self
            .owners
            .tx_owners
            .get_mut(self.upstream)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("upstream Tx sequence lifecycle is missing")
            })?;
        let arena =
            self.owners.tx_arenas.get(self.upstream).ok_or_else(|| {
                RuntimeFailure::fatal_static("upstream Tx sequence arena is missing")
            })?;
        for session in retired_sessions.into_iter().flatten() {
            lifecycle.retire_control_send_session(arena, session);
        }
        for session in candidate_sessions.into_iter().flatten() {
            match lifecycle
                .bind_reserve_control_send_preparation(arena, session)
                .prepare()
            {
                Installed(evidence) => {
                    self.state
                        .install_reserve_sequence_window(evidence)
                        .map_err(|_| {
                            RuntimeFailure::fatal_static(
                                "installed reserve sequence window did not match its candidate",
                            )
                        })?;
                }
                CompletionWindowPending => {
                    return Ok(TxPoolMaintenanceInstallationOutcomeV1::CompletionWindowPending);
                }
            }
        }
        Ok(TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: added,
            packet_retired,
        })
    }
}

impl SequenceControlCoreV1 {
    pub(crate) fn install_control_session(
        &mut self,
        flow: usize,
        prepared: PreparedControlSessionInstallationV1,
    ) -> Result<(), RuntimeFailure> {
        let [_, upstream] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        self.tx_owners[upstream]
            .install_control_session(&self.tx_arenas[upstream], prepared)
            .map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "recovery did not install its control-session sequence resource: {error}"
                ))
            })
    }

    pub(crate) fn prepare_client_flow_reset<'a>(
        &'a mut self,
        flow: usize,
        initial: Option<IcmpPayloadMeta>,
    ) -> Result<SequencePairResetPublicationV1<'a>, RuntimeFailure> {
        let [client, upstream] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        let [client_tx, upstream_tx] = self
            .tx_owners
            .get_disjoint_mut([client, upstream])
            .map_err(|_| {
                RuntimeFailure::fatal_static(
                    "directional ICMP lifecycle owners are not a distinct in-range pair",
                )
            })?;
        let [client_rx, upstream_rx] = self
            .rx_owners
            .get_disjoint_mut([client, upstream])
            .map_err(|_| {
                RuntimeFailure::fatal_static(
                    "directional ICMP lifecycle owners are not a distinct in-range pair",
                )
            })?;
        Ok(SequencePairResetPublicationV1::new(
            SequenceResetDirectionV1::new(
                &self.tx_arenas[client],
                &self.rx_arenas[client],
                client_tx,
                client_rx,
            ),
            initial,
            SequenceResetDirectionV1::new(
                &self.tx_arenas[upstream],
                &self.rx_arenas[upstream],
                upstream_tx,
                upstream_rx,
            ),
        ))
    }

    pub(crate) fn worker_capabilities(
        &self,
    ) -> Result<Vec<[WorkerIcmpSequenceCapabilityV1; 2]>, RuntimeFailure> {
        (0..self.flow_pairs.len())
            .map(|flow| {
                let [client, upstream] = self.pair_indices(flow)?;
                Ok([
                    worker_capability_from_directional_owners(
                        &self.tx_arenas[client],
                        &self.rx_arenas[client],
                    ),
                    worker_capability_from_directional_owners(
                        &self.tx_arenas[upstream],
                        &self.rx_arenas[upstream],
                    ),
                ])
            })
            .collect()
    }

    pub(crate) fn worker_capability_pair(
        &self,
        flow: usize,
    ) -> Result<[WorkerIcmpSequenceCapabilityV1; 2], RuntimeFailure> {
        let [client, upstream] = self.pair_indices(flow)?;
        Ok([
            worker_capability_from_directional_owners(
                &self.tx_arenas[client],
                &self.rx_arenas[client],
            ),
            worker_capability_from_directional_owners(
                &self.tx_arenas[upstream],
                &self.rx_arenas[upstream],
            ),
        ])
    }

    pub(crate) fn upstream_worker_capability(
        &self,
        flow: usize,
    ) -> Result<WorkerIcmpSequenceCapabilityV1, RuntimeFailure> {
        let [_, upstream] = self.pair_indices(flow)?;
        Ok(worker_capability_from_directional_owners(
            &self.tx_arenas[upstream],
            &self.rx_arenas[upstream],
        ))
    }

    pub(crate) fn upstream_worker_capability_ref(
        &self,
        flow: usize,
    ) -> Result<&WorkerIcmpSequenceCapabilityV1, RuntimeFailure> {
        let [_, upstream] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        self.receive_capabilities
            .get(upstream)
            .ok_or_else(|| RuntimeFailure::fatal_static("upstream sequence capability is missing"))
    }

    pub(crate) fn client_receive_shared(
        &self,
        flow: usize,
    ) -> Result<&WorkerIcmpSequenceSharedV1, RuntimeFailure> {
        let [client, _] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        self.receive_shared
            .get(client)
            .ok_or_else(|| RuntimeFailure::fatal_static("client receive sequence owner is missing"))
    }

    pub(crate) fn flow_count(&self) -> usize {
        self.flow_pairs.len()
    }
}

impl SequenceControlCoreV1 {
    pub(crate) fn prepare_matched<'owners, 'flow>(
        &'owners mut self,
        state: &'flow FlowRuntimeStateV1,
        flow_anchor: Arc<FlowRuntimeStateV1>,
        flow: usize,
        request: UpstreamHandshakeCommitRequestV1,
    ) -> Result<PreparedMatchedTxActivationV1<'owners, 'flow>, RuntimeFailure> {
        let [_, upstream] = *self
            .flow_pairs
            .get(flow)
            .ok_or_else(|| RuntimeFailure::fatal_static("ICMP sequence flow mapping is missing"))?;
        let workers = WorkerSequenceCapabilitySetV1::new(self.worker_capabilities()?);
        match request.prepare_sequence(
            state,
            Some(flow_anchor),
            &mut self.tx_owners[upstream],
            &self.tx_arenas[upstream],
            &self.rx_arenas[upstream],
        ) {
            Ok(prepared) => Ok(prepared.bind_flow_index(flow, workers)),
            Err(error) => {
                workers.retire_control_plane();
                Err(RuntimeFailure::fatal(format_args!(
                    "control-plane handshake transmit activation failed: {error:?}"
                )))
            }
        }
    }
}
#[must_use = "bound pending ACK must retire its control window before publishing readiness"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundReadyAckPublicationV1<'owners, 'flow> {
    owned: Option<ManuallyDrop<ReadyAckPublicationFieldsV1<'owners, 'flow>>>,
}

struct ReadyAckPublicationFieldsV1<'owners, 'flow> {
    core: &'owners mut SequenceControlCoreV1,
    flow_index: usize,
    receipt: PendingReadySessionAckV1,
    transaction: ClientFlowTransactionV1<'flow>,
}

impl BoundReadyAckPublicationV1<'_, '_> {
    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        self.execute_core::<true, true, true>()
    }

    fn execute_core<const CHECK_KEY: bool, const RETIRE: bool, const PUBLISH: bool>(
        mut self,
    ) -> Result<(), RuntimeFailure> {
        let owned = self.owned.as_deref_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready ACK publication lost its complete owner")
        });
        let validation = (|| {
            let flow = owned.transaction.runtime_state();
            let [_, upstream] = owned.core.pair_indices(owned.flow_index)?;
            let tx = &owned.core.tx_arenas[upstream];
            let rx = &owned.core.rx_arenas[upstream];
            let lifecycle = &mut owned.core.tx_owners[upstream];
            if owned.receipt.flow_owner != flow.ownership_id()
                || tx.tx.flow_owner != owned.receipt.flow_owner
                || rx.rx.flow_owner != owned.receipt.flow_owner
                || tx.tx.generation.load(Ordering::Acquire) != lifecycle.state.generation
                || rx.rx.generation.load(Ordering::Acquire) != lifecycle.state.generation
            {
                return Err(RuntimeFailure::fatal_static(
                    "ready ACK publication owner mismatch",
                ));
            }
            owned.transaction.assert_current().map_err(|_| {
                RuntimeFailure::fatal_static("ready ACK publication lost its flow transaction")
            })?;
            let pool = lock_authority_or_shutdown(&flow.session_pool_tx, "ready ACK pending key");
            let current = pool
                .pool
                .pending_ready_publication
                .as_ref()
                .is_some_and(|pending| pending.session_key == owned.receipt.session_key);
            pool.terminal_release();
            if CHECK_KEY && !current {
                return Err(RuntimeFailure::fatal_static(
                    "ready ACK pending full key changed",
                ));
            }
            Ok(upstream)
        })();
        let upstream = match validation {
            Ok(upstream) => upstream,
            Err(error) => return self.cancel_rejected(error),
        };
        if RETIRE {
            owned.core.tx_owners[upstream].retire_control_send_session(
                &owned.core.tx_arenas[upstream],
                owned.receipt.session_key.session_id(),
            );
        }
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready ACK publication lost its terminal owner")
        }));
        if PUBLISH {
            owned
                .transaction
                .publish_admission_snapshot_and_cancel()
                .map_err(|_| {
                    RuntimeFailure::fatal_static(
                        "ready-session ACK could not publish its admission snapshot",
                    )
                })
        } else {
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            {
                weakened_cancel_without_snapshot_for_loom(owned.transaction).map_err(|_| {
                    RuntimeFailure::fatal_static("weakened ready ACK cancellation failed")
                })
            }
            #[cfg(not(all(test, loom, not(miri), not(target_env = "musl"))))]
            {
                owned
                    .transaction
                    .cancel_unpublished()
                    .map_err(|_| RuntimeFailure::fatal_static("ready ACK cancellation failed"))
            }
        }
    }

    fn cancel_rejected(mut self, error: RuntimeFailure) -> Result<(), RuntimeFailure> {
        let owned = ManuallyDrop::into_inner(self.owned.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected ready ACK lost its cancellation owner")
        }));
        owned.transaction.cancel_unpublished().map_err(|_| {
            RuntimeFailure::fatal_static("rejected ready ACK could not cancel its flow transaction")
        })?;
        Err(error)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn execute_without_snapshot_for_loom(self) -> Result<(), RuntimeFailure> {
        self.execute_core::<true, true, false>()
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn execute_without_retirement_for_loom(self) -> Result<(), RuntimeFailure> {
        self.execute_core::<true, false, true>()
    }

    #[cfg(all(test, not(loom), not(miri)))]
    fn execute_without_full_key_for_test(self) -> Result<(), RuntimeFailure> {
        self.execute_core::<false, true, true>()
    }
}

impl Drop for BoundReadyAckPublicationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-ready-ack-publication|drop"]
    fn drop(&mut self) {
        if self.owned.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(handshake_emergency_failure_code(9));
        }
    }
}
