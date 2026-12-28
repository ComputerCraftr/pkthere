#[cfg(not(test))]
use crate::authority::group_publication_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::CommittedClientFlowTopology;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::HandshakeAsyncCauseOwnerV1;
use crate::flow_state::PreparedClientFlowTopology;
use crate::flow_state::{DroppedReplyIdHandshakeV1, FlowAuthorityError};
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
use std::mem::ManuallyDrop;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionActivationPhaseV1 {
    Prepared,
    RolledBack,
    TopologyCommitted,
    TxCommitted,
    RxCommitted,
    FlowCommitted,
    Complete,
}

/// One flow-gated transaction coordinating independent directional owners.
#[must_use = "paired session activation must reach its terminal publication"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SessionActivationPublicationV1<'transaction, 'state> {
    prepared: ManuallyDrop<Option<PreparedClientFlowTopology<'transaction, 'state>>>,
    tx: ManuallyDrop<Option<super::PreparedTxActivationV1>>,
    rx: ManuallyDrop<Option<super::PreparedRxActivationV1>>,
    phase: SessionActivationPhaseV1,
}

#[must_use = "the exact session-activation reset cause must be consumed by transmit reset"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(in crate::net::flow_state) struct SessionActivationResetCauseV1(());

impl SessionActivationResetCauseV1 {
    pub(in crate::net::flow_state) fn into_handshake_cause(self) -> HandshakeAsyncCauseOwnerV1 {
        HandshakeAsyncCauseOwnerV1::Reset
    }
}

impl<'transaction, 'state> SessionActivationPublicationV1<'transaction, 'state> {
    pub(super) fn new(
        prepared: PreparedClientFlowTopology<'transaction, 'state>,
    ) -> Result<Self, FlowAuthorityError> {
        prepared
            .owner
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let mut tx_owner = lock_authority_or_shutdown(
            &prepared.owner.state.session_pool_tx,
            "transmit session pool activation staging",
        );
        let tx = tx_owner.stage_activation_reset();
        tx_owner.terminal_release();
        let tx = tx.map_err(FlowAuthorityError::Topology)?;
        let mut rx_owner = lock_authority_or_shutdown(
            &prepared.owner.state.session_pool_rx,
            "receive session pool activation staging",
        );
        let rx = rx_owner.stage_activation_reset();
        rx_owner.terminal_release();
        let rx = match rx {
            Ok(rx) => rx,
            Err(error) => {
                let mut tx_owner = lock_authority_or_shutdown(
                    &prepared.owner.state.session_pool_tx,
                    "transmit session pool activation staging rollback",
                );
                let epoch = &mut tx_owner.activation_epoch;
                let rollback = if epoch.current != tx.expected_epoch
                    || epoch.staged != Some(tx.expected_epoch)
                {
                    Err(FlowTopologyError::OwnershipLost)
                } else {
                    epoch.staged = None;
                    Ok(())
                };
                tx_owner.terminal_release();
                rollback.unwrap_or_else(|rollback_error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "session activation staging rollback failed: {rollback_error}"
                    ))
                });
                return Err(FlowAuthorityError::Topology(error));
            }
        };
        Ok(Self {
            prepared: ManuallyDrop::new(Some(prepared)),
            tx: ManuallyDrop::new(Some(tx)),
            rx: ManuallyDrop::new(Some(rx)),
            phase: SessionActivationPhaseV1::Prepared,
        })
    }

    fn execute_reset(
        mut self,
    ) -> Result<
        (
            CommittedClientFlowTopology<'transaction, 'state>,
            Option<DroppedReplyIdHandshakeV1>,
        ),
        FlowAuthorityError,
    > {
        let prepared = self.prepared.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "session activation lost its prepared topology owner",
            )
        });
        prepared
            .owner
            .assert_current()
            .map_err(FlowAuthorityError::from)?;
        let state = &prepared.owner.state;
        let transition = &*prepared.owner;

        let flow_invalidates = {
            let owner =
                lock_authority_or_shutdown(&state.sessions, "flow session reset inspection");
            let invalidates = owner.has_flow_authority();
            owner.terminal_release();
            invalidates
        };
        let tx_invalidates = {
            let owner = lock_authority_or_shutdown(
                &state.session_pool_tx,
                "transmit session pool reset inspection",
            );
            let invalidates = owner.has_activation_authority();
            owner.terminal_release();
            invalidates
        };
        let rx_invalidates = {
            let owner = lock_authority_or_shutdown(
                &state.session_pool_rx,
                "receive session pool reset inspection",
            );
            let invalidates = owner.has_activation_authority();
            owner.terminal_release();
            invalidates
        };
        let invalidates_flow_authority = flow_invalidates || tx_invalidates || rx_invalidates;

        let precommit = (|| {
            if invalidates_flow_authority {
                state.advance_activity_generation_under(transition)?;
            }
            let resulting_epoch = transition.state_flow_epoch()?;
            Ok::<u64, FlowAuthorityError>(resulting_epoch)
        })();
        let resulting_epoch = match precommit {
            Ok(epoch) => epoch,
            Err(error) => {
                if let Some(rx) = self.rx.take() {
                    let mut owner = lock_authority_or_shutdown(
                        &state.session_pool_rx,
                        "receive session pool activation rollback",
                    );
                    if owner.activation_epoch.current != rx.expected_epoch
                        || owner.activation_epoch.staged != Some(rx.expected_epoch)
                    {
                        fatal_invariant_or_shutdown_static(
                            "receive session activation rollback lost ownership",
                        );
                    }
                    owner.activation_epoch.staged = None;
                    owner.terminal_release();
                }
                if let Some(tx) = self.tx.take() {
                    let mut owner = lock_authority_or_shutdown(
                        &state.session_pool_tx,
                        "transmit session pool activation rollback",
                    );
                    if owner.activation_epoch.current != tx.expected_epoch
                        || owner.activation_epoch.staged != Some(tx.expected_epoch)
                    {
                        fatal_invariant_or_shutdown_static(
                            "transmit session activation rollback lost ownership",
                        );
                    }
                    owner.activation_epoch.staged = None;
                    owner.terminal_release();
                }
                self.phase = SessionActivationPhaseV1::RolledBack;
                return Err(error);
            }
        };
        let topology = match prepared
            .topology
            .commit_session(transition.expected_epoch, resulting_epoch)
        {
            Ok(topology) => topology,
            Err(error) => {
                if let Some(rx) = self.rx.take() {
                    let mut owner = lock_authority_or_shutdown(
                        &state.session_pool_rx,
                        "receive session pool activation rollback",
                    );
                    if owner.activation_epoch.current != rx.expected_epoch
                        || owner.activation_epoch.staged != Some(rx.expected_epoch)
                    {
                        fatal_invariant_or_shutdown_static(
                            "receive session activation rollback lost ownership",
                        );
                    }
                    owner.activation_epoch.staged = None;
                    owner.terminal_release();
                }
                if let Some(tx) = self.tx.take() {
                    let mut owner = lock_authority_or_shutdown(
                        &state.session_pool_tx,
                        "transmit session pool activation rollback",
                    );
                    if owner.activation_epoch.current != tx.expected_epoch
                        || owner.activation_epoch.staged != Some(tx.expected_epoch)
                    {
                        fatal_invariant_or_shutdown_static(
                            "transmit session activation rollback lost ownership",
                        );
                    }
                    owner.activation_epoch.staged = None;
                    owner.terminal_release();
                }
                self.phase = SessionActivationPhaseV1::RolledBack;
                return Err(FlowAuthorityError::Topology(error));
            }
        };
        self.phase = SessionActivationPhaseV1::TopologyCommitted;

        let tx = self.tx.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("session activation lost its transmit commit token")
        });
        let mut tx_owner = lock_authority_or_shutdown(
            &state.session_pool_tx,
            "transmit session pool reset commit",
        );
        if tx_owner.activation_epoch.current != tx.expected_epoch
            || tx_owner.activation_epoch.staged != Some(tx.expected_epoch)
        {
            fatal_invariant_or_shutdown_static(
                "session activation commit lost its exact transmit staged epoch",
            );
        }
        tx_owner.activation_epoch.current = tx_owner
            .activation_epoch
            .current
            .checked_add(1)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "transmit session activation epoch exhausted after staging",
                )
            });
        tx_owner.activation_epoch.staged = None;
        let reset_cause = SessionActivationResetCauseV1(());
        let output = tx_owner.reset_for_activation_publication(reset_cause);
        tx_owner.terminal_release();
        let output = output.finish();
        self.phase = SessionActivationPhaseV1::TxCommitted;
        let rx = self.rx.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("session activation lost its receive commit token")
        });
        let mut rx_owner =
            lock_authority_or_shutdown(&state.session_pool_rx, "receive session pool reset commit");
        if rx_owner.activation_epoch.current != rx.expected_epoch
            || rx_owner.activation_epoch.staged != Some(rx.expected_epoch)
        {
            fatal_invariant_or_shutdown_static(
                "session activation commit lost its exact receive staged epoch",
            );
        }
        rx_owner.activation_epoch.current = rx_owner
            .activation_epoch
            .current
            .checked_add(1)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive session activation epoch exhausted after staging",
                )
            });
        rx_owner.activation_epoch.staged = None;
        rx_owner.reset_for_activation_publication();
        rx_owner.terminal_release();
        self.phase = SessionActivationPhaseV1::RxCommitted;
        let mut flow_owner =
            lock_authority_or_shutdown(&state.sessions, "flow session reset commit");
        let flow_claim = flow_owner.reset_for_activation_publication();
        flow_owner.terminal_release();
        self.phase = SessionActivationPhaseV1::FlowCommitted;
        if let Some(flow_claim) = flow_claim {
            flow_claim.release_after_reset();
        }
        state.invalidate_maintenance_schedule();
        self.phase = SessionActivationPhaseV1::Complete;
        Ok((
            CommittedClientFlowTopology {
                owner: prepared.owner,
                topology,
            },
            output,
        ))
    }
}

pub(in crate::net::flow_state) fn execute_session_activation_reset<'transaction, 'state>(
    prepared: PreparedClientFlowTopology<'transaction, 'state>,
) -> Result<
    (
        CommittedClientFlowTopology<'transaction, 'state>,
        Option<DroppedReplyIdHandshakeV1>,
    ),
    FlowAuthorityError,
> {
    SessionActivationPublicationV1::new(prepared)?.execute_reset()
}

#[cfg(all(test, loom))]
pub(in crate::net::flow_state) fn abandon_session_activation_after_staging_for_test(
    prepared: PreparedClientFlowTopology<'_, '_>,
) -> ! {
    let _activation = SessionActivationPublicationV1::new(prepared)
        .expect("construct the production session activation owner before abandonment");
    panic!("injected session activation abandonment after directional staging");
}

impl Drop for SessionActivationPublicationV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|session-activation-publication-v1|drop"]
    fn drop(&mut self) {
        if self.phase != SessionActivationPhaseV1::RolledBack
            && self.phase != SessionActivationPhaseV1::Complete
        {
            #[cfg(not(test))]
            latch_emergency_failure_code(group_publication_emergency_failure_code(6));
        }
    }
}
