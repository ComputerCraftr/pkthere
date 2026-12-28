use crate::flow_state::ClientFlowKey;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::FlowAuthorityError;
use crate::flow_state::FlowAuthorityError::Topology;
use crate::flow_state::FlowPhase::Active;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::FlowTopologyError::EpochExhausted;
use crate::flow_state::runtime::ReplyIdHandshakeTransitionError;
use crate::flow_state::runtime::handshake::defer_handshake_activation_to_worker;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::lock_authority_or_shutdown;
pub(in crate::net::flow_state) fn publish_locked_without_claim(
    state: &FlowRuntimeStateV1,
    transition: &ClientFlowTransactionV1<'_>,
    flow: ClientFlowKey,
) -> Result<(), FlowAuthorityError> {
    transition
        .assert_current()
        .map_err(FlowAuthorityError::from)?;
    let pending_session_changes_authority = {
        let mut receive =
            lock_authority_or_shutdown(&state.session_pool_rx, "receive session pool");
        let changed = receive.activate_pending_for_flow_publication();
        receive.terminal_release();
        changed
    };
    let mut sessions = lock_authority_or_shutdown(&state.sessions, "flow session");
    let flow_binding_changed =
        sessions.authority.flow != Active || sessions.authority.client_flow != Some(flow);
    let changed = flow_binding_changed || pending_session_changes_authority;
    if flow_binding_changed {
        let Some(next_generation) = sessions.authority.transition_generation.checked_add(1) else {
            sessions.terminal_release();
            return Err(Topology(EpochExhausted));
        };
        sessions.authority.transition_generation = next_generation;
    }
    sessions.authority.client_flow = Some(flow);
    if sessions.authority.flow_claim.is_some() {
        fatal_invariant_or_shutdown_static("active flow claim would be replaced without release");
    }
    sessions.authority.flow = Active;
    sessions.terminal_release();
    if changed {
        state.invalidate_flow_authority_under(transition)?;
    }
    Ok(())
}
use crate::flow_state::runtime::handshake_runtime::PostManagerHandshakeV1;

pub(crate) fn defer_post_manager_handshake_for_test(
    mut owner: PostManagerHandshakeV1<'_, '_>,
) -> Result<(), super::ReplyIdHandshakeTransitionError> {
    let activation = owner
        .activation
        .take()
        .ok_or(ReplyIdHandshakeTransitionError::InvalidPhase)?;
    let result = defer_handshake_activation_to_worker(&owner.state.session_pool_tx, activation);
    let release = owner
        .transition
        .take()
        .ok_or(ReplyIdHandshakeTransitionError::InvalidPhase)?
        .cancel_unpublished()
        .map_err(|_| ReplyIdHandshakeTransitionError::InvalidPhase);
    owner.terminal = true;
    result.and(release)
}
