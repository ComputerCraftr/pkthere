#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::FlowRuntimeStateV1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::ReplyIdHandshakeInvariantError;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::session_authority::ReserveReplyIdHandshakeV1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::flow_state::session_authority::state::InFlightReserveCandidateV1;
use crate::flow_state::session_lifecycles::ControlSendV1;
#[cfg(all(loom, not(miri), not(target_env = "musl")))]
use crate::runtime_support::lock_authority_or_shutdown;

pub(in crate::net::flow_state) fn stage_reserve_candidate_for_test(
    pool: &mut super::UpstreamSessionPool,
    destination: u16,
    key: super::SessionKey,
    now: std::time::Instant,
    control: ControlSendV1,
) -> Result<(), ControlSendV1> {
    let Some(admission) = pool.begin_reserve_candidate_admission() else {
        return Err(control);
    };
    admission
        .prepare(destination, key, None, now, control)
        .install();
    Ok(())
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) fn weakened_overwrite_live_reserve_candidate_for_model(
    pool: &mut super::UpstreamSessionPool,
    expected_ack_destination_id: u16,
    session_key: super::SessionKey,
    now: std::time::Instant,
    control: ControlSendV1,
) -> Result<super::SessionId, ReplyIdHandshakeInvariantError> {
    let live = pool
        .upstream_reserve_handshake
        .take()
        .ok_or(ReplyIdHandshakeInvariantError)?;
    let overwritten = live.candidate.session_key.session_id();
    pool.recycle_control_send(live.candidate.control);
    pool.upstream_reserve_handshake = Some(InFlightReserveCandidateV1 {
        permit: live.permit,
        candidate: ReserveReplyIdHandshakeV1::new(
            expected_ack_destination_id,
            session_key,
            None,
            now,
            control,
        ),
        publication_deadline: live.publication_deadline,
    });
    Ok(overwritten)
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) fn weakened_rebind_activation_epoch_for_model(
    source: &FlowRuntimeStateV1,
    foreign: &FlowRuntimeStateV1,
) -> bool {
    let mut source_owner = lock_authority_or_shutdown(
        &source.session_pool_tx,
        "weakened activation source staging",
    );
    let source_stage = source_owner
        .stage_activation_reset()
        .expect("stage weakened source activation epoch");
    source_owner.terminal_release();

    let mut foreign_owner = lock_authority_or_shutdown(
        &foreign.session_pool_tx,
        "weakened activation foreign staging",
    );
    let _foreign_stage = foreign_owner
        .stage_activation_reset()
        .expect("stage weakened foreign activation epoch");
    let accepted = foreign_owner.activation_epoch.current == source_stage.expected_epoch
        && foreign_owner.activation_epoch.staged == Some(source_stage.expected_epoch);
    if accepted {
        foreign_owner.activation_epoch.current = foreign_owner
            .activation_epoch
            .current
            .checked_add(1)
            .expect("weakened foreign activation epoch remains representable");
        foreign_owner.activation_epoch.staged = None;
    }
    foreign_owner.terminal_release();
    accepted
}
