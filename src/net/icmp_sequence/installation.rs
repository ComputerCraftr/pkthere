use super::{
    IcmpSequenceCache, MAX_TRACKED_TRANSMIT_SESSIONS, OutboundSessionNotInstalled, RekeyRequired,
    SessionId, SharedIcmpSequenceState, TransmitSequenceWindow,
    outbound_request_session_is_prepared, send_completion,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// A cache miss observed while the negotiation still owns its stable flow
/// permit. Never sample a new generation after releasing that permit.
#[must_use]
pub(crate) struct PendingInstallation<'a> {
    shared: &'a SharedIcmpSequenceState,
    cache: &'a mut IcmpSequenceCache,
    session_id: SessionId,
    generation: u64,
}

pub(crate) fn lookup_outbound_request_session<'a>(
    shared: &'a SharedIcmpSequenceState,
    cache: &'a mut IcmpSequenceCache,
    session_id: SessionId,
) -> Result<(), PendingInstallation<'a>> {
    if outbound_request_session_is_prepared(shared, cache, session_id) {
        return Ok(());
    }
    let state = crate::runtime_support::lock_authority_or_shutdown(
        &shared.transmit,
        "ICMP transmit sequence",
    );
    let Some(session) = state
        .transmit_sessions
        .iter()
        .find(|session| session.session_id == session_id)
        .cloned()
    else {
        return Err(PendingInstallation {
            shared,
            cache,
            session_id,
            generation: state.generation,
        });
    };
    drop(state);
    cache.transmit_session = Some(session);
    Ok(())
}

/// Data paths may only load existing windows. Negotiation alone consumes
/// the miss into an installation after releasing its stable flow permit.
pub(crate) fn load_installed_outbound_session(
    shared: &SharedIcmpSequenceState,
    cache: &mut IcmpSequenceCache,
    session_id: SessionId,
) -> Result<(), OutboundSessionNotInstalled> {
    lookup_outbound_request_session(shared, cache, session_id)
        .map_err(|_| OutboundSessionNotInstalled { session_id })
}

impl PendingInstallation<'_> {
    pub(crate) fn install(self) -> Result<(), RekeyRequired> {
        let Self {
            shared,
            cache,
            session_id,
            generation,
        } = self;
        if shared.generation.load(Ordering::Acquire) != generation
            || cache
                .window_for(shared, session_id)
                .is_some_and(|window| window.generation == generation && !window.installed())
        {
            return Err(RekeyRequired { session_id });
        }
        let prepared_session = Arc::new(TransmitSequenceWindow::new(
            session_id,
            shared.authority_id,
            generation,
        ));
        let mut state = crate::runtime_support::lock_authority_or_shutdown(
            &shared.transmit,
            "ICMP transmit sequence",
        );
        // Preparation runs outside the lock. Reset may have won in the gap.
        if state.generation != generation {
            return Err(RekeyRequired { session_id });
        }
        let session = match state
            .transmit_sessions
            .iter()
            .find(|session| session.session_id == session_id)
            .cloned()
        {
            Some(session) => session,
            None => {
                if state.transmit_sessions.len() == MAX_TRACKED_TRANSMIT_SESSIONS {
                    if let Some(index) = state.transmit_sessions.iter().position(|session| {
                        session.status() != send_completion::TransmitSessionStatus::Active
                    }) {
                        state.transmit_sessions.swap_remove(index).retire();
                    } else {
                        return Err(RekeyRequired { session_id });
                    }
                }
                let session = prepared_session;
                state.transmit_sessions.push(Arc::clone(&session));
                session
            }
        };
        drop(state);
        cache.transmit_session = Some(session);
        Ok(())
    }
}
