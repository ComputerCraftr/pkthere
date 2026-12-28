use super::{
    IcmpPayloadMeta, RECEIVE_REPLAY_ACTIVE, RECEIVE_REPLAY_DRAINING, SequenceAdmissionError,
    SequenceRangeRejection, SessionAdmissionSnapshot, SessionId, WorkerIcmpSequenceCapabilityV1,
    WorkerIcmpSequenceSharedV1, replay_core, validate_range,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::RelayReplyRestorationAuthorityV1;
use crate::flow_state::RelayReplyStorageAuthorityV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::io;
use std::sync::atomic::Ordering;

#[derive(Debug)]
#[must_use = "admitted request-sequence evidence must be consumed by its reply or discarded"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct AdmittedReplySequenceV1 {
    flow_owner: u64,
    receive_generation: u64,
    replay_index: usize,
    session_id: SessionId,
    sequence: u16,
}

pub(super) trait ReplySequenceBindingStateV1 {
    fn flow_owner(&self) -> u64;
    fn receive_generation(&self) -> u64;
    fn replay_session(&self, index: usize) -> Option<SessionId>;
    fn replay_index(&self, session: SessionId) -> Option<usize>;
}

pub(crate) fn bind_admitted_reply_sequence(
    capability: &WorkerIcmpSequenceCapabilityV1,
    icmp: &IcmpPayloadMeta,
) -> Result<AdmittedReplySequenceV1, SequenceAdmissionError> {
    AdmittedReplySequenceV1::bind(&**capability.rx, icmp.session_id(), icmp.seq())
}

impl AdmittedReplySequenceV1 {
    pub(super) fn bind<State: ReplySequenceBindingStateV1>(
        state: &State,
        session_id: SessionId,
        sequence: u16,
    ) -> Result<Self, SequenceAdmissionError> {
        let receive_generation = state.receive_generation();
        let replay_index = state
            .replay_index(session_id)
            .ok_or(SequenceAdmissionError::WrongSession)?;
        if state.receive_generation() != receive_generation
            || state.replay_session(replay_index) != Some(session_id)
        {
            return Err(SequenceAdmissionError::WrongSession);
        }
        Ok(Self {
            flow_owner: state.flow_owner(),
            receive_generation,
            replay_index,
            session_id,
            sequence,
        })
    }

    pub(super) fn consume_for_reply(
        self,
        capability: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<(SessionId, u16), SequenceAdmissionError> {
        if capability.tx.flow_owner.get() != self.flow_owner {
            return Err(SequenceAdmissionError::WrongSession);
        }
        self.consume(&**capability.rx)
    }

    pub(super) fn consume<State: ReplySequenceBindingStateV1>(
        self,
        state: &State,
    ) -> Result<(SessionId, u16), SequenceAdmissionError> {
        if state.flow_owner() != self.flow_owner
            || state.receive_generation() != self.receive_generation
            || state.replay_session(self.replay_index) != Some(self.session_id)
        {
            return Err(SequenceAdmissionError::WrongSession);
        }
        Ok((self.session_id, self.sequence))
    }
}

#[cfg(test)]
pub(crate) fn admitted_reply_sequence_for_relay_test(marker: u64) -> AdmittedReplySequenceV1 {
    AdmittedReplySequenceV1 {
        flow_owner: marker.saturating_add(1),
        receive_generation: marker,
        replay_index: marker as usize,
        session_id: SessionId::new(marker.saturating_add(1)).expect("relay fixture session"),
        sequence: marker as u16,
    }
}

#[cfg(test)]
pub(crate) fn relay_marker_for_test(origin: AdmittedReplySequenceV1) -> u64 {
    origin.receive_generation
}

impl AdmittedReplySequenceV1 {
    pub(crate) fn into_relay_words(self, authority: RelayReplyStorageAuthorityV1) -> [u64; 5] {
        let _authority_size = std::mem::size_of_val(&authority);
        [
            self.flow_owner,
            self.receive_generation,
            self.replay_index as u64,
            self.session_id.get(),
            u64::from(self.sequence),
        ]
    }

    pub(crate) fn from_relay_words(
        words: [u64; 5],
        authority: RelayReplyRestorationAuthorityV1,
    ) -> Option<Self> {
        let _authority_size = std::mem::size_of_val(&authority);
        Some(Self {
            flow_owner: std::num::NonZeroU64::new(words[0])?.get(),
            receive_generation: words[1],
            replay_index: usize::try_from(words[2]).ok()?,
            session_id: SessionId::new(words[3])?,
            sequence: u16::try_from(words[4]).ok()?,
        })
    }
}

pub(crate) fn admit_inbound_sequence(
    capability: &WorkerIcmpSequenceCapabilityV1,
    icmp: &IcmpPayloadMeta,
    catchup_window: Option<usize>,
) -> Result<(), SequenceAdmissionError> {
    let Some(replay) = capability
        .rx
        .receive_windows
        .iter()
        .find(|window| window.session_id() == Some(icmp.session_id()))
    else {
        let reason = if capability.rx.active_session.load(Ordering::Acquire) == 0 {
            SequenceAdmissionError::InactiveSession
        } else {
            SequenceAdmissionError::WrongSession
        };
        return Err(reason);
    };

    if let Some(catchup_window) = catchup_window
        && let Err(reason) =
            validate_range(capability, icmp.session_id(), icmp.seq(), catchup_window)
    {
        let reason = match reason {
            SequenceRangeRejection::Future => {
                capability.count_replay_future();
                SequenceAdmissionError::FutureSync
            }
            SequenceRangeRejection::Stale => {
                capability.count_replay_stale();
                SequenceAdmissionError::StaleSync
            }
        };
        return Err(reason);
    }

    match replay.admit(icmp.session_id(), icmp.seq()) {
        replay_core::ReplayAdmissionV1::Admitted => Ok(()),
        replay_core::ReplayAdmissionV1::Duplicate => {
            capability.count_replay_duplicate();
            Err(SequenceAdmissionError::Duplicate)
        }
        replay_core::ReplayAdmissionV1::WrongSession => Err(SequenceAdmissionError::WrongSession),
        replay_core::ReplayAdmissionV1::OutOfRange => {
            capability.count_replay_stale();
            Err(SequenceAdmissionError::StaleReplay)
        }
    }
}

/// A response must name an actual successful request, not merely a sequence
/// below the allocation high-water mark. Pending backend finality must not
/// consume the replay winner: the worker retains the complete packet owner.
pub(crate) fn admit_reply_sequence(
    capability: &WorkerIcmpSequenceCapabilityV1,
    icmp: &IcmpPayloadMeta,
    catchup_window: Option<usize>,
) -> Result<(), SequenceAdmissionError> {
    if !capability
        .rx
        .receive_windows
        .iter()
        .any(|window| window.session_id() == Some(icmp.session_id()))
    {
        return Err(
            if capability.rx.active_session.load(Ordering::Acquire) == 0 {
                SequenceAdmissionError::InactiveSession
            } else {
                SequenceAdmissionError::WrongSession
            },
        );
    }
    if let Some(window) = catchup_window {
        validate_range(capability, icmp.session_id(), icmp.seq(), window).map_err(|reason| {
            match reason {
                SequenceRangeRejection::Future => {
                    capability.count_replay_future();
                    SequenceAdmissionError::FutureSync
                }
                SequenceRangeRejection::Stale => {
                    capability.count_replay_stale();
                    SequenceAdmissionError::StaleSync
                }
            }
        })?;
    }
    super::sequence_error::validate_request_submission(capability, icmp.session_id(), icmp.seq())?;
    admit_inbound_sequence(capability, icmp, catchup_window)
}

pub(crate) fn unregister_receive_candidate_under(
    transition: &ClientFlowTransactionV1<'_>,
    shared: &WorkerIcmpSequenceSharedV1,
    session_id: SessionId,
) -> bool {
    if transition.assert_current().is_err() {
        fatal_invariant_or_shutdown_static(
            "receive replay cancellation lost its drained flow transaction",
        );
    }
    if shared.rx.active_session.load(Ordering::Acquire) == session_id.get() {
        return false;
    }
    let Some(window) = shared
        .rx
        .receive_windows
        .iter()
        .find(|window| window.session_id() == Some(session_id))
    else {
        return false;
    };
    let Ok(drain) =
        replay_core::ReplayDrainPermitV1::from_flow_transaction(transition, &window.replay)
    else {
        return false;
    };
    let vacant = drain
        .bind_retirement(session_id)
        .execute()
        .unwrap_or_else(|()| {
            fatal_invariant_or_shutdown_static(
                "receive replay candidate retirement lost physical ownership",
            )
        });
    window.publish_role(super::RECEIVE_REPLAY_VACANT);
    vacant.terminalize();
    true
}

/// Armed ownership of one receive replay candidate. Normal rejection consumes
/// `rollback`; armed Drop retains the entry and emits fixed fatal evidence.
#[must_use = "receive-candidate registration must commit or unregister exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReceiveCandidateRegistrationV1<'transaction, 'flow, 'state> {
    _transaction: std::marker::PhantomData<&'transaction ClientFlowTransactionV1<'flow>>,
    shared: &'state WorkerIcmpSequenceSharedV1,
    rollback: std::mem::ManuallyDrop<Option<replay_core::ReplayBoundPermitV1<'state>>>,
    committed: bool,
}

impl ReceiveCandidateRegistrationV1<'_, '_, '_> {
    pub(crate) fn commit(mut self) {
        // `None` is sealed evidence that this exact transaction observed an
        // already-registered candidate.  Committing that observation must not
        // demand, fabricate, or release the permit owned by the first
        // registration.
        if let Some(bound) = self.rollback.take() {
            bound.terminalize();
        }
        self.committed = true;
    }

    pub(crate) fn rollback(mut self) {
        if let Some(bound) = self.rollback.take() {
            if self.shared.rx.active_session.load(Ordering::Acquire) == bound.session() {
                fatal_invariant_or_shutdown_static(
                    "receive replay registration could not roll back its exact candidate",
                );
            }
            let Some(window) = self.shared.rx.receive_windows.iter().find(|window| {
                window
                    .session_id()
                    .is_some_and(|session| session.get() == bound.session())
            }) else {
                fatal_invariant_or_shutdown_static(
                    "receive replay registration lost its exact candidate",
                )
            };
            let vacant = bound.bind_retirement().execute().unwrap_or_else(|()| {
                fatal_invariant_or_shutdown_static(
                    "receive replay registration could not retire its exact candidate",
                )
            });
            window.publish_role(super::RECEIVE_REPLAY_VACANT);
            vacant.terminalize();
        }
        self.committed = true;
    }
}

impl Drop for ReceiveCandidateRegistrationV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-admission-receivecandidateregistration-drop|drop"]
    fn drop(&mut self) {
        if !self.committed {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(7));
        }
    }
}

pub(crate) fn prepare_receive_candidate_registration<'transaction, 'flow, 'state>(
    transition: &'transaction ClientFlowTransactionV1<'flow>,
    shared: &'state WorkerIcmpSequenceSharedV1,
    session_id: SessionId,
) -> io::Result<ReceiveCandidateRegistrationV1<'transaction, 'flow, 'state>> {
    transition
        .assert_current()
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let rollback = if shared
        .rx
        .receive_windows
        .iter()
        .any(|window| window.session_id() == Some(session_id))
    {
        None
    } else {
        let window = shared
            .rx
            .receive_windows
            .iter()
            .find(|window| window.role() == super::RECEIVE_REPLAY_VACANT)
            .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
        let drain =
            replay_core::ReplayDrainPermitV1::from_flow_transaction(transition, &window.replay)
                .map_err(|()| io::Error::from(io::ErrorKind::PermissionDenied))?;
        let bound = drain
            .bind_identity(session_id)
            .execute()
            .map_err(|()| io::Error::from(io::ErrorKind::AlreadyExists))?;
        window.publish_role(super::RECEIVE_REPLAY_CANDIDATE);
        Some(bound)
    };
    Ok(ReceiveCandidateRegistrationV1 {
        _transaction: std::marker::PhantomData,
        shared,
        rollback: std::mem::ManuallyDrop::new(rollback),
        committed: false,
    })
}

pub(crate) fn retain_admitted_receive_sessions(
    transition: &ClientFlowTransactionV1<'_>,
    shared: &WorkerIcmpSequenceSharedV1,
    admission: SessionAdmissionSnapshot,
) {
    retain_admitted_receive_sessions_inner(transition, &shared.rx, admission);
}

pub(super) fn retain_admitted_receive_sessions_on_capability(
    transition: &ClientFlowTransactionV1<'_>,
    capability: &WorkerIcmpSequenceCapabilityV1,
    admission: SessionAdmissionSnapshot,
) {
    retain_admitted_receive_sessions_inner(transition, capability.rx(), admission);
}

fn retain_admitted_receive_sessions_inner(
    transition: &ClientFlowTransactionV1<'_>,
    receive: &super::IcmpSequenceRxArenaV1,
    admission: SessionAdmissionSnapshot,
) {
    if transition.assert_current().is_err() {
        fatal_invariant_or_shutdown_static(
            "receive replay retirement lost its drained flow transaction",
        );
    }
    for window in &receive.receive_windows {
        if window.role() == RECEIVE_REPLAY_ACTIVE {
            continue;
        }
        let Some(session_id) = window.session_id() else {
            continue;
        };
        if admission.contains(session_id) {
            continue;
        } else {
            window
                .retire_drained(transition, session_id)
                .unwrap_or_else(|()| {
                    fatal_invariant_or_shutdown_static(
                        "receive replay draining retirement lost physical ownership",
                    )
                });
        }
    }
}

pub(crate) fn activate_receive_session(
    transition: &ClientFlowTransactionV1<'_>,
    shared: &WorkerIcmpSequenceSharedV1,
    session_id: SessionId,
) {
    activate_receive_session_inner(transition, &shared.rx, session_id);
}

pub(super) fn activate_receive_session_on_capability(
    transition: &ClientFlowTransactionV1<'_>,
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) {
    activate_receive_session_inner(transition, capability.rx(), session_id);
}

fn activate_receive_session_inner(
    transition: &ClientFlowTransactionV1<'_>,
    receive: &super::IcmpSequenceRxArenaV1,
    session_id: SessionId,
) {
    let current_session = SessionId::new(receive.active_session.load(Ordering::Acquire));
    if current_session != Some(session_id) {
        if let Some(current) = current_session
            && let Some(window) = receive
                .receive_windows
                .iter()
                .find(|window| window.session_id() == Some(current))
        {
            window.publish_role(RECEIVE_REPLAY_DRAINING);
        }
        let active = receive
            .receive_windows
            .iter()
            .find(|window| window.session_id() == Some(session_id))
            .or_else(|| {
                receive
                    .receive_windows
                    .iter()
                    .find(|window| window.role() == super::RECEIVE_REPLAY_VACANT)
                    .filter(|window| {
                        let Ok(drain) = replay_core::ReplayDrainPermitV1::from_flow_transaction(
                            transition,
                            &window.replay,
                        ) else {
                            return false;
                        };
                        let Ok(bound) = drain.bind_identity(session_id).execute() else {
                            return false;
                        };
                        bound.terminalize();
                        window.publish_role(super::RECEIVE_REPLAY_CANDIDATE);
                        true
                    })
            });
        let Some(active) = active else {
            fatal_invariant_or_shutdown_static(
                "ICMP receive session activation exhausted physical replay ownership",
            )
        };
        active.publish_role(RECEIVE_REPLAY_ACTIVE);
        receive
            .active_session
            .store(session_id.get(), Ordering::Release);
    }
}
