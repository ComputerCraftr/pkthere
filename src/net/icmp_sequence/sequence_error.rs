use super::completion_reply_wait::ReplyWaitRegistrationV1;
use super::{
    DataSequenceEvidenceState, IcmpPayloadMeta, RekeyRequired, SessionId,
    WorkerIcmpSequenceCapabilityV1, send_completion,
};
use crate::flow_state::WorkerCommandWakeRegistrationV1;
use std::fmt;
use std::io;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SequenceRejectionCounters {
    pub(crate) future: u64,
    pub(crate) stale: u64,
    pub(crate) duplicate: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SequenceRangeRejection {
    Future,
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SequenceAdmissionError {
    InactiveSession,
    WrongSession,
    FutureSync,
    StaleSync,
    StaleReplay,
    Duplicate,
    UnexpectedEventKind,
    SubmissionPending,
    RequestNotSubmitted,
}

impl fmt::Display for SequenceAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InactiveSession => "ICMP data cannot establish a receive session",
            Self::WrongSession => {
                "ICMP tunnel frame does not belong to an active or draining receive session"
            }
            Self::FutureSync => "ICMP sync mode: future reply sequence",
            Self::StaleSync => "ICMP sync mode: stale reply sequence",
            Self::StaleReplay => "ICMP tunnel sequence is older than the replay window",
            Self::Duplicate => "duplicate ICMP tunnel sequence",
            Self::UnexpectedEventKind => "sequence admission received a non-data protocol event",
            Self::SubmissionPending => "request backend completion is not published yet",
            Self::RequestNotSubmitted => "reply has no exact successful request submission",
        })
    }
}

pub(crate) fn validate_request_submission(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
    sequence: u16,
) -> Result<(), SequenceAdmissionError> {
    let request = session_id.request_session_id().unwrap_or(session_id);
    let (window, expected_session) = capability
        .tx
        .transmit_windows
        .iter()
        .find(|window| window.session_id() == Some(request))
        .map(|window| (window, request))
        .or_else(|| {
            capability
                .tx
                .transmit_windows
                .iter()
                .find(|window| window.session_id() == Some(session_id))
                .map(|window| (window, session_id))
        })
        .ok_or(SequenceAdmissionError::WrongSession)?;
    validate_request_terminal(window.data_evidence(expected_session, sequence))
}

pub(super) fn validate_request_terminal(
    evidence: DataSequenceEvidenceState,
) -> Result<(), SequenceAdmissionError> {
    match evidence {
        DataSequenceEvidenceState::Sent => Ok(()),
        DataSequenceEvidenceState::InFlight => Err(SequenceAdmissionError::SubmissionPending),
        DataSequenceEvidenceState::Unknown => Err(SequenceAdmissionError::RequestNotSubmitted),
    }
}

pub(crate) fn register_pending_reply_completion(
    capability: &WorkerIcmpSequenceCapabilityV1,
    icmp: &IcmpPayloadMeta,
    target: &WorkerCommandWakeRegistrationV1<'_>,
) -> ReplyWaitRegistrationV1 {
    let response = icmp.session_id();
    let request = response.request_session_id().unwrap_or(response);
    let Some(window) = capability
        .tx
        .transmit_windows
        .iter()
        .find(|window| window.session_id() == Some(request))
        .or_else(|| {
            capability
                .tx
                .transmit_windows
                .iter()
                .find(|window| window.session_id() == Some(response))
        })
    else {
        return ReplyWaitRegistrationV1::RecheckTerminal;
    };
    window
        .completion_window
        .register_reply_wait(request, response, icmp.seq(), target)
}

impl std::error::Error for SequenceAdmissionError {}

#[inline]
pub(crate) fn take_rekey_required(error: io::Error) -> Result<RekeyRequired, io::Error> {
    error.downcast::<RekeyRequired>()
}

#[inline]
pub(crate) fn outbound_session_rekey_requirement(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
) -> Option<RekeyRequired> {
    capability
        .tx
        .transmit_windows
        .iter()
        .find(|session| session.session_id() == Some(session_id))
        .filter(|session| session.status() != send_completion::TransmitSessionStatus::Active)
        .map(|_| RekeyRequired::for_authority(capability.tx.authority_id, session_id))
}

pub(super) fn validate_range(
    capability: &WorkerIcmpSequenceCapabilityV1,
    session_id: SessionId,
    icmp_seq: u16,
    catchup_window: usize,
) -> Result<(), SequenceRangeRejection> {
    let direct = capability
        .tx
        .transmit_windows
        .iter()
        .find(|session| session.session_id() == Some(session_id));
    let request = session_id.request_session_id().and_then(|request| {
        capability
            .tx
            .transmit_windows
            .iter()
            .find(|session| session.session_id() == Some(request))
    });
    let Some(latest_seq) = direct
        .or(request)
        .and_then(|session| session.latest_published())
    else {
        return Err(SequenceRangeRejection::Stale);
    };
    validate_reply_lag(latest_seq, icmp_seq, catchup_window)
}

pub(super) fn validate_reply_lag(
    latest_seq: u16,
    icmp_seq: u16,
    catchup_window: usize,
) -> Result<(), SequenceRangeRejection> {
    if icmp_seq <= latest_seq {
        let lag = usize::from(latest_seq - icmp_seq);
        return (lag <= catchup_window)
            .then_some(())
            .ok_or(SequenceRangeRejection::Stale);
    }
    Err(SequenceRangeRejection::Future)
}
