#[cfg(not(any(unix, windows)))]
use crate::runtime_io::acknowledge_unavailable_target_input;
use crate::socket_reality::evidence::{
    CallResult, OsErrorEvidence, RawReceiveEvidence, RealityEvidence,
};
use crate::socket_reality::requirement::RealityRequirement;
use crate::socket_reality::verify::creation::production_creation_policy;
use crate::socket_reality::verify::implementation::verify_observation;
use crate::socket_reality::verify::model::{
    RealityCaseTerminalResultV1, VerificationError, VerificationErrorKind, VerifiedReality,
};
use pkthere_socket_policy::v1::SocketCreationFailureClass;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    WSAEAFNOSUPPORT, WSAEMFILE, WSAENOBUFS, WSAEPROTONOSUPPORT, WSAEPROTOTYPE, WSAESOCKTNOSUPPORT,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CollectionAvailability {
    Executed,
    AuthoritativeUnavailable(SocketCreationFailureClass),
    FallbackExecuted(SocketCreationFailureClass),
    Failed(SocketCreationFailureClass),
}

pub fn verify_requirement(
    requirement: RealityRequirement,
    evidence: &RealityEvidence,
) -> Result<VerifiedReality, VerificationError> {
    let case = requirement.case;
    let creation_policy = production_creation_policy(case);
    let creation_error = primary_creation_error(evidence)?;
    let executed_fallback = matches!(
        evidence,
        RealityEvidence::RawReceive(RawReceiveEvidence::FallbackExecuted { .. })
    );
    let collection = match creation_error {
        Some(error) => match classify_creation_failure(error) {
            failure_class @ (SocketCreationFailureClass::UnsupportedCandidate
            | SocketCreationFailureClass::UnavailableInCurrentExecutionDomain
            | SocketCreationFailureClass::PermissionDenied) => {
                if executed_fallback {
                    CollectionAvailability::FallbackExecuted(failure_class)
                } else {
                    CollectionAvailability::AuthoritativeUnavailable(failure_class)
                }
            }
            failure_class => CollectionAvailability::Failed(failure_class),
        },
        None => CollectionAvailability::Executed,
    };
    let fallback_accepts = match collection {
        CollectionAvailability::FallbackExecuted(failure_class) => {
            case.socket_create_spec() == creation_policy.primary
                && creation_policy.fallback.is_some_and(|fallback| {
                    fallback.from == creation_policy.primary
                        && fallback.permits(failure_class)
                        && fallback_spec(evidence) == Some(fallback.to)
                })
        }
        CollectionAvailability::Executed
        | CollectionAvailability::AuthoritativeUnavailable(_)
        | CollectionAvailability::Failed(_) => false,
    };
    classify_availability(fallback_accepts, collection).map_err(|kind| VerificationError {
        kind,
        message: creation_error.map_or_else(
            || format!("availability contradiction for {case:?}"),
            |os_error| {
                format!(
                    "socket creation for {:?} failed with OS evidence: {}",
                    case, os_error.message
                )
            },
        ),
    })?;
    let terminal_result = match collection {
        CollectionAvailability::Executed => RealityCaseTerminalResultV1::ExecutedPass,
        CollectionAvailability::AuthoritativeUnavailable(failure_class) => {
            RealityCaseTerminalResultV1::Unavailable {
                failure_class,
                os_code: creation_error.and_then(|error| error.raw_os_error),
                failed_stage: "socket-create-primary",
            }
        }
        CollectionAvailability::FallbackExecuted(primary_failure) => {
            RealityCaseTerminalResultV1::FallbackExecuted {
                primary_failure,
                primary_os_code: creation_error.and_then(|error| error.raw_os_error),
                fallback_spec: fallback_spec(evidence)
                    .expect("verified fallback evidence has spec"),
                fallback_evidence: "production-forwarder",
            }
        }
        CollectionAvailability::Failed(_) => unreachable!("failed collection was rejected"),
    };
    let mut verified = verify_observation(
        case,
        evidence,
        matches!(
            collection,
            CollectionAvailability::AuthoritativeUnavailable(_)
        )
        .then_some(creation_error)
        .flatten(),
        terminal_result,
    )?;
    verified.terminal_result =
        project_capability_terminal(case.operation, &verified.facts, verified.terminal_result);
    Ok(verified)
}

fn project_capability_terminal(
    operation: crate::socket_reality::case::RealityOperation,
    facts: &crate::socket_reality::verify::model::DerivedFacts,
    terminal: RealityCaseTerminalResultV1,
) -> RealityCaseTerminalResultV1 {
    use crate::socket_reality::case::RealityOperation;
    use crate::socket_reality::verify::model::DerivedFacts;

    if operation != RealityOperation::ReusePortFanout
        || !matches!(terminal, RealityCaseTerminalResultV1::ExecutedPass)
    {
        return terminal;
    }
    let DerivedFacts::ReusePortFanout {
        kernel_flow_affinity_required,
        ..
    } = facts
    else {
        return RealityCaseTerminalResultV1::ExecutedFail {
            failed_stage: "kernel-flow-affinity-fact",
        };
    };
    if *kernel_flow_affinity_required {
        terminal
    } else {
        RealityCaseTerminalResultV1::Unavailable {
            failure_class: SocketCreationFailureClass::UnavailableInCurrentExecutionDomain,
            os_code: None,
            failed_stage: "kernel-flow-affinity-policy",
        }
    }
}

pub(super) fn classify_availability(
    production_fallback_accepts: bool,
    collection: CollectionAvailability,
) -> Result<(), VerificationErrorKind> {
    match (production_fallback_accepts, collection) {
        (_, CollectionAvailability::Executed)
        | (_, CollectionAvailability::AuthoritativeUnavailable(_))
        | (true, CollectionAvailability::FallbackExecuted(_)) => Ok(()),
        (false, CollectionAvailability::FallbackExecuted(_)) => {
            Err(VerificationErrorKind::PolicyCapabilityContradiction)
        }
        (_, CollectionAvailability::Failed(_)) => Err(VerificationErrorKind::EvidenceMismatch),
    }
}

pub(crate) fn classify_creation_failure(error: &OsErrorEvidence) -> SocketCreationFailureClass {
    if unsupported_candidate(error) {
        return SocketCreationFailureClass::UnsupportedCandidate;
    }
    match error.kind {
        std::io::ErrorKind::PermissionDenied => SocketCreationFailureClass::PermissionDenied,
        std::io::ErrorKind::Interrupted => SocketCreationFailureClass::TransientInterrupted,
        std::io::ErrorKind::OutOfMemory => SocketCreationFailureClass::ResourceExhausted,
        std::io::ErrorKind::InvalidInput => SocketCreationFailureClass::InvalidSpecification,
        std::io::ErrorKind::Unsupported => {
            SocketCreationFailureClass::UnavailableInCurrentExecutionDomain
        }
        _ if resource_exhausted(error) => SocketCreationFailureClass::ResourceExhausted,
        _ => SocketCreationFailureClass::Unexpected,
    }
}

#[cfg(unix)]
fn unsupported_candidate(error: &OsErrorEvidence) -> bool {
    matches!(
        error.raw_os_error,
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ESOCKTNOSUPPORT | libc::EPROTOTYPE)
    )
}

#[cfg(windows)]
fn unsupported_candidate(error: &OsErrorEvidence) -> bool {
    matches!(
        error.raw_os_error,
        Some(WSAEAFNOSUPPORT | WSAEPROTONOSUPPORT | WSAEPROTOTYPE | WSAESOCKTNOSUPPORT)
    )
}

#[cfg(not(any(unix, windows)))]
fn unsupported_candidate(error: &OsErrorEvidence) -> bool {
    unavailable_platform_os_error(error)
}

#[cfg(unix)]
fn resource_exhausted(error: &OsErrorEvidence) -> bool {
    matches!(
        error.raw_os_error,
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
    )
}

#[cfg(windows)]
fn resource_exhausted(error: &OsErrorEvidence) -> bool {
    matches!(error.raw_os_error, Some(WSAEMFILE | WSAENOBUFS))
}

#[cfg(not(any(unix, windows)))]
fn resource_exhausted(error: &OsErrorEvidence) -> bool {
    unavailable_platform_os_error(error)
}

#[cfg(not(any(unix, windows)))]
fn unavailable_platform_os_error(error: &OsErrorEvidence) -> bool {
    acknowledge_unavailable_target_input(error);
    false
}

pub(super) fn primary_creation_error(
    evidence: &RealityEvidence,
) -> Result<Option<&OsErrorEvidence>, VerificationError> {
    if let RealityEvidence::SocketDisconnect(evidence) = evidence {
        return Ok(match &evidence.attempt {
            CallResult::Ok(_) => None,
            CallResult::OsError(error) => Some(error),
        });
    }
    let direct = match evidence {
        RealityEvidence::DatagramReceive(evidence) => Some((&evidence.direct, None)),
        RealityEvidence::ServingReceiveError(evidence) => Some((&evidence.direct, None)),
        RealityEvidence::DatagramDisconnect(_) => None,
        RealityEvidence::SocketDisconnect(_) => None,
        RealityEvidence::ConnectedFilter(evidence) => Some((&evidence.direct, None)),
        RealityEvidence::IcmpDgram(evidence) => Some((&evidence.direct, Some(evidence.socket))),
        RealityEvidence::IcmpDgramSharedId(evidence) => Some((&evidence.direct, None)),
        RealityEvidence::ReusePortFanout(_) | RealityEvidence::ListenerOwnerReplacement(_) => None,
        RealityEvidence::RawReceive(RawReceiveEvidence::Direct { direct, socket }) => {
            Some((direct, Some(*socket)))
        }
        RealityEvidence::RawReceive(RawReceiveEvidence::FallbackExecuted {
            primary,
            primary_socket,
            ..
        }) => Some((primary, Some(*primary_socket))),
        RealityEvidence::RawFourId(_) | RealityEvidence::Lifecycle(_) => None,
    };
    let Some((direct, selected_socket)) = direct else {
        return Ok(None);
    };
    let socket = if let Some(socket_id) = selected_socket {
        direct.socket(socket_id).ok_or_else(|| VerificationError {
            kind: VerificationErrorKind::EvidenceMismatch,
            message: format!("primary creation evidence omitted socket {socket_id:?}"),
        })?
    } else {
        let Some(socket) = direct.sockets.first() else {
            return Ok(None);
        };
        socket
    };
    Ok(match &socket.create.result {
        CallResult::Ok(()) => None,
        CallResult::OsError(error) => Some(error),
    })
}

fn fallback_spec(
    evidence: &RealityEvidence,
) -> Option<pkthere_socket_policy::v1::SocketCreateSpec> {
    match evidence {
        RealityEvidence::RawReceive(RawReceiveEvidence::FallbackExecuted {
            fallback_spec, ..
        }) => Some(*fallback_spec),
        _ => None,
    }
}

#[cfg(test)]
mod capability_projection_tests {
    use super::project_capability_terminal;
    use crate::socket_reality::case::RealityOperation;
    use crate::socket_reality::verify::model::{DerivedFacts, RealityCaseTerminalResultV1};

    fn fanout_facts(kernel_flow_affinity_required: bool) -> DerivedFacts {
        DerivedFacts::ReusePortFanout {
            receiver_count: 3,
            received_flow_counts: vec![3, 2, 3],
            kernel_flow_affinity_required,
        }
    }

    #[test]
    fn generic_reuse_success_cannot_select_kernel_flow_affinity_semantics() {
        let terminal = project_capability_terminal(
            RealityOperation::ReusePortFanout,
            &fanout_facts(false),
            RealityCaseTerminalResultV1::ExecutedPass,
        );
        assert!(matches!(
            terminal,
            RealityCaseTerminalResultV1::Unavailable {
                failed_stage: "kernel-flow-affinity-policy",
                ..
            }
        ));
    }

    #[test]
    fn measured_affinity_distribution_retains_its_executed_terminal() {
        let terminal = project_capability_terminal(
            RealityOperation::ReusePortFanout,
            &fanout_facts(true),
            RealityCaseTerminalResultV1::ExecutedPass,
        );
        assert_eq!(terminal, RealityCaseTerminalResultV1::ExecutedPass);
    }

    #[test]
    fn failed_reuse_probe_is_never_downgraded_when_affinity_is_unavailable() {
        let terminal = project_capability_terminal(
            RealityOperation::ReusePortFanout,
            &fanout_facts(false),
            RealityCaseTerminalResultV1::ExecutedFail {
                failed_stage: "measured-packet-conservation",
            },
        );
        assert_eq!(
            terminal,
            RealityCaseTerminalResultV1::ExecutedFail {
                failed_stage: "measured-packet-conservation",
            }
        );
    }
}
