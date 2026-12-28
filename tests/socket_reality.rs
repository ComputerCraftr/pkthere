use pkthere_test_support::socket_reality::case::RealityCase;
use pkthere_test_support::socket_reality::requirement::{
    CollectionAuthority, RealityProfile, RealityRequirement, requirements,
};
use pkthere_test_support::socket_reality::verify::{DerivedFacts, RealityCaseTerminalResultV1};
use pkthere_test_support::socket_reality::{collect, diagnostic, verify};
use pkthere_wire::SupportedProtocol;
use socket2::Protocol;
#[cfg(windows)]
use socket2::SockAddr;
use socket2::{Domain, Socket, Type};
use std::collections::BTreeSet;
#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
#[ignore = "the RAW privilege boundary is measured in the canonical unprivileged platform phase"]
#[doc = "pkthere-release|unprivileged-raw-privilege-boundary|PRIVILEGE-ISOLATION-001|platform-reality|pkthere|--test|socket_reality|socket-reality-test|capability-runtime|true|windows-restricted|native|-"]
fn unprivileged_raw_privilege_boundary_is_enforced() {
    assert_unprivileged_raw_privilege_boundary();
}

#[cfg(unix)]
fn assert_unprivileged_raw_privilege_boundary() {
    for (domain, protocol) in [
        (Domain::IPV4, Protocol::ICMPV4),
        (Domain::IPV6, Protocol::ICMPV6),
    ] {
        let error = Socket::new(domain, Type::RAW, Some(protocol))
            .err()
            .unwrap_or_else(|| panic!("unprivileged process unexpectedly opened {domain:?} RAW"));
        assert!(
            matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
            "unprivileged {domain:?} RAW creation failed for a non-privilege reason: {error}"
        );
        eprintln!(
            "socket-unprivileged-raw-boundary stage=creation domain={domain:?} kind={:?} os_code={:?}",
            error.kind(),
            error.raw_os_error()
        );
    }
}

#[cfg(windows)]
fn assert_unprivileged_raw_privilege_boundary() {
    // Match the application's bootstrap probe exactly. A denied protocol-zero
    // capture socket does not establish that an ICMP RAW socket is denied.
    let error = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
        .err()
        .unwrap_or_else(|| panic!("unprivileged process unexpectedly created IPv4 RAW ICMP"));
    require_permission_denied("IPv4 RAW ICMP creation", &error);

    let specification = pkthere_socket_policy::v1::socket_create_spec(
        pkthere_socket_policy::v1::SocketCreationPath::WindowsProtocolZeroCapture,
        SupportedProtocol::ICMP,
        Domain::IPV4,
    );
    let socket = match Socket::new(
        specification.domain,
        specification.socket_type,
        specification.protocol,
    ) {
        Ok(socket) => socket,
        Err(error) => {
            require_permission_denied("protocol-zero RAW creation", &error);
            return;
        }
    };
    let address = SockAddr::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    if let Err(error) = socket.bind(&address) {
        require_permission_denied("protocol-zero interface bind", &error);
        return;
    }
    let error = collect::configure_protocol_zero_capture(&socket)
        .err()
        .unwrap_or_else(|| panic!("unprivileged process unexpectedly enabled SIO_RCVALL"));
    require_permission_denied("SIO_RCVALL", &error);
}

#[cfg(windows)]
fn require_permission_denied(stage: &str, error: &io::Error) {
    assert_eq!(
        error.raw_os_error(),
        Some(windows_sys::Win32::Networking::WinSock::WSAEACCES),
        "unprivileged {stage} failed without the reviewed Winsock access-denied code: {error}"
    );
    eprintln!(
        "socket-unprivileged-raw-boundary stage={stage} kind={:?} os_code={:?}",
        error.kind(),
        error.raw_os_error()
    );
}

#[test]
#[ignore = "native unprivileged socket reality runs through the canonical platform lifecycle"]
#[doc = "pkthere-release|unprivileged-udp-socket-reality|UNPRIVILEGED-REALITY-001|platform-reality|pkthere|--test|socket_reality|socket-reality-test|capability-runtime|true|windows-restricted|native|-"]
fn udp_reality_matches_policy() {
    for domain in [Domain::IPV4, Domain::IPV6] {
        collect::route_probe_bind_before_connect_required(domain).unwrap_or_else(|error| {
            panic!("collect route-probe bind reality for {domain:?}: {error}")
        });
    }
    run_requirements(RealityProfile::Native, |case| {
        case.protocol == SupportedProtocol::UDP && !case.operation.uses_forwarder_lifecycle()
    });
}

#[test]
#[ignore = "native UDP lifecycle reality runs through the canonical pre-privilege platform phase"]
#[doc = "pkthere-release|native-udp-lifecycle-reality|PLAT-UDP-LIFECYCLE-001|platform-reality|pkthere|--test|socket_reality|socket-reality-test|capability-runtime|true|native-base|native|-"]
fn udp_lifecycle_reality_matches_policy() {
    run_requirements(RealityProfile::Native, |case| {
        case.protocol == SupportedProtocol::UDP && case.operation.uses_forwarder_lifecycle()
    });
}

#[test]
#[ignore = "native unprivileged socket reality runs through the canonical platform lifecycle"]
#[doc = "pkthere-release|unprivileged-icmp-dgram-socket-reality|UNPRIVILEGED-REALITY-001|platform-reality|pkthere|--test|socket_reality|socket-reality-test|capability-runtime|true|windows-restricted|native|-"]
fn icmp_dgram_reality_matches_policy() {
    let required_cases = matching_requirements(RealityProfile::Native, |case| {
        case.protocol == SupportedProtocol::ICMP && case.socket_type == Type::DGRAM
    });
    assert!(
        !required_cases.is_empty(),
        "every native platform requires ICMP DGRAM creation evidence"
    );
    run_requirements(RealityProfile::Native, |case| {
        case.protocol == SupportedProtocol::ICMP && case.socket_type == Type::DGRAM
    });
}

#[test]
#[ignore = "privileged RAW socket reality runs explicitly after platform capability setup"]
#[doc = "pkthere-release|raw-socket-reality|PLAT-RAW-REALITY-001|platform-reality|pkthere|--test|socket_reality|socket-reality-test|capability-runtime|true|native-base|native|-"]
fn raw_icmp_forwarder_packet_dump_matches_policy() {
    assert!(
        pkthere_test_support::runtime_capability::raw_icmp_socket_io(),
        "privileged RAW socket reality requires explicit enablement and platform RAW socket support"
    );
    run_requirements(RealityProfile::Privileged, |case| {
        case.protocol == SupportedProtocol::ICMP && case.socket_type == Type::RAW
    });
}

fn run_requirements(profile: RealityProfile, include: impl Fn(RealityCase) -> bool) {
    let selected = matching_requirements(profile, include);
    assert!(
        !selected.is_empty(),
        "socket reality selection must contain at least one authoritative requirement"
    );
    let expected_count = selected.len();
    let identities = selected
        .iter()
        .map(|requirement| {
            format!(
                "{}|{:?}|{}",
                requirement.coverage_owner,
                requirement.case,
                requirement.case.operation.wire_name()
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        identities.len(),
        expected_count,
        "socket reality inventory contains duplicate authoritative cases"
    );
    let mut unavailable_direct_raw: Vec<UnavailableSocketCapabilityV1> = Vec::new();
    let mut results = Vec::with_capacity(expected_count);
    for requirement in selected {
        let prerequisite = (requirement.collection_authority
            == CollectionAuthority::PreparedForwarder)
            .then(|| {
                unavailable_direct_raw.iter().find(|unavailable| {
                    unavailable.domain == requirement.case.domain
                        && unavailable.role == requirement.case.policy_role
                })
            })
            .flatten();
        let result = if let Some(unavailable) = prerequisite {
            let fingerprint =
                verify::execution_fingerprint(requirement.case).unwrap_or_else(|error| {
                    panic!(
                        "socket reality could not fingerprint unavailable case {:?}: {error}",
                        requirement.case
                    )
                });
            eprintln!(
                "socket-reality {}",
                diagnostic::prerequisite_unavailable_diagnostic_json(
                    requirement.coverage_owner,
                    &fingerprint,
                    unavailable.failure_class,
                    unavailable.os_code,
                )
            );
            TerminalizedRealityCase {
                terminal: RealityCaseTerminalResultV1::Unavailable {
                    failure_class: unavailable.failure_class,
                    os_code: unavailable.os_code,
                    failed_stage: "required-socket-capability",
                },
                failure: None,
            }
        } else {
            match run_requirement(requirement) {
                Ok(terminal) => TerminalizedRealityCase {
                    terminal,
                    failure: None,
                },
                Err(failure) => {
                    let fingerprint = verify::execution_fingerprint(requirement.case)
                        .unwrap_or_else(|error| {
                            panic!(
                                "socket reality could not fingerprint failed case {:?}: {error}",
                                requirement.case
                            )
                        });
                    eprintln!(
                        "socket-reality {}",
                        diagnostic::failure_diagnostic_json(
                            requirement.coverage_owner,
                            &fingerprint,
                            "collection-verification-or-policy",
                            &failure,
                        )
                    );
                    TerminalizedRealityCase {
                        terminal: RealityCaseTerminalResultV1::ExecutedFail {
                            failed_stage: "collection-verification-or-policy",
                        },
                        failure: Some(failure),
                    }
                }
            }
        };
        if requirement.collection_authority == CollectionAuthority::DirectSocket
            && requirement.case.socket_type == Type::RAW
            && let RealityCaseTerminalResultV1::Unavailable {
                failure_class,
                os_code,
                ..
            } = &result.terminal
        {
            unavailable_direct_raw.push(UnavailableSocketCapabilityV1 {
                domain: requirement.case.domain,
                role: requirement.case.policy_role,
                failure_class: *failure_class,
                os_code: *os_code,
            });
        }
        results.push(result);
    }
    assert_eq!(
        results.len(),
        expected_count,
        "socket reality cases without exactly one terminal result"
    );
    let failures = results
        .into_iter()
        .filter_map(|result| match (result.failure, result.terminal) {
            (Some(error), RealityCaseTerminalResultV1::ExecutedFail { .. }) => Some(error),
            (Some(error), _) => Some(format!(
                "socket reality attached failure evidence to a non-failure terminal: {error}"
            )),
            (None, RealityCaseTerminalResultV1::Unavailable { .. }) => None,
            (None, RealityCaseTerminalResultV1::ExecutedFail { failed_stage }) => Some(format!(
                "socket reality returned an executed failure: stage={failed_stage}"
            )),
            (
                None,
                RealityCaseTerminalResultV1::ExecutedPass
                | RealityCaseTerminalResultV1::FallbackExecuted { .. },
            ) => None,
        })
        .collect::<Vec<_>>();
    assert!(
        failures.is_empty(),
        "socket reality matrix contained {} failure(s):\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

struct UnavailableSocketCapabilityV1 {
    domain: Domain,
    role: pkthere_socket_policy::v1::SocketRole,
    failure_class: pkthere_socket_policy::v1::SocketCreationFailureClass,
    os_code: Option<i32>,
}

struct TerminalizedRealityCase {
    terminal: RealityCaseTerminalResultV1,
    failure: Option<String>,
}

fn reality_mismatch(case: RealityCase, detail: impl std::fmt::Display) -> String {
    format!("socket reality mismatch for {case:?}: {detail}")
}

fn require_policy_match<T>(
    case: RealityCase,
    committed: T,
    measured: T,
    context: &str,
) -> Result<(), String>
where
    T: std::fmt::Debug + PartialEq,
{
    if committed == measured {
        Ok(())
    } else {
        Err(reality_mismatch(
            case,
            format_args!("{context}; committed={committed:?}, measured={measured:?}"),
        ))
    }
}

fn matching_requirements(
    profile: RealityProfile,
    include: impl Fn(RealityCase) -> bool,
) -> Vec<RealityRequirement> {
    requirements(profile)
        .into_iter()
        .filter(|requirement| include(requirement.case))
        .collect()
}

fn run_requirement(requirement: RealityRequirement) -> Result<RealityCaseTerminalResultV1, String> {
    let case = requirement.case;
    let evidence = collect::collect(requirement)
        .map_err(|error| reality_mismatch(case, format_args!("collection failed: {error}")))?;
    let verified = verify::verify_requirement(requirement, &evidence).map_err(|error| {
        reality_mismatch(
            case,
            format_args!("verification failed: {error}; recorded evidence: {evidence:#?}"),
        )
    })?;
    eprintln!(
        "socket-reality {}",
        diagnostic::diagnostic_json(requirement.coverage_owner, &verified, &evidence)
    );
    if let DerivedFacts::ListenerOwnerReplacement { supported, .. } = &verified.facts {
        let worker = pkthere_socket_policy::v1::listener_worker_socket_policy(2, false);
        let committed_supported =
            pkthere_socket_policy::v1::same_bind_replacement_lifecycle_supported(
                pkthere_socket_policy::v1::SameBindReplacementRealityKey {
                    disconnect: pkthere_socket_policy::v1::DisconnectRealityKey {
                        platform: pkthere_socket_policy::v1::SocketPlatform::current(),
                        family: case.domain,
                        protocol: case.protocol,
                        socket_type: case.socket_type,
                        role: case.policy_role,
                        creation_path: case.socket_path,
                        bind_shape:
                            pkthere_socket_policy::v1::DisconnectBindShape::ConcreteEphemeral,
                        reuse_address: worker.reuse_address,
                        reuse_port: worker.reuse_port,
                        v6_only: None,
                        receive_header: verified.policy.receive_header,
                        protocol_zero_capture: false,
                        bound_interface: None,
                        connected_peer_mode: verified.policy.peer_verification,
                    },
                    distribution: worker.distribution,
                    stale_handles_retained: true,
                },
            );
        require_policy_match(
            case,
            committed_supported,
            *supported,
            "production same-bind replacement lifecycle differs from independent kernel evidence",
        )?;
    }
    if let DerivedFacts::DatagramDisconnect { capability, .. } = &verified.facts {
        let committed =
            pkthere_socket_policy::v1::datagram_disconnect_evidence(case.protocol, case.domain);
        require_policy_match(
            case,
            committed,
            pkthere_socket_policy::v1::CapabilityEvidence::Measured {
                capability: *capability,
                evidence_id:
                    pkthere_socket_policy::v1::CapabilityEvidenceId::DatagramUdpPlatformMatrix,
            },
            "committed datagram disconnect policy differs from independent kernel evidence",
        )?;
    }
    if let DerivedFacts::SocketDisconnect {
        evidence_id,
        association_clear_supported,
        exact_local_bind_preserved,
        reconnect_after_disconnect_supported,
        peer_inspection_supported,
        stale_receive_queue_isolated,
    } = &verified.facts
    {
        let committed = pkthere_socket_policy::v1::socket_disconnect_evidence(
            pkthere_socket_policy::v1::DisconnectRealityKey {
                platform: pkthere_socket_policy::v1::SocketPlatform::current(),
                family: case.domain,
                protocol: case.protocol,
                socket_type: case.socket_type,
                role: case.policy_role,
                creation_path: case.socket_path,
                bind_shape: pkthere_socket_policy::v1::DisconnectBindShape::ConcreteEphemeral,
                reuse_address: false,
                reuse_port: false,
                v6_only: None,
                receive_header: verified.policy.receive_header,
                protocol_zero_capture: case.socket_path
                    == pkthere_socket_policy::v1::SocketCreationPath::WindowsProtocolZeroCapture,
                bound_interface: None,
                connected_peer_mode: verified.policy.peer_verification,
            },
        );
        require_policy_match(
            case,
            committed,
            pkthere_socket_policy::v1::CapabilityEvidence::Measured {
                capability: pkthere_socket_policy::v1::SocketDisconnectCapability {
                    association_clear_supported: *association_clear_supported,
                    exact_local_bind_preserved: *exact_local_bind_preserved,
                    reconnect_after_disconnect_supported: *reconnect_after_disconnect_supported,
                    peer_inspection_supported: *peer_inspection_supported,
                    stale_receive_queue_isolated: *stale_receive_queue_isolated,
                },
                evidence_id: *evidence_id,
            },
            "committed socket disconnect policy differs from independent runtime evidence",
        )?;
    }
    Ok(verified.terminal_result)
}
