use super::{direct, direct_icmp, forwarder};
use crate::raw_icmp::acquire_raw_icmp_lock;
use crate::socket_reality::case::RealityCase;
use crate::socket_reality::case::RealityOperation;
use crate::socket_reality::collect::disconnect_platform::configure_protocol_zero_capture as configure_platform_protocol_zero_capture;
use crate::socket_reality::collect::disconnect_platform::disconnect;
use crate::socket_reality::collect::icmp_dgram_shared::collect as collect_shared_icmp_datagram;
use crate::socket_reality::evidence::OsErrorEvidence;
use crate::socket_reality::evidence::{RawReceiveEvidence, RealityEvidence};
use crate::socket_reality::requirement::{CollectionAuthority, RealityRequirement};
use crate::socket_reality::verify::classify_creation_failure;
use crate::timing::RAW_ICMP_LOCK_WAIT;
use std::io;
use std::time::Instant;

pub fn route_probe_bind_before_connect_required(domain: socket2::Domain) -> io::Result<bool> {
    direct::route_probe_bind_before_connect_required(domain)
}

pub fn independent_disconnect(socket: &socket2::Socket, domain: socket2::Domain) -> io::Result<()> {
    disconnect(socket, domain)
}

pub fn configure_protocol_zero_capture(socket: &socket2::Socket) -> io::Result<()> {
    configure_platform_protocol_zero_capture(socket)
}

pub fn collect(requirement: RealityRequirement) -> io::Result<RealityEvidence> {
    let case = requirement.case;
    validate_collection_authority(case.operation, requirement.collection_authority)?;
    let _raw_icmp_guard = (matches!(
        case.operation,
        RealityOperation::RawReceiveEvidence | RealityOperation::RawFourIdForwarding
    ) || (case.operation == RealityOperation::SocketDisconnect
        && case.socket_type == socket2::Type::RAW))
        .then(|| {
            acquire_raw_icmp_lock(
                Instant::now() + RAW_ICMP_LOCK_WAIT,
                "socket_reality_raw_collection",
            )
            .map_err(io::Error::other)
        })
        .transpose()?;

    match case.operation {
        RealityOperation::DatagramReceiveEvidence => {
            direct::collect_udp_datagram(&case).map(RealityEvidence::DatagramReceive)
        }
        RealityOperation::ServingReceiveError => {
            direct::collect_serving_receive_error(&case).map(RealityEvidence::ServingReceiveError)
        }
        RealityOperation::DatagramDisconnect => {
            direct::collect_udp_disconnect(&case).map(RealityEvidence::DatagramDisconnect)
        }
        RealityOperation::SocketDisconnect => {
            direct::collect_socket_disconnect(&case).map(RealityEvidence::SocketDisconnect)
        }
        RealityOperation::ConnectedPeerFiltering => {
            direct::collect_udp_connected_filter(&case).map(RealityEvidence::ConnectedFilter)
        }
        RealityOperation::IcmpDgramReceiveId | RealityOperation::IcmpDgramFixedId => {
            direct_icmp::collect_icmp_dgram(&case).map(RealityEvidence::IcmpDgram)
        }
        RealityOperation::IcmpDgramSharedId => {
            collect_shared_icmp_datagram(&case).map(RealityEvidence::IcmpDgramSharedId)
        }
        RealityOperation::ReusePortFanout => {
            direct_icmp::collect_reuse_port_fanout(&case).map(RealityEvidence::ReusePortFanout)
        }
        RealityOperation::ListenerOwnerReplacement => {
            direct_icmp::collect_listener_owner_replacement(&case)
                .map(RealityEvidence::ListenerOwnerReplacement)
        }
        RealityOperation::RawReceiveEvidence => {
            let direct = direct_icmp::collect_raw_receive(&case)?;
            let evidence = match direct {
                RawReceiveEvidence::Direct { direct, socket }
                    if direct
                        .socket(socket)
                        .is_some_and(|socket| !socket.create.result.is_ok())
                        && requirement.collection_authority
                            == CollectionAuthority::DirectSocketOrPreparedPrivilegedForwarder =>
                {
                    let creation_error = direct.socket(socket).and_then(|evidence| match &evidence
                        .create
                        .result
                    {
                        crate::socket_reality::evidence::CallResult::OsError(error) => Some(error),
                        crate::socket_reality::evidence::CallResult::Ok(()) => None,
                    });
                    match creation_error.and_then(|error| eligible_fallback(case, error)) {
                        Some(fallback) => RawReceiveEvidence::FallbackExecuted {
                            primary: direct,
                            primary_socket: socket,
                            fallback_spec: fallback.to,
                            fallback: forwarder::collect_raw_four_id(&RealityCase {
                                operation: RealityOperation::RawFourIdForwarding,
                                socket_path: fallback.to.path,
                                socket_type: fallback.to.socket_type,
                                ..case
                            })?,
                        },
                        None => RawReceiveEvidence::Direct { direct, socket },
                    }
                }
                other => other,
            };
            Ok(RealityEvidence::RawReceive(evidence))
        }
        RealityOperation::RawFourIdForwarding => {
            forwarder::collect_raw_four_id(&case).map(RealityEvidence::RawFourId)
        }
        RealityOperation::UpstreamReconnect
        | RealityOperation::ListenerRelock
        | RealityOperation::ListenerRebind => {
            forwarder::collect_lifecycle(&case).map(RealityEvidence::Lifecycle)
        }
    }
}

fn eligible_fallback(
    case: RealityCase,
    error: &OsErrorEvidence,
) -> Option<pkthere_socket_policy::v1::SocketFallbackPolicy> {
    case.production_creation_plan()
        .fallback
        .filter(|fallback| fallback.permits(classify_creation_failure(error)))
}

pub(super) fn validate_collection_authority(
    operation: RealityOperation,
    authority: CollectionAuthority,
) -> io::Result<()> {
    let valid = match operation {
        RealityOperation::RawReceiveEvidence => matches!(
            authority,
            CollectionAuthority::DirectSocket
                | CollectionAuthority::DirectSocketOrPreparedPrivilegedForwarder
        ),
        RealityOperation::SocketDisconnect | RealityOperation::ServingReceiveError => {
            authority == CollectionAuthority::DirectSocket
        }
        RealityOperation::RawFourIdForwarding
        | RealityOperation::UpstreamReconnect
        | RealityOperation::ListenerRelock
        | RealityOperation::ListenerRebind => authority == CollectionAuthority::PreparedForwarder,
        _ => authority == CollectionAuthority::DirectSocket,
    };
    if valid {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{operation:?} cannot use collection authority {authority:?}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{eligible_fallback, validate_collection_authority};
    use crate::socket_reality::case::{
        ConnectionScenario, RealityCase, RealityOperation, SocketCreationPath,
    };
    use crate::socket_reality::evidence::OsErrorEvidence;
    use crate::socket_reality::requirement::CollectionAuthority;
    use pkthere_socket_policy::v1::SocketRole;
    use pkthere_wire::SupportedProtocol;
    use socket2::{Domain, Type};

    #[test]
    fn raw_receive_accepts_only_explicit_direct_or_privileged_fallback_authority() {
        assert!(
            validate_collection_authority(
                RealityOperation::RawReceiveEvidence,
                CollectionAuthority::DirectSocket,
            )
            .is_ok()
        );
        assert!(
            validate_collection_authority(
                RealityOperation::RawReceiveEvidence,
                CollectionAuthority::DirectSocketOrPreparedPrivilegedForwarder,
            )
            .is_ok()
        );
        assert!(
            validate_collection_authority(
                RealityOperation::RawReceiveEvidence,
                CollectionAuthority::PreparedForwarder,
            )
            .is_err()
        );
    }

    #[test]
    fn failed_raw_primary_without_a_production_fallback_remains_direct_evidence() {
        let case = RealityCase {
            domain: Domain::IPV4,
            target_domain: None,
            protocol: SupportedProtocol::ICMP,
            socket_type: Type::RAW,
            socket_path: SocketCreationPath::RawIcmp,
            policy_role: SocketRole::Listener,
            connection_scenario: ConnectionScenario::DirectUnconnected,
            operation: RealityOperation::RawReceiveEvidence,
        };
        let permission_denied = OsErrorEvidence::from(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "privileged raw socket unavailable",
        ));

        assert_eq!(case.production_creation_plan().fallback, None);
        assert_eq!(eligible_fallback(case, &permission_denied), None);
    }
}
