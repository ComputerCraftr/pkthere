use super::{ManagedSocket, SocketAuthorityIdentity};
use crate::net::socket::configure_unpublished_listener_socket_before_bind;
#[cfg(windows)]
use crate::windows_restricted_runtime::WindowsSocketTransferV1;
use pkthere_socket_policy::v1::{
    CapabilityEvidence, CapabilityEvidenceId, CapabilityUnsupportedReason,
    CapabilityUnverifiedReason, ListenerSocketSetupPolicy, ResolvedSocketPolicy, SocketCreateSpec,
    UpstreamSocketBindPolicy, UpstreamWorkerSocketPolicy,
};
use socket2::Socket;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;

#[cfg(all(test, not(miri)))]
use super::{
    AssociationState, ManagedSocketError, PreparedManagedListenerSocketV1,
    PreparedManagedUpstreamSocketV1, PreparedUpstreamRealizationPartsV1,
    PreparedWorkerManagedListenerSocketV1, test_support,
};

pub(in crate::net) enum Created {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::net) enum SocketEvidenceId {
    Measured(CapabilityEvidenceId),
    Unsupported(CapabilityUnsupportedReason),
    RuntimePostconditionsOnly(CapabilityUnverifiedReason),
}

pub(in crate::net) struct RealizingSocket<State> {
    socket: Option<Socket>,
    spec: SocketCreateSpec,
    #[cfg(windows)]
    transfer: Option<WindowsSocketTransferV1>,
    _state: PhantomData<State>,
}

#[derive(Debug)]
pub(in crate::net) enum SocketRealizationError {
    Setup(SocketCreateSpec, io::Error),
    PolicyPathMismatch,
    RequiredIcmpRealityUnverified,
    RequiredEvidenceUnverified(CapabilityUnverifiedReason),
}

impl fmt::Display for SocketRealizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(spec, source) => {
                write!(formatter, "socket setup failed for {spec:?}: {source}")
            }
            Self::PolicyPathMismatch => formatter.write_str(
                "resolved socket policy does not match the realized creation path or family",
            ),
            Self::RequiredIcmpRealityUnverified => {
                formatter.write_str("realized ICMP socket has no exact semantic reality evidence")
            }
            Self::RequiredEvidenceUnverified(reason) => write!(
                formatter,
                "socket lifecycle requires unavailable exact evidence: {reason:?}"
            ),
        }
    }
}

impl std::error::Error for SocketRealizationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Setup(_, source) => Some(source),
            Self::PolicyPathMismatch
            | Self::RequiredIcmpRealityUnverified
            | Self::RequiredEvidenceUnverified(_) => None,
        }
    }
}

impl From<SocketRealizationError> for io::Error {
    fn from(error: SocketRealizationError) -> Self {
        io::Error::from(match error {
            SocketRealizationError::Setup(_, source) => source.kind(),
            SocketRealizationError::PolicyPathMismatch
            | SocketRealizationError::RequiredIcmpRealityUnverified
            | SocketRealizationError::RequiredEvidenceUnverified(_) => io::ErrorKind::InvalidData,
        })
    }
}

impl RealizingSocket<Created> {
    #[cfg(windows)]
    pub(in crate::net) fn new(
        socket: Socket,
        spec: SocketCreateSpec,
        transfer: Option<WindowsSocketTransferV1>,
    ) -> Self {
        Self {
            socket: Some(socket),
            spec,
            #[cfg(windows)]
            transfer,
            _state: PhantomData,
        }
    }

    #[cfg(not(windows))]
    pub(in crate::net) fn new(socket: Socket, spec: SocketCreateSpec) -> Self {
        Self {
            socket: Some(socket),
            spec,
            _state: PhantomData,
        }
    }

    pub(in crate::net) fn prepare_listener_before_bind(
        mut self,
        construction_authority_identity: SocketAuthorityIdentity,
        anticipated_bind: SocketAddr,
        setup: ListenerSocketSetupPolicy,
        policy: ResolvedSocketPolicy,
    ) -> Result<super::PreparedManagedListenerSocketV1, SocketRealizationError> {
        let socket = self.socket.as_ref().ok_or_else(|| {
            SocketRealizationError::Setup(
                self.spec,
                io::Error::other("realizing socket lost descriptor before pre-bind setup"),
            )
        })?;
        configure_unpublished_listener_socket_before_bind(socket, setup)
            .map_err(|source| SocketRealizationError::Setup(self.spec, source))?;
        let evidence = validate_policy_for_spec(self.spec, policy)?;
        let socket = self.socket.take().ok_or_else(|| {
            SocketRealizationError::Setup(
                self.spec,
                io::Error::other("realizing socket lost descriptor after pre-bind setup"),
            )
        })?;
        ManagedSocket::from_prepared_listener_realization(
            socket,
            construction_authority_identity,
            policy,
            evidence,
            anticipated_bind,
            setup.post_bind,
            #[cfg(windows)]
            self.transfer.take(),
        )
        .map_err(|error| SocketRealizationError::Setup(self.spec, io::Error::other(error)))
    }

    pub(in crate::net) fn prepare_upstream_before_bind(
        mut self,
        construction_authority_identity: SocketAuthorityIdentity,
        requested_bind: SocketAddr,
        peer: SocketAddr,
        bind_policy: UpstreamSocketBindPolicy,
        worker_policy: UpstreamWorkerSocketPolicy,
        policy: ResolvedSocketPolicy,
    ) -> Result<super::PreparedManagedUpstreamSocketV1, SocketRealizationError> {
        let evidence = validate_policy_for_spec(self.spec, policy)?;
        let socket = self.socket.take().ok_or_else(|| {
            SocketRealizationError::Setup(
                self.spec,
                io::Error::other("realizing socket lost descriptor before upstream preparation"),
            )
        })?;
        ManagedSocket::from_prepared_upstream_realization(
            socket,
            construction_authority_identity,
            super::PreparedUpstreamRealizationPartsV1 {
                policy,
                evidence,
                spec: self.spec,
                requested_bind,
                peer,
                bind_policy,
                worker_policy,
            },
            #[cfg(windows)]
            self.transfer.take(),
        )
        .map_err(|error| SocketRealizationError::Setup(self.spec, io::Error::other(error)))
    }
}

fn validate_policy_for_spec(
    spec: SocketCreateSpec,
    policy: ResolvedSocketPolicy,
) -> Result<SocketEvidenceId, SocketRealizationError> {
    if policy.creation_path != spec.path
        || policy.disconnect.fingerprint.family != spec.domain
        || policy.disconnect.fingerprint.socket_type != spec.socket_type
    {
        return Err(SocketRealizationError::PolicyPathMismatch);
    }
    if policy
        .icmp
        .is_some_and(|icmp| icmp.reality_evidence.is_none())
    {
        return Err(SocketRealizationError::RequiredIcmpRealityUnverified);
    }
    match policy.disconnect.evidence {
        CapabilityEvidence::Measured { evidence_id, .. } => {
            Ok(SocketEvidenceId::Measured(evidence_id))
        }
        CapabilityEvidence::Unsupported(reason) => Ok(SocketEvidenceId::Unsupported(reason)),
        CapabilityEvidence::Unverified(reason) => {
            if policy.reuse.reconnects_in_place() {
                Err(SocketRealizationError::RequiredEvidenceUnverified(reason))
            } else {
                Ok(SocketEvidenceId::RuntimePostconditionsOnly(reason))
            }
        }
    }
}
#[cfg(all(test, not(miri)))]
mod constructor_tests {
    use crate::net::managed_socket::realization::SocketEvidenceId::RuntimePostconditionsOnly;
    use crate::net::managed_socket::realization::test_support::FakeBackend;
    use crate::net::managed_socket::realization::test_support::fake_socket;

    use super::{
        AssociationState, ManagedSocket, ManagedSocketError, PreparedManagedListenerSocketV1,
        PreparedManagedUpstreamSocketV1, PreparedUpstreamRealizationPartsV1,
        PreparedWorkerManagedListenerSocketV1,
    };
    use crate::allocation_test_support::count_allocations;
    use pkthere_socket_policy::v1::{
        PeerVerification, ProtocolPolicyIntent, SocketCreationPath, SocketRole, TimeoutAction,
        UpstreamWorkerSocketPolicy,
    };
    use pkthere_wire::SupportedProtocol;
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    fn udp_policy(role: SocketRole) -> pkthere_socket_policy::v1::ResolvedSocketPolicy {
        pkthere_socket_policy::v1::resolve_socket_policy_with_protocol_intent(
            role,
            ProtocolPolicyIntent::Udp,
            Type::DGRAM,
            TimeoutAction::Drop,
            false,
            Domain::IPV4,
        )
    }

    #[cfg(not(windows))]
    fn prepared_listener(socket: ManagedSocket) -> PreparedManagedListenerSocketV1 {
        PreparedManagedListenerSocketV1::armed_for_allocation_test(
            socket,
            pkthere_socket_policy::v1::socket_post_bind_policy(SocketCreationPath::Datagram),
        )
    }

    #[test]
    fn successful_connect_publishes_the_kernel_verified_association() {
        let receiver =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP receiver");
        let peer = receiver.local_addr().expect("receiver address");
        let socket =
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create UDP sender");
        socket
            .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
            .expect("bind UDP sender");
        let local_bind = socket
            .local_addr()
            .expect("sender local address")
            .as_socket()
            .expect("sender INET local address");
        let managed =
            ManagedSocket::from_unconnected(socket, PeerVerification::RequirePeerAddr, local_bind)
                .expect("wrap unconnected sender");
        managed.connect_unconnected(peer).expect("connect sender");
        assert_eq!(
            managed.association(),
            AssociationState::Connected { peer, epoch: 1 }
        );
    }

    #[test]
    fn checked_constructors_reject_mismatched_kernel_association() {
        let receiver =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP receiver");
        let peer = receiver.local_addr().expect("receiver address");
        let sender = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP sender");
        sender.connect(peer).expect("connect sender");
        let local_bind = sender.local_addr().expect("sender local address");

        assert!(matches!(
            ManagedSocket::from_unconnected(
                Socket::from(sender),
                PeerVerification::RequirePeerAddr,
                local_bind,
            ),
            Err(ManagedSocketError::UnexpectedInitialAssociation {
                expected_peer: None,
                observed_peer: Some(observed),
            }) if observed == peer
        ));
    }

    #[cfg(windows)]
    #[test]
    fn unbound_udp_constructor_defers_winsock_local_bind_inspection_until_connect() {
        let receiver =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP receiver");
        let peer = receiver.local_addr().expect("receiver address");
        let socket =
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create UDP socket");
        let managed = ManagedSocket::from_unconnected(
            socket,
            PeerVerification::RequirePeerAddr,
            SocketAddr::from(([0, 0, 0, 0], 0)),
        )
        .expect("adopt unbound Winsock UDP socket");
        assert_eq!(
            managed.association(),
            AssociationState::Unconnected { epoch: 0 }
        );
        managed
            .connect_unconnected(peer)
            .expect("connect UDP socket");
        let realized = managed
            .local_addr()
            .expect("connected Winsock local address")
            .as_socket()
            .expect("connected Winsock INET local address");
        assert_ne!(realized.port(), 0);
        let claim = managed
            .claim_association_state()
            .expect("required local bind claim");
        assert_eq!(claim.required_local_bind(), realized);
        claim.release();
    }

    #[test]
    fn checked_connected_constructor_requires_the_exact_kernel_peer() {
        let receiver =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP receiver");
        let peer = receiver.local_addr().expect("receiver address");
        let sender = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP sender");
        sender.connect(peer).expect("connect sender");
        let local_bind = sender.local_addr().expect("sender local address");

        let managed = ManagedSocket::from_connected(Socket::from(sender), peer, local_bind)
            .expect("adopt connection");
        assert_eq!(
            managed.association(),
            AssociationState::Connected { peer, epoch: 0 }
        );
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-api-preparedmanagedlistenersocket-drop|drop"]
    fn prepared_listener_abandonment_is_allocation_free_and_retains_descriptor_owner() {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let prepared: PreparedManagedListenerSocketV1 = prepared_listener(socket);
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let ((), allocations) = count_allocations(|| drop(prepared));

        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 2);
        retained.terminal_release();
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-evidence|prepared-listener-explicit-retirement-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|net::managed_socket::realization::constructor_tests::prepared_listener_explicit_retirement_is_allocation_free_and_releases_descriptor_owner"]
    #[doc = "pkthere-allocation-supplement|prepared-listener-explicit-retirement-v1"]
    fn prepared_listener_explicit_retirement_is_allocation_free_and_releases_descriptor_owner() {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let prepared = prepared_listener(socket);
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let (result, allocations) = count_allocations(|| prepared.retire_unpublished());

        assert!(result.is_ok());
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 1);
        retained.terminal_release();
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-api-preparedworkermanagedlistenersocket-drop|drop"]
    fn worker_prepared_listener_abandonment_is_allocation_free_and_retains_descriptor_owner() {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let prepared: PreparedWorkerManagedListenerSocketV1 =
            PreparedWorkerManagedListenerSocketV1::armed_for_allocation_test(prepared_listener(
                socket,
            ));
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let ((), allocations) = count_allocations(|| drop(prepared));

        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 2);
        retained.terminal_release();
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-evidence|worker-prepared-listener-explicit-retirement-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|net::managed_socket::realization::constructor_tests::worker_prepared_listener_explicit_retirement_is_allocation_free_and_releases_descriptor_owner"]
    #[doc = "pkthere-allocation-supplement|worker-prepared-listener-explicit-retirement-v1"]
    fn worker_prepared_listener_explicit_retirement_is_allocation_free_and_releases_descriptor_owner()
     {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let prepared = PreparedWorkerManagedListenerSocketV1::armed_for_allocation_test(
            prepared_listener(socket),
        );
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let (result, allocations) = count_allocations(|| prepared.retire_unpublished());

        assert!(result.is_ok());
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 1);
        retained.terminal_release();
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-api-preparedmanagedupstreamsocket-drop|drop"]
    fn prepared_upstream_abandonment_is_allocation_free_and_retains_descriptor_owner() {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let policy = udp_policy(SocketRole::Upstream);
        let spec = pkthere_socket_policy::v1::socket_create_spec(
            SocketCreationPath::Datagram,
            SupportedProtocol::UDP,
            Domain::IPV4,
        );
        let requested_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9000));
        let prepared: PreparedManagedUpstreamSocketV1 =
            PreparedManagedUpstreamSocketV1::armed_for_allocation_test(
                socket,
                PreparedUpstreamRealizationPartsV1 {
                    policy,
                    evidence: RuntimePostconditionsOnly(
                        pkthere_socket_policy::v1::CapabilityUnverifiedReason::FingerprintNotMeasured,
                    ),
                    spec,
                    requested_bind,
                    peer,
                    bind_policy: pkthere_socket_policy::v1::upstream_socket_bind_policy(policy, 0, 0),
                    worker_policy: UpstreamWorkerSocketPolicy::default(),
                },
            );
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let ((), allocations) = count_allocations(|| drop(prepared));

        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 2);
        retained.terminal_release();
    }

    #[test]
    #[cfg(not(windows))]
    #[doc = "pkthere-evidence|prepared-upstream-explicit-retirement-no-allocation|PUBLICATION-NO-ALLOC-001|production-core|native|net::managed_socket::realization::constructor_tests::prepared_upstream_explicit_retirement_is_allocation_free_and_releases_descriptor_owner"]
    #[doc = "pkthere-allocation-supplement|prepared-upstream-explicit-retirement-v1"]
    fn prepared_upstream_explicit_retirement_is_allocation_free_and_releases_descriptor_owner() {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let retained = socket.clone();
        let policy = udp_policy(SocketRole::Upstream);
        let spec = pkthere_socket_policy::v1::socket_create_spec(
            SocketCreationPath::Datagram,
            SupportedProtocol::UDP,
            Domain::IPV4,
        );
        let prepared = PreparedManagedUpstreamSocketV1::armed_for_allocation_test(
            socket,
            PreparedUpstreamRealizationPartsV1 {
                policy,
                evidence: RuntimePostconditionsOnly(
                    pkthere_socket_policy::v1::CapabilityUnverifiedReason::FingerprintNotMeasured,
                ),
                spec,
                requested_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 9000)),
                bind_policy: pkthere_socket_policy::v1::upstream_socket_bind_policy(policy, 0, 0),
                worker_policy: UpstreamWorkerSocketPolicy::default(),
            },
        );
        assert_eq!(Arc::strong_count(&retained.inner), 2);

        let (result, allocations) = count_allocations(|| prepared.retire_unpublished());

        assert!(result.is_ok());
        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&retained.inner), 1);
        retained.terminal_release();
    }
}
