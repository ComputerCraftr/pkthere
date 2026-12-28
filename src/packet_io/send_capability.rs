use crate::endpoint::LogicalEndpoint;
use crate::net::managed_socket::ManagedSendLeaseV1;
use crate::net::managed_socket::PreparedWorkerSocketIoOwnerV1;
use crate::net::managed_socket::SocketIoLane;
use crate::net::managed_socket::SocketIoLane::Worker;
use crate::net::managed_socket::WorkerSocketIoOwnerV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use socket2::SockAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub(crate) const fn socket_io_owner_lane_count(worker_pairs: usize) -> Option<usize> {
    worker_pairs.checked_mul(3)
}

pub(crate) const fn auxiliary_socket_io_owner_lane(
    worker_pairs: usize,
    worker_id: usize,
) -> Option<usize> {
    match worker_pairs.checked_mul(2) {
        Some(forwarding_threads) => forwarding_threads.checked_add(worker_id / 2),
        None => None,
    }
}

#[derive(Clone, Debug)]
#[must_use]
pub(crate) struct WorkerSendRouteV1 {
    pub(crate) dest: LogicalEndpoint,
    pub(crate) dest_sa: SockAddr,
    pub(crate) icmp_header_id: u16,
    pub(crate) source_endpoint_id: Option<u16>,
    pub(crate) advertised_reply_id: Option<u16>,
    pub(crate) source_ip: Option<IpAddr>,
}

impl WorkerSendRouteV1 {
    #[inline]
    pub(crate) fn icmp_source_id(&self) -> u16 {
        match self.source_endpoint_id {
            Some(id) => id,
            None => self.icmp_header_id,
        }
    }

    #[inline]
    pub(crate) fn icmp_advertised_reply_id(&self) -> u16 {
        match self.advertised_reply_id {
            Some(id) => id,
            None => self.icmp_header_id,
        }
    }
}

#[must_use]
pub(crate) struct WorkerSendCapabilityV1 {
    c2u: bool,
    evidence_key: pkthere_socket_policy::v1::SocketEvidenceKey,
    pub(crate) route: WorkerSendRouteV1,
    pub(crate) session_control_reply_route: Option<WorkerSendRouteV1>,
    socket_io_owner: WorkerSocketIoOwnerV1,
}

/// Control-plane-prepared update for one direction-local send capability.
/// Route facts are always replaced coherently. Physical descriptor ownership
/// is present only when the evidence identity changed, avoiding a second
/// registration for an unchanged descriptor lane.
#[must_use]
pub(crate) struct PreparedWorkerSendUpdateV1 {
    route: WorkerSendRouteV1,
    session_control_reply_route: Option<WorkerSendRouteV1>,
    socket_io_owner: Option<PreparedWorkerSocketIoOwnerV1>,
    expected_c2u: bool,
    evidence_key: pkthere_socket_policy::v1::SocketEvidenceKey,
}

/// Physical send_capability ownership returned by a worker publication acknowledgement.
/// It may be finalized only by the control-plane retirement owner.
#[must_use]
pub(crate) struct RetiredWorkerSendResourcesV1 {
    socket_io_owner: Option<WorkerSocketIoOwnerV1>,
}

impl RetiredWorkerSendResourcesV1 {
    pub(crate) fn retire_control_plane(mut self) -> io::Result<()> {
        if let Some(send_capability) = self.socket_io_owner.take() {
            send_capability.into_retired_control_plane()?;
        }
        Ok(())
    }
}

impl PreparedWorkerSendUpdateV1 {
    pub(crate) fn retire_control_plane(mut self) -> io::Result<()> {
        if let Some(send_capability) = self.socket_io_owner.take() {
            send_capability.retire_control_plane()?;
        }
        Ok(())
    }
}

/// Non-fabricable evidence that the current worker send_capability resolved the exact
/// upstream ACK destination from its installed socket handles.
#[must_use]
pub(crate) struct ExpectedUpstreamAckDestinationV1(u16);

impl ExpectedUpstreamAckDestinationV1 {
    pub(crate) const fn id(&self) -> u16 {
        self.0
    }

    pub(crate) const fn into_id(self) -> u16 {
        self.0
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn for_test(id: u16) -> Self {
        Self(id)
    }

    #[cfg(all(test, miri))]
    pub(crate) const fn for_miri_rollover_model(id: u16) -> Self {
        Self(id)
    }
}

/// One lexical send capability tying the direction-owned descriptor lease to
/// the route facts captured from the same send_capability. It cannot be cloned or
/// constructed outside this module.
#[must_use]
pub(crate) struct WorkerSendLeaseV1<'send_capability> {
    pub(crate) socket: ManagedSendLeaseV1<'send_capability>,
    pub(crate) destination: &'send_capability SockAddr,
    pub(crate) source_ip: Option<IpAddr>,
    pub(crate) icmp_header_id: u16,
    pub(crate) icmp_source_id: u16,
    pub(crate) relay_transport_publication: Option<AcquiredRelayTransportPublicationV1>,
}

/// Socket-publication identity captured by the same direction-owned
/// capability that acquired the C2U send lease. Its private field prevents a
/// worker caller from pairing relay finality with an independently selected
/// socket generation.
#[must_use = "acquired relay transport publication must enter its bound protocol reservation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct AcquiredRelayTransportPublicationV1 {
    evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
}

impl AcquiredRelayTransportPublicationV1 {
    pub(crate) fn into_relay_evidence(self) -> pkthere_socket_policy::v1::SocketEvidenceKey {
        self.evidence
    }
}

impl WorkerSendCapabilityV1 {
    pub(crate) fn retire(self) -> io::Result<()> {
        self.socket_io_owner.into_retired_control_plane()
    }

    pub(crate) fn prepare_publication(
        c2u: bool,
        descriptor_lane: SocketIoLane,
        current_route: WorkerRouteIdentityV1,
        handles: &WorkerSocketBundleV1,
    ) -> io::Result<PreparedWorkerSendUpdateV1> {
        let next_socket = if c2u {
            &handles.io.upstream_sock
        } else {
            &handles.io.client_sock
        };
        let next_evidence = if c2u {
            handles.route.upstream.evidence_key
        } else {
            handles.route.listener.evidence_key
        };
        let socket_io_owner = if current_route.evidence == next_evidence {
            None
        } else {
            Some(PreparedWorkerSocketIoOwnerV1::prepare_for_lane(
                next_socket,
                descriptor_lane,
            )?)
        };
        Ok(PreparedWorkerSendUpdateV1 {
            route: Self::build_direction_send_route(c2u, handles, Some(current_route.destination)),
            session_control_reply_route: Self::maybe_build_session_control_reply_route(handles),
            socket_io_owner,
            expected_c2u: c2u,
            evidence_key: next_evidence,
        })
    }

    pub(crate) fn publication_identity(&self) -> WorkerRouteIdentityV1 {
        WorkerRouteIdentityV1 {
            evidence: self.evidence_key,
            destination: self.route.dest,
        }
    }

    pub(crate) const fn publication_lane(&self) -> SocketIoLane {
        self.socket_io_owner.publication_lane()
    }

    pub(crate) const fn direction_is_c2u(&self) -> bool {
        self.c2u
    }

    pub(crate) fn install_prepared_publication(
        &mut self,
        update: PreparedWorkerSendUpdateV1,
    ) -> RetiredWorkerSendResourcesV1 {
        if update.expected_c2u != self.c2u {
            fatal_invariant_or_shutdown_static(
                "worker send publication changed direction ownership",
            );
        }
        let retired = update
            .socket_io_owner
            .map(|prepared| std::mem::replace(&mut self.socket_io_owner, prepared.activate()));
        self.route = update.route;
        self.session_control_reply_route = update.session_control_reply_route;
        self.evidence_key = update.evidence_key;
        RetiredWorkerSendResourcesV1 {
            socket_io_owner: retired,
        }
    }

    /// Acquires the send lease for this send_capability's fixed direction. The send_capability
    /// itself owns destination selection, so callers cannot pair a C2U send_capability
    /// with a listener descriptor or a U2C send_capability with an upstream descriptor.
    /// A revoked publication returns an error before socket I/O.
    #[doc = "pkthere-authority-operation|physical-send-lane-acquired"]
    pub(crate) fn acquire_prepared_send<'send_capability>(
        &'send_capability mut self,
    ) -> io::Result<WorkerSendLeaseV1<'send_capability>> {
        let send_lease = self.socket_io_owner.acquire_send_lease()?;
        Ok(WorkerSendLeaseV1 {
            socket: send_lease,
            destination: &self.route.dest_sa,
            source_ip: self.route.source_ip,
            icmp_header_id: self.route.icmp_header_id,
            icmp_source_id: self.route.icmp_source_id(),
            relay_transport_publication: self.c2u.then_some(AcquiredRelayTransportPublicationV1 {
                evidence: self.evidence_key,
            }),
        })
    }

    #[inline]
    pub(crate) fn resolved_upstream_ack_destination(
        &self,
        handles: &WorkerSocketBundleV1,
    ) -> Option<ExpectedUpstreamAckDestinationV1> {
        let id = match handles.route.upstream.upstream_local_filter.id() {
            0 => self.route.icmp_header_id,
            realized => realized,
        };
        (id != 0).then_some(ExpectedUpstreamAckDestinationV1(id))
    }

    pub(crate) fn expected_upstream_ack_destination(
        &self,
        handles: &WorkerSocketBundleV1,
    ) -> io::Result<ExpectedUpstreamAckDestinationV1> {
        self.resolved_upstream_ack_destination(handles)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))
    }

    #[inline]
    fn build_send_route(
        c2u: bool,
        handles: &WorkerSocketBundleV1,
        dest: LogicalEndpoint,
    ) -> WorkerSendRouteV1 {
        WorkerSendRouteV1 {
            dest,
            dest_sa: dest.to_sock_addr(),
            icmp_header_id: dest.id(),
            source_endpoint_id: if c2u {
                handles
                    .route
                    .upstream
                    .upstream_flow
                    .outbound
                    .map(|flow| flow.src.id())
            } else {
                handles
                    .route
                    .listener
                    .listener_flow
                    .outbound
                    .map(|flow| flow.src.id())
            },
            advertised_reply_id: None,
            source_ip: if c2u {
                Some(handles.route.upstream.upstream_local_filter.ip())
            } else {
                match handles.route.listener.listener_flow.outbound {
                    Some(flow) => Some(flow.src.ip()),
                    None => Some(handles.route.listener.listen_local_filter.ip()),
                }
            },
        }
    }

    pub(in crate::net::packet_transaction) fn build_direction_send_route(
        c2u: bool,
        handles: &WorkerSocketBundleV1,
        previous_destination: Option<LogicalEndpoint>,
    ) -> WorkerSendRouteV1 {
        let destination = if c2u {
            match handles.route.upstream.upstream_flow.outbound_destination() {
                Some(destination) => destination,
                None => handles.route.upstream.upstream_remote_filter,
            }
        } else {
            match handles.route.listener.listener_flow.outbound_destination() {
                Some(destination) => destination,
                None => previous_destination.unwrap_or_else(|| {
                    LogicalEndpoint::from_socket_addr_with_id(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        0,
                    )
                }),
            }
        };
        Self::build_send_route(c2u, handles, destination)
    }

    #[inline]
    pub(crate) fn build_local_session_control_reply_route(
        handles: &WorkerSocketBundleV1,
        dest: LogicalEndpoint,
    ) -> WorkerSendRouteV1 {
        WorkerSendRouteV1 {
            dest,
            dest_sa: dest.to_sock_addr(),
            icmp_header_id: dest.id(),
            source_endpoint_id: handles
                .route
                .listener
                .listener_flow
                .outbound
                .map(|flow| flow.src.id()),
            advertised_reply_id: Some(match handles.route.listener.listener_flow.inbound {
                Some(flow) => flow.dst.id(),
                None => handles.route.listener.listen_local_filter.id(),
            }),
            source_ip: Some(match handles.route.listener.listener_flow.outbound {
                Some(flow) => flow.src.ip(),
                None => handles.route.listener.listen_local_filter.ip(),
            }),
        }
    }

    #[inline]
    pub(crate) fn build_pending_session_control_reply_route(
        dest: LogicalEndpoint,
        source_endpoint_id: u16,
        source_ip: IpAddr,
        advertised_reply_id: u16,
    ) -> WorkerSendRouteV1 {
        WorkerSendRouteV1 {
            dest,
            dest_sa: dest.to_sock_addr(),
            icmp_header_id: dest.id(),
            source_endpoint_id: Some(source_endpoint_id),
            advertised_reply_id: Some(advertised_reply_id),
            source_ip: Some(source_ip),
        }
    }

    #[inline]
    pub(in crate::net::packet_transaction) fn maybe_build_session_control_reply_route(
        handles: &WorkerSocketBundleV1,
    ) -> Option<WorkerSendRouteV1> {
        let dest = handles
            .route
            .listener
            .listener_flow
            .outbound_destination()?;
        Some(Self::build_local_session_control_reply_route(handles, dest))
    }

    pub(crate) fn new(
        c2u: bool,
        worker_id: usize,
        handles: &WorkerSocketBundleV1,
    ) -> io::Result<Self> {
        Self::new_with_descriptor_lane(c2u, worker_id, handles)
    }

    pub(crate) fn new_with_descriptor_lane(
        c2u: bool,
        descriptor_lane: usize,
        handles: &WorkerSocketBundleV1,
    ) -> io::Result<Self> {
        let socket = if c2u {
            &handles.io.upstream_sock
        } else {
            &handles.io.client_sock
        };
        let prepared =
            PreparedWorkerSocketIoOwnerV1::prepare_for_lane(socket, Worker(descriptor_lane))?;
        Ok(Self {
            c2u,
            evidence_key: if c2u {
                handles.route.upstream.evidence_key
            } else {
                handles.route.listener.evidence_key
            },
            route: Self::build_direction_send_route(c2u, handles, None),
            session_control_reply_route: Self::maybe_build_session_control_reply_route(handles),
            socket_io_owner: prepared.activate(),
        })
    }
}

#[derive(Clone, Copy)]
#[must_use]
pub(crate) struct WorkerRouteIdentityV1 {
    pub(crate) evidence: pkthere_socket_policy::v1::SocketEvidenceKey,
    pub(crate) destination: LogicalEndpoint,
}
