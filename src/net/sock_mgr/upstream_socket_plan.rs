use crate::cli::{IcmpReplyIdRequest, SupportedProtocol, TimeoutAction};
use crate::endpoint::LogicalEndpoint;
use crate::net::socket::UpstreamSocketRequest;
use pkthere_socket_policy::v1::{
    SocketCreationPlan, UpstreamWorkerSocketPolicy, upstream_socket_creation_policy,
    upstream_worker_socket_policy,
};
use std::io;

/// One authoritative resolution of logical identity, physical socket creation,
/// and worker distribution. An ICMP source ID is framing metadata; the reply
/// ID is the local ping-socket identity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "the resolved identity and creation plan must be consumed by socket realization"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ResolvedUpstreamSocketPlanV1 {
    remote: LogicalEndpoint,
    source_request: IcmpReplyIdRequest,
    reply_request: IcmpReplyIdRequest,
    protocol: SupportedProtocol,
    requested_local_socket_id: u16,
    creation: SocketCreationPlan,
    worker_policy: UpstreamWorkerSocketPolicy,
    force_raw_wildcard_icmp: bool,
}

#[must_use = "the bound socket request must be executed into realization custody"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundUpstreamSocketRequestV1 {
    plan: ResolvedUpstreamSocketPlanV1,
    timeout_act: TimeoutAction,
    debug_unconnected: bool,
    allow_debug_kernel_echo_self_handshake: bool,
    authority_identity: (u32, u64, bool),
}

impl ResolvedUpstreamSocketPlanV1 {
    pub(crate) fn resolve(
        remote: LogicalEndpoint,
        source_request: IcmpReplyIdRequest,
        reply_request: IcmpReplyIdRequest,
        protocol: SupportedProtocol,
        force_raw_wildcard_icmp: bool,
        worker_count: usize,
        separate_flow_state: bool,
    ) -> io::Result<Self> {
        let requested_local_socket_id = match protocol {
            SupportedProtocol::UDP => source_request.requested_socket_id(),
            SupportedProtocol::ICMP => reply_request.requested_socket_id(),
        };
        let force_raw = protocol == SupportedProtocol::ICMP
            && force_raw_wildcard_icmp
            && remote.id() == 0
            && requested_local_socket_id == 0;
        if force_raw_wildcard_icmp && !force_raw {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--debug-force-raw-icmp-wildcard-upstream requires upstream ICMP wildcard remote/reply ids",
            ));
        }
        let creation = upstream_socket_creation_policy(
            protocol,
            remote.domain(),
            remote.id(),
            requested_local_socket_id,
            force_raw,
        );
        let worker_policy = upstream_worker_socket_policy(
            worker_count,
            separate_flow_state,
            protocol,
            creation.primary.socket_type,
            remote.domain(),
        );
        Ok(Self {
            remote,
            source_request,
            reply_request,
            protocol,
            requested_local_socket_id,
            creation,
            worker_policy,
            force_raw_wildcard_icmp,
        })
    }

    pub(crate) const fn remote(&self) -> LogicalEndpoint {
        self.remote
    }

    pub(crate) const fn source_request(&self) -> IcmpReplyIdRequest {
        self.source_request
    }

    pub(crate) const fn reply_request(&self) -> IcmpReplyIdRequest {
        self.reply_request
    }

    pub(crate) const fn protocol(&self) -> SupportedProtocol {
        self.protocol
    }

    #[cfg(test)]
    pub(crate) const fn creation(&self) -> SocketCreationPlan {
        self.creation
    }

    pub(crate) const fn requested_local_socket_id(&self) -> u16 {
        self.requested_local_socket_id
    }

    pub(crate) const fn worker_policy(&self) -> UpstreamWorkerSocketPolicy {
        self.worker_policy
    }

    pub(crate) fn with_effective_identity(
        &self,
        remote: LogicalEndpoint,
        source_request: IcmpReplyIdRequest,
        reply_request: IcmpReplyIdRequest,
    ) -> io::Result<Self> {
        let resolved = Self::resolve(
            remote,
            source_request,
            reply_request,
            self.protocol,
            self.force_raw_wildcard_icmp,
            1,
            true,
        )?;
        if resolved.creation.primary.socket_type != self.creation.primary.socket_type {
            return Err(io::Error::other(
                "effective upstream identity changed the authoritative socket creation path",
            ));
        }
        Ok(Self {
            worker_policy: self.worker_policy,
            ..resolved
        })
    }

    pub(crate) fn for_destination(&self, remote: LogicalEndpoint) -> io::Result<Self> {
        self.with_effective_identity(remote, self.source_request, self.reply_request)
    }

    pub(crate) fn bind_socket_request(
        self,
        timeout_act: TimeoutAction,
        debug_unconnected: bool,
        allow_debug_kernel_echo_self_handshake: bool,
        authority_identity: (u32, u64, bool),
    ) -> BoundUpstreamSocketRequestV1 {
        BoundUpstreamSocketRequestV1 {
            plan: self,
            timeout_act,
            debug_unconnected,
            allow_debug_kernel_echo_self_handshake,
            authority_identity,
        }
    }
}

impl BoundUpstreamSocketRequestV1 {
    pub(crate) fn execute(self) -> UpstreamSocketRequest {
        let Self {
            plan,
            timeout_act,
            debug_unconnected,
            allow_debug_kernel_echo_self_handshake,
            authority_identity,
        } = self;
        UpstreamSocketRequest {
            dest: plan.remote,
            proto: plan.protocol,
            req_local_id: plan.requested_local_socket_id,
            creation: plan.creation,
            timeout_act,
            debug_unconnected,
            force_raw_wildcard_icmp: plan.force_raw_wildcard_icmp,
            allow_debug_kernel_echo_self_handshake,
            worker_socket_policy: plan.worker_policy,
            authority_identity,
        }
    }
}
#[cfg(test)]
mod upstream_socket_plan_tests {
    use super::ResolvedUpstreamSocketPlanV1;
    use crate::cli::TimeoutAction::Drop;
    use crate::cli::{IcmpReplyIdRequest, SupportedProtocol};
    use crate::endpoint::LogicalEndpoint;
    use pkthere_socket_policy::v1::{
        upstream_socket_creation_policy, upstream_worker_socket_policy,
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    #[doc = "pkthere-evidence|resolved-upstream-socket-plan-exact-identity|LIFECYCLE-API-SURFACE-001|production-core|native|net::sock_mgr::upstream_socket_plan::upstream_socket_plan_tests::multihop_icmp_plan_binds_reply_socket_identity_once"]
    fn multihop_icmp_plan_binds_reply_socket_identity_once() {
        let remote = LogicalEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1_101);
        let plan = ResolvedUpstreamSocketPlanV1::resolve(
            remote,
            IcmpReplyIdRequest::Fixed(1_202),
            IcmpReplyIdRequest::Fixed(1_101),
            SupportedProtocol::ICMP,
            false,
            8,
            false,
        )
        .expect("resolve multihop plan");
        let expected_creation = upstream_socket_creation_policy(
            SupportedProtocol::ICMP,
            remote.domain(),
            remote.id(),
            1_101,
            false,
        );
        let expected_workers = upstream_worker_socket_policy(
            8,
            false,
            SupportedProtocol::ICMP,
            expected_creation.primary.socket_type,
            remote.domain(),
        );

        assert_eq!(plan.remote(), remote);
        assert_eq!(plan.requested_local_socket_id(), 1_101);
        assert_eq!(plan.creation(), expected_creation);
        assert_eq!(plan.worker_policy(), expected_workers);
        let request = plan
            .bind_socket_request(Drop, false, false, (3, 7, false))
            .execute();
        assert_eq!(request.dest, remote);
        assert_eq!(request.req_local_id, 1_101);
        assert_eq!(request.creation, expected_creation);
        assert_eq!(request.worker_socket_policy, expected_workers);
    }
}
