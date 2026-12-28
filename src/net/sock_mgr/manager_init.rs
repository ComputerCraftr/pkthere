use super::{SharedUpstreamIdentity, SocketManagerInit};
use crate::authority::AuthorityOnceLock;
use crate::authority::tags::IdentityAllocation;
use crate::cli::IcmpReplyIdRequest;
use crate::deferred_observability::SocketTransitionActionV1::Create;
use crate::flow_key::SocketLegFlow;
use crate::net::packet_headers::select_packet_parser;
use crate::net::sock_mgr::manager::{publish_socket_evidence, upstream_leg_flow};
use crate::net::sock_mgr::manager_types::SocketManager;
use crate::net::sock_mgr::receiver_slot::ReceiverRegistryV1;
use crate::net::sock_mgr::state::{
    ClientListenState, ListenerMetadata, UpstreamMetadata, UpstreamState,
};
use crate::net::sock_mgr::version::VersionClock;
use crate::net::socket::{RealizedUpstreamSocket, make_upstream_socket_for};
use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
use std::io;
use std::sync::Arc;

impl SocketManager {
    pub fn new(init: SocketManagerInit) -> io::Result<Self> {
        let effective_plan = match effective_upstream_plan(&init) {
            Ok(plan) => plan,
            Err(error) => {
                init.client_sock.terminal_release();
                return Err(error);
            }
        };
        let request = effective_plan
            .bind_socket_request(
                init.timeout_act,
                init.upstream_debug_unconnected,
                init.upstream_icmp_kernel_echo_self_handshake,
                (init.socket_slot, 1, false),
            )
            .execute();
        let realized = match make_upstream_socket_for(request) {
            Ok(realized) => realized,
            Err(error) => {
                init.client_sock.terminal_release();
                return Err(error);
            }
        };
        Self::from_realized_upstream(init, realized)
    }

    /// Publish a descriptor realization through the same manager ownership,
    /// parser, identity, and receiver-registration path used at startup.
    /// Socket creation and socket publication are deliberately separate
    /// authorities: reality probes own the former, while the manager owns the
    /// latter.
    pub(crate) fn from_realized_upstream(
        init: SocketManagerInit,
        realized: RealizedUpstreamSocket,
    ) -> io::Result<Self> {
        let SocketManagerInit {
            socket_slot,
            manager_capacity,
            worker_io_lanes,
            client_sock,
            listen_local_filter,
            listen_local_kernel_addr,
            listen_sock_type,
            listen_target,
            listen_proto,
            listen_policy,
            listen_worker_socket_policy,
            listen_debug_unconnected,
            upstream_target,
            upstream_plan,
            upstream_debug_unconnected,
            upstream_icmp_kernel_echo_self_handshake,
            shared_upstream_identity,
            timeout_act,
            debug_sockets,
        } = init;
        let RealizedUpstreamSocket {
            socket: sock,
            local_filter: upstream_local,
            remote_filter: upstream_remote,
            local_kernel_addr: upstream_local_kernel_addr,
            socket_type: upstream_sock_type,
            policy: upstream_policy,
        } = realized;
        macro_rules! release_construction_error {
            ($error:expr) => {{
                client_sock.terminal_release();
                sock.terminal_release();
                return Err($error);
            }};
        }
        let temporary_init = EffectiveUpstreamInput {
            upstream_plan: &upstream_plan,
            shared_upstream_identity: shared_upstream_identity.as_ref(),
        };
        let effective_plan = match temporary_init.resolve() {
            Ok(plan) => plan,
            Err(error) => release_construction_error!(error),
        };
        let effective_upstream_remote = effective_plan.remote();
        let effective_source_request = effective_plan.source_request();
        let listen_parser = match select_packet_parser(
            listen_proto,
            socket2::Domain::for_address(listen_local_kernel_addr),
            listen_policy,
        ) {
            Ok(parser) => parser,
            Err(error) => release_construction_error!(error),
        };
        if upstream_remote.ip() != effective_upstream_remote.ip() {
            release_construction_error!(io::Error::other(
                "realized upstream descriptor belongs to a different remote address",
            ));
        }
        let upstream_flow =
            upstream_leg_flow(upstream_local, effective_source_request, upstream_remote);
        let source_id = match upstream_flow.outbound {
            Some(outbound) => outbound.src.id(),
            None => release_construction_error!(io::Error::other(
                "upstream flow omitted its outbound identity",
            )),
        };
        let realized_shared_identity = SharedUpstreamIdentity {
            source_id,
            reply_id: upstream_local.id(),
            remote_id: upstream_remote.id(),
        };
        if effective_plan.worker_policy().shares_icmp_identity()
            && (realized_shared_identity.source_id == 0
                || realized_shared_identity.reply_id == 0
                || realized_shared_identity.remote_id == 0)
        {
            release_construction_error!(io::Error::other(
                "shared ICMP upstream identity must be fully realized and nonzero",
            ));
        }
        if let Some(identity) = shared_upstream_identity {
            if let Some(existing) = identity.get() {
                if *existing != realized_shared_identity {
                    release_construction_error!(io::Error::other(format!(
                        "upstream worker realized identity {realized_shared_identity:?} instead of shared identity {existing:?}"
                    )));
                }
            } else {
                if let Err(observed) = identity.set(realized_shared_identity) {
                    release_construction_error!(io::Error::other(format!(
                        "shared upstream identity was concurrently initialized as {observed:?}"
                    )));
                }
            }
        }
        let stored_plan = if effective_plan.worker_policy().shares_icmp_identity() {
            match effective_plan.with_effective_identity(
                upstream_remote.with_id(realized_shared_identity.remote_id),
                IcmpReplyIdRequest::Fixed(realized_shared_identity.source_id),
                IcmpReplyIdRequest::Fixed(realized_shared_identity.reply_id),
            ) {
                Ok(plan) => plan,
                Err(error) => release_construction_error!(error),
            }
        } else {
            effective_plan
        };
        let upstream_parser = match select_packet_parser(
            stored_plan.protocol(),
            socket2::Domain::for_address(upstream_local_kernel_addr),
            upstream_policy,
        ) {
            Ok(parser) => parser,
            Err(error) => release_construction_error!(error),
        };
        let listen_evidence_key =
            SocketEvidenceKey::initial(SocketRole::Listener, socket_slot, listen_local_kernel_addr);
        let upstream_evidence_key = SocketEvidenceKey::initial(
            SocketRole::Upstream,
            socket_slot,
            upstream_local_kernel_addr,
        );
        if let Err(error) = client_sock.bind_authority_identity(
            SocketRole::Listener,
            socket_slot,
            listen_evidence_key.generation,
            false,
        ) {
            release_construction_error!(io::Error::other(error));
        }
        if let Err(error) = sock.bind_authority_identity(
            SocketRole::Upstream,
            socket_slot,
            upstream_evidence_key.generation,
            false,
        ) {
            release_construction_error!(io::Error::other(error));
        }
        if let Err(error) = client_sock.configure_worker_io_lanes_from_workspace(worker_io_lanes) {
            release_construction_error!(io::Error::other(error));
        }
        if let Err(error) = sock.configure_worker_io_lanes_from_workspace(worker_io_lanes) {
            release_construction_error!(io::Error::other(error));
        }
        if debug_sockets {
            publish_socket_evidence(listen_evidence_key, Create, listen_local_kernel_addr);
            publish_socket_evidence(upstream_evidence_key, Create, upstream_local_kernel_addr);
        }
        let manager = Self {
            socket_slot,
            manager_capacity,
            worker_io_lanes,
            listener_receiver: ReceiverRegistryV1::new(&client_sock),
            client_listen: ClientListenState {
                sock: client_sock,
                metadata: ListenerMetadata {
                    listen_local_filter,
                    listen_local_kernel_addr,
                    evidence_key: listen_evidence_key,
                    flow: None,
                    listener_flow: SocketLegFlow::empty(),
                    sock_type: listen_sock_type,
                    policy: listen_policy,
                    parser: listen_parser,
                },
            },
            listen_target,
            listen_proto,
            listen_debug_unconnected,
            listen_worker_socket_policy,
            upstream_receiver: ReceiverRegistryV1::new(&sock),
            upstream_state: UpstreamState {
                sock,
                metadata: UpstreamMetadata {
                    upstream_remote_filter: upstream_remote,
                    upstream_local_filter: upstream_local,
                    upstream_local_kernel_addr,
                    evidence_key: upstream_evidence_key,
                    upstream_flow,
                    sock_type: upstream_sock_type,
                    policy: upstream_policy,
                    parser: upstream_parser,
                },
            },
            upstream_target,
            upstream_plan: stored_plan,
            upstream_debug_unconnected,
            upstream_icmp_kernel_echo_self_handshake,
            debug_sockets,
            timeout_action: timeout_act,
            version: VersionClock::new(),
        };
        Ok(manager)
    }
}

struct EffectiveUpstreamInput<'a> {
    upstream_plan: &'a super::ResolvedUpstreamSocketPlanV1,
    shared_upstream_identity:
        Option<&'a Arc<AuthorityOnceLock<IdentityAllocation, SharedUpstreamIdentity>>>,
}

impl EffectiveUpstreamInput<'_> {
    fn resolve(self) -> io::Result<super::ResolvedUpstreamSocketPlanV1> {
        if self.upstream_plan.worker_policy().shares_icmp_identity()
            && self.shared_upstream_identity.is_none()
        {
            return Err(io::Error::other(
                "shared ICMP upstream policy requires one shared identity authority",
            ));
        }
        let pinned = self
            .shared_upstream_identity
            .and_then(|identity| identity.get())
            .copied();
        self.upstream_plan.with_effective_identity(
            pinned.map_or(self.upstream_plan.remote(), |identity| {
                self.upstream_plan.remote().with_id(identity.remote_id)
            }),
            pinned.map_or(self.upstream_plan.source_request(), |identity| {
                IcmpReplyIdRequest::Fixed(identity.source_id)
            }),
            pinned.map_or(self.upstream_plan.reply_request(), |identity| {
                IcmpReplyIdRequest::Fixed(identity.reply_id)
            }),
        )
    }
}

fn effective_upstream_plan(
    init: &SocketManagerInit,
) -> io::Result<super::ResolvedUpstreamSocketPlanV1> {
    EffectiveUpstreamInput {
        upstream_plan: &init.upstream_plan,
        shared_upstream_identity: init.shared_upstream_identity.as_ref(),
    }
    .resolve()
}
pub(crate) mod manager_listener_replacement {
    use crate::deferred_observability::SocketTransitionActionV1::ReplaceListenerOnClear;
    use crate::flow_key::SocketLegFlow;
    use crate::net::managed_socket::AssociationState;
    use crate::net::managed_socket::DescriptorRetirementV1;
    use crate::net::managed_socket::ReplacementPublicationReservationV1;
    use crate::net::packet_headers::select_packet_parser;
    use crate::net::sock_mgr::manager::publish_socket_evidence;
    use crate::net::sock_mgr::manager_types::SocketManager;
    use crate::net::sock_mgr::receiver_slot::StagedReceiverV1;
    use crate::net::sock_mgr::state::{ClientListenState, ListenerMetadata};
    use crate::net::sock_mgr::{ReceiverRole, SocketEvidenceKey};
    use crate::net::socket::ListenerSocketRequestV1;
    use crate::net::socket::PreparedWorkerListenerSocketV1;
    use crate::net::socket::RealizedListenerSocketV1;
    use crate::net::socket::prepare_socket;
    use crate::net::socket::{make_socket, resolve_first};
    use std::io;
    use std::net::SocketAddr;

    #[must_use = "prepared listener replacement must enter the consuming clear transaction"]
    pub(in crate::net::sock_mgr) struct PreparedListenerReplacementV1 {
        socket: PreparedWorkerListenerSocketV1,
        evidence: SocketEvidenceKey,
    }

    impl PreparedListenerReplacementV1 {
        pub(in crate::net::sock_mgr) fn retire_unpublished(self) -> io::Result<()> {
            self.socket.retire_unpublished()
        }
    }

    impl SocketManager {
        pub(in crate::net::sock_mgr) fn prepare_listener_replacement_on_clear(
            &self,
            state: &ClientListenState,
        ) -> io::Result<PreparedListenerReplacementV1> {
            let bound_listener = state.listen_local_filter.to_socket_addr();
            let evidence = state
                .evidence_key
                .replacement(bound_listener)
                .map_err(io::Error::other)?;
            let socket = prepare_socket(ListenerSocketRequestV1 {
                bind_addr: bound_listener,
                socket_slot: self.socket_slot,
                generation: evidence.generation,
                protocol: self.listen_proto,
                worker_policy: self.listen_worker_socket_policy,
                timeout_action: self.timeout_action,
                debug_unconnected: self.listen_debug_unconnected,
                allow_debug_kernel_echo_self_handshake: self
                    .upstream_icmp_kernel_echo_self_handshake,
            })?
            .configure_worker_publication(
                self.socket_slot,
                evidence.generation,
                self.worker_io_lanes,
            )?;
            Ok(PreparedListenerReplacementV1 { socket, evidence })
        }

        pub(in crate::net::sock_mgr) fn replace_listener_after_transition_failure(
            &self,
            state: &mut ClientListenState,
        ) -> io::Result<()> {
            // Recreate the requested bind, not the realized kernel address. In
            // particular, a requested `:0` must obtain a fresh ephemeral port
            // while stale clones may still own the failed descriptor.
            let requested_bind = resolve_first(&self.listen_target)?;
            if matches!(state.sock.association(), AssociationState::Retired { .. }) {
                return self.build_listener_bound_to(state, requested_bind);
            }
            self.replace_listener_bound_to(state, requested_bind)
        }

        pub(in crate::net::sock_mgr) fn build_listener_replacement_on_clear(
            &mut self,
            state: &mut ClientListenState,
            prepared: PreparedListenerReplacementV1,
        ) -> io::Result<(ReplacementPublicationReservationV1, StagedReceiverV1)> {
            let RealizedListenerSocketV1 {
                socket,
                logical_local,
                kernel_local,
                socket_type,
                policy,
            } = prepared.socket.bind_and_verify()?;
            let old_socket = std::mem::replace(&mut state.sock, socket);
            old_socket.terminal_release();
            state.listen_local_filter = logical_local;
            state.listen_local_kernel_addr = kernel_local;
            state.evidence_key = prepared.evidence;
            state.sock_type = socket_type;
            state.policy = policy;
            state.parser = select_packet_parser(
                self.listen_proto,
                socket2::Domain::for_address(kernel_local),
                policy,
            )?;
            state.flow = None;
            state.listener_flow = SocketLegFlow::empty();
            let receiver = self
                .stage_receiver(ReceiverRole::Listener, &state.sock)
                .map_err(io::Error::other)?;
            let publication = state
                .sock
                .reserve_replacement_publication()
                .map_err(io::Error::other)?;
            Ok((publication, receiver))
        }

        fn replace_listener_bound_to(
            &self,
            state: &mut ClientListenState,
            bind_addr: SocketAddr,
        ) -> io::Result<()> {
            // Close I/O admission before binding the same-port replacement. A
            // reuse-port socket becomes eligible for kernel delivery as soon as
            // bind succeeds, so preparing a bound socket before quiescence can
            // steal traffic from the still-authoritative descriptor.
            let reservation = state.sock.reserve_replacement().map_err(io::Error::other)?;
            reservation
                .into_retired_for_replacement()
                .and_then(DescriptorRetirementV1::publish_retired)
                .map_err(io::Error::other)?;
            self.build_listener_bound_to(state, bind_addr)?;
            state
                .sock
                .reserve_replacement_publication()
                .map_err(io::Error::other)?
                .publish()
                .map_err(io::Error::other)
        }

        fn build_listener_bound_to(
            &self,
            state: &mut ClientListenState,
            bind_addr: SocketAddr,
        ) -> io::Result<()> {
            let replacement_evidence = state
                .evidence_key
                .replacement(bind_addr)
                .map_err(io::Error::other)?;
            let RealizedListenerSocketV1 {
                socket: replacement,
                logical_local,
                kernel_local: kernel_addr,
                socket_type,
                policy,
            } = make_socket(ListenerSocketRequestV1 {
                bind_addr,
                socket_slot: self.socket_slot,
                generation: replacement_evidence.generation,
                protocol: self.listen_proto,
                worker_policy: self.listen_worker_socket_policy,
                timeout_action: self.timeout_action,
                debug_unconnected: self.listen_debug_unconnected,
                allow_debug_kernel_echo_self_handshake: self
                    .upstream_icmp_kernel_echo_self_handshake,
            })?;
            replacement
                .bind_authority_identity(
                    pkthere_socket_policy::v1::SocketRole::Listener,
                    self.socket_slot,
                    replacement_evidence.generation,
                    true,
                )
                .map_err(io::Error::other)?;
            replacement
                .configure_worker_io_lanes_from_workspace(self.worker_io_lanes)
                .map_err(io::Error::other)?;
            let parser = select_packet_parser(
                self.listen_proto,
                socket2::Domain::for_address(kernel_addr),
                policy,
            )?;
            let old_socket = std::mem::replace(&mut state.sock, replacement);
            old_socket.terminal_release();
            state.listen_local_filter = logical_local;
            state.listen_local_kernel_addr = kernel_addr;
            state.evidence_key = replacement_evidence;
            state.sock_type = socket_type;
            state.policy = policy;
            state.parser = parser;
            state.flow = None;
            state.listener_flow = SocketLegFlow::empty();
            Ok(())
        }

        pub(crate) fn log_listener_replacement_evidence(&self, listener: &ListenerMetadata) {
            if self.debug_sockets {
                publish_socket_evidence(
                    listener.evidence_key,
                    ReplaceListenerOnClear,
                    listener.listen_local_kernel_addr,
                );
            }
        }
    }
}
