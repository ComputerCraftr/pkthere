use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::authority::OperationId::SocketBind;
use crate::authority::OperationId::SocketConfigure;
#[cfg(not(windows))]
use crate::authority::OperationId::SocketCreate;
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::audited_operation;
use crate::cli::{SupportedProtocol, TimeoutAction};
use crate::endpoint::LogicalEndpoint;
use crate::net::icmp_support::choose_upstream_icmp_ids;
use crate::net::managed_socket::ManagedSocket;
use crate::net::managed_socket::PreparedManagedListenerSocketV1;
use crate::net::managed_socket::PreparedManagedUpstreamSocketV1;
use crate::net::managed_socket::PreparedWorkerManagedListenerSocketV1;
use crate::net::managed_socket::SocketAuthorityIdentity;
use crate::net::managed_socket::realization::{Created, RealizingSocket};
#[cfg(windows)]
use crate::windows_restricted_runtime::WindowsSocketTransferV1;
#[cfg(windows)]
use crate::windows_restricted_runtime::create_socket_v1;
use pkthere_socket_policy::v1::{
    IcmpPolicyIntent, ListenerSocketSetupPolicy, ListenerWorkerSocketPolicy, ProtocolPolicyIntent,
    ResolvedIcmpSocketPolicy, ResolvedSocketPolicy, ReusePortAction, SocketCreateSpec,
    SocketCreationFailureClass, SocketCreationPlan, SocketLifecycleContext, SocketPathContext,
    SocketPolicyContext, SocketPostBindPolicy, SocketRole, UpstreamBindAddress,
    UpstreamSocketBindPolicy, UpstreamWorkerSocketPolicy, listener_socket_bind_policy,
    listener_socket_creation_policy, listener_socket_setup_policy,
    resolve_listener_socket_policy_for_creation_path_with_lifecycle,
    resolve_socket_policy_for_creation_path_with_lifecycle, reuse_port_action,
    socket_post_bind_policy, upstream_socket_bind_policy,
};
use socket2::{Domain, SockAddr, Socket, Type};

#[cfg(test)]
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::SocketAddr;

mod addressing;
mod platform;

use addressing::apply_post_bind_policy;
use addressing::resolve_route_local_ip;
use addressing::socket_addr_for_domain;
use addressing::wildcard_bind_addr;
#[cfg(not(windows))]
pub(in crate::net) use platform::unavailable_platform_io_error;
pub(crate) use platform::{family_changed, resolve_first};

const MAX_INTERRUPTED_SOCKET_CREATE_ATTEMPTS: u8 = 8;
const SOCKET_CREATION_RETRY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalSocketIdentity {
    logical_filter: LogicalEndpoint,
    kernel_addr: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UpstreamEndpointIdentity {
    local: LocalSocketIdentity,
    remote_filter: LogicalEndpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UpstreamSocketIdentityPlan {
    local_id: u16,
    remote_id: u16,
    bind: UpstreamSocketBindPolicy,
}

fn protocol_policy_intent(
    protocol: SupportedProtocol,
    icmp: IcmpPolicyIntent,
) -> ProtocolPolicyIntent {
    match protocol {
        SupportedProtocol::UDP => ProtocolPolicyIntent::Udp,
        SupportedProtocol::ICMP => ProtocolPolicyIntent::Icmp(icmp),
    }
}

#[inline]
fn effective_kernel_id(
    requested_id: u16,
    kernel_local_sa: SocketAddr,
    icmp_policy: Option<ResolvedIcmpSocketPolicy>,
) -> u16 {
    icmp_policy
        .and_then(|policy| policy.trusted_kernel_local_id(kernel_local_sa.port()))
        .unwrap_or_else(|| {
            if icmp_policy.is_some() {
                requested_id
            } else {
                kernel_local_sa.port()
            }
        })
}

fn resolve_listener_endpoint_identity(
    requested_bind: SocketAddr,
    kernel_local_sa: SocketAddr,
    policy: ResolvedSocketPolicy,
) -> LocalSocketIdentity {
    let kernel_id = effective_kernel_id(requested_bind.port(), kernel_local_sa, policy.icmp);
    let logical_local = if requested_bind.port() == 0 {
        LogicalEndpoint::from_socket_addr_with_id(requested_bind, kernel_id)
    } else {
        LogicalEndpoint::from_socket_addr(requested_bind)
    };

    LocalSocketIdentity {
        logical_filter: logical_local,
        kernel_addr: kernel_local_sa,
    }
}

#[inline]
fn resolve_upstream_socket_identity_plan(
    requested_local_id: u16,
    requested_remote_id: u16,
    policy: ResolvedSocketPolicy,
) -> UpstreamSocketIdentityPlan {
    let (local_id, remote_id) = if let Some(icmp_policy) = policy.icmp {
        let ids = choose_upstream_icmp_ids(requested_local_id, requested_remote_id, 0, icmp_policy);
        (ids.local_id, ids.remote_id)
    } else {
        (requested_local_id, requested_remote_id)
    };
    UpstreamSocketIdentityPlan {
        local_id,
        remote_id,
        bind: upstream_socket_bind_policy(policy, local_id, requested_local_id),
    }
}

fn resolve_upstream_endpoint_identity(
    remote_addr: SocketAddr,
    planned_local_id: u16,
    planned_remote_id: u16,
    actual_local_sa: SocketAddr,
    policy: ResolvedSocketPolicy,
) -> UpstreamEndpointIdentity {
    let (local_id, remote_id) = if let Some(icmp_policy) = policy.icmp {
        let ids = choose_upstream_icmp_ids(
            planned_local_id,
            planned_remote_id,
            actual_local_sa.port(),
            icmp_policy,
        );
        (ids.local_id, ids.remote_id)
    } else {
        (actual_local_sa.port(), planned_remote_id)
    };
    let local_filter = LogicalEndpoint::from_socket_addr_with_id(actual_local_sa, local_id);
    let remote_filter = LogicalEndpoint::from_socket_addr_with_id(remote_addr, remote_id);
    UpstreamEndpointIdentity {
        local: LocalSocketIdentity {
            logical_filter: local_filter,
            kernel_addr: actual_local_sa,
        },
        remote_filter,
    }
}

#[inline]
fn set_best_effort_socket_buffers(sock: &Socket) {
    let operation = audited_operation(SocketConfigure);
    // Buffer sizing is an optimization; some platforms cap or reject these values.
    drop(sock.set_recv_buffer_size(1 << 20));
    drop(sock.set_send_buffer_size(1 << 20));
    operation.terminal_release();
}

fn set_reuse_address(sock: &Socket) -> io::Result<()> {
    let operation = audited_operation(SocketConfigure);
    let result = sock.set_reuse_address(true);
    operation.terminal_release();
    result
}

fn set_reuse_port_from_policy(sock: &Socket, requested: bool, role: &str) -> io::Result<()> {
    match reuse_port_action(requested) {
        ReusePortAction::Disabled => Ok(()),
        ReusePortAction::Enable => platform::enable_reuse_port(sock),
        ReusePortAction::Unsupported => Err(io::Error::other(format!(
            "{role} policy requested SO_REUSEPORT on an unsupported target"
        ))),
    }
}

/// Create a UDP or ICMP socket bound to `bind_addr`, returning its policy-derived kernel identity.
#[must_use = "a realized listener socket and its verified policy must remain together"]
pub(crate) struct RealizedListenerSocketV1 {
    pub(crate) socket: ManagedSocket,
    pub(crate) logical_local: LogicalEndpoint,
    pub(crate) kernel_local: SocketAddr,
    pub(crate) socket_type: Type,
    pub(crate) policy: ResolvedSocketPolicy,
}

/// Complete listener construction intent. Keeping the authority identity and
/// policy inputs in one value prevents positional call sites from mixing a
/// generation or debug policy belonging to another listener realization.
#[derive(Clone, Copy)]
pub(crate) struct ListenerSocketRequestV1 {
    pub(crate) bind_addr: SocketAddr,
    pub(crate) socket_slot: u32,
    pub(crate) generation: u64,
    pub(crate) protocol: SupportedProtocol,
    pub(crate) worker_policy: ListenerWorkerSocketPolicy,
    pub(crate) timeout_action: TimeoutAction,
    pub(crate) debug_unconnected: bool,
    pub(crate) allow_debug_kernel_echo_self_handshake: bool,
}

/// Unpublished listener descriptor and heap-backed state prepared before gate closure.
#[must_use = "prepared listener must be bound and verified or retired"]
pub(crate) struct PreparedListenerSocketV1 {
    socket: PreparedManagedListenerSocketV1,
    requested_bind: SocketAddr,
    kernel_bind: SocketAddr,
    socket_type: Type,
    policy: ResolvedSocketPolicy,
}

/// Preallocated replacement listener consumed into one fully bound, verified socket.
#[must_use = "worker-prepared listener must be bound and verified or retired"]
pub(crate) struct PreparedWorkerListenerSocketV1 {
    socket: PreparedWorkerManagedListenerSocketV1,
    requested_bind: SocketAddr,
    kernel_bind: SocketAddr,
    socket_type: Type,
    policy: ResolvedSocketPolicy,
}

impl PreparedListenerSocketV1 {
    pub(crate) fn configure_worker_publication(
        self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> Result<PreparedWorkerListenerSocketV1, io::Error> {
        Ok(PreparedWorkerListenerSocketV1 {
            socket: self
                .socket
                .configure_worker_publication(socket_slot, generation, worker_count)
                .map_err(io::Error::other)?,
            requested_bind: self.requested_bind,
            kernel_bind: self.kernel_bind,
            socket_type: self.socket_type,
            policy: self.policy,
        })
    }

    pub(crate) fn bind_and_verify(self) -> io::Result<RealizedListenerSocketV1> {
        bind_prepared_listener(
            self.socket,
            self.requested_bind,
            self.kernel_bind,
            self.socket_type,
            self.policy,
        )
    }
}

impl PreparedWorkerListenerSocketV1 {
    pub(crate) fn bind_and_verify(self) -> io::Result<RealizedListenerSocketV1> {
        bind_prepared_listener(
            self.socket.into_prepared(),
            self.requested_bind,
            self.kernel_bind,
            self.socket_type,
            self.policy,
        )
    }

    pub(crate) fn retire_unpublished(self) -> io::Result<()> {
        self.socket.retire_unpublished().map_err(io::Error::other)
    }
}

fn bind_prepared_listener(
    socket: PreparedManagedListenerSocketV1,
    requested_bind: SocketAddr,
    kernel_bind: SocketAddr,
    socket_type: Type,
    policy: ResolvedSocketPolicy,
) -> io::Result<RealizedListenerSocketV1> {
    let (socket, kernel_local) = socket
        .bind_and_verify(kernel_bind)
        .map_err(io::Error::other)?;
    let identity = resolve_listener_endpoint_identity(requested_bind, kernel_local, policy);
    Ok(RealizedListenerSocketV1 {
        socket,
        logical_local: identity.logical_filter,
        kernel_local: identity.kernel_addr,
        socket_type,
        policy,
    })
}

pub(crate) fn make_socket(
    request: ListenerSocketRequestV1,
) -> io::Result<RealizedListenerSocketV1> {
    prepare_socket(request)?.bind_and_verify()
}

pub(crate) fn prepare_socket(
    request: ListenerSocketRequestV1,
) -> io::Result<PreparedListenerSocketV1> {
    let ListenerSocketRequestV1 {
        bind_addr,
        socket_slot,
        generation,
        protocol,
        worker_policy,
        timeout_action,
        debug_unconnected,
        allow_debug_kernel_echo_self_handshake,
    } = request;
    let domain = Domain::for_address(bind_addr);
    let creation = listener_socket_creation_policy(protocol, domain);
    let (realizing, created) = create_socket_from_policy(creation).map_err(io::Error::other)?;
    let sock_type = created.socket_type;
    let setup = listener_socket_setup_policy(worker_policy, created.path);

    let policy = resolve_listener_socket_policy_for_creation_path_with_lifecycle(
        protocol_policy_intent(
            protocol,
            IcmpPolicyIntent {
                disable_disjoint_ids: false,
                allow_debug_kernel_echo_self_handshake,
            },
        ),
        sock_type,
        timeout_action,
        debug_unconnected,
        SocketPolicyContext {
            path: SocketPathContext {
                family: Domain::for_address(bind_addr),
                creation_path: created.path,
            },
            lifecycle: SocketLifecycleContext::for_requested_bind(
                bind_addr,
                worker_policy.reuse_address,
                worker_policy.reuse_port,
            ),
        },
        worker_policy,
    );

    let kernel_bind_addr = SocketAddr::new(
        bind_addr.ip(),
        listener_socket_bind_policy(created.path, bind_addr.port()).kernel_id,
    );
    let construction_authority_identity =
        SocketAuthorityIdentity::for_role(SocketRole::Listener, socket_slot, generation);
    let socket = realizing.prepare_listener_before_bind(
        construction_authority_identity,
        kernel_bind_addr,
        setup,
        policy,
    )?;
    Ok(PreparedListenerSocketV1 {
        socket,
        requested_bind: bind_addr,
        kernel_bind: kernel_bind_addr,
        socket_type: sock_type,
        policy,
    })
}

fn create_socket_from_policy(
    policy: SocketCreationPlan,
) -> Result<(RealizingSocket<Created>, SocketCreateSpec), SocketCreationError> {
    create_socket_from_policy_with(policy, &mut SystemSocketCreatorV1)
}

trait SocketCreatorV1 {
    fn create(&mut self, spec: SocketCreateSpec) -> io::Result<CreatedSocketOwnershipV1>;
}

struct SystemSocketCreatorV1;

#[must_use = "created descriptor ownership must enter socket realization"]
struct CreatedSocketOwnershipV1 {
    socket: Socket,
    #[cfg(windows)]
    transfer: Option<WindowsSocketTransferV1>,
}

impl CreatedSocketOwnershipV1 {
    fn system(spec: SocketCreateSpec) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let (socket, transfer) = create_socket_v1(spec)?;
            Ok(Self {
                socket,
                transfer: Some(transfer),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                socket: create_socket_locally(spec)?,
            })
        }
    }

    #[cfg(test)]
    fn scripted(socket: Socket) -> Self {
        Self {
            socket,
            #[cfg(windows)]
            transfer: None,
        }
    }

    fn into_realizing(self, spec: SocketCreateSpec) -> RealizingSocket<Created> {
        #[cfg(windows)]
        {
            RealizingSocket::new(self.socket, spec, self.transfer)
        }
        #[cfg(not(windows))]
        {
            RealizingSocket::new(self.socket, spec)
        }
    }
}

impl SocketCreatorV1 for SystemSocketCreatorV1 {
    fn create(&mut self, spec: SocketCreateSpec) -> io::Result<CreatedSocketOwnershipV1> {
        CreatedSocketOwnershipV1::system(spec)
    }
}

#[cfg(test)]
type SocketCreationAttemptV1 = (
    Result<(RealizingSocket<Created>, SocketCreateSpec), SocketCreationError>,
    Vec<SocketCreateSpec>,
);

#[cfg(test)]
fn create_socket_from_policy_using(
    policy: SocketCreationPlan,
    outcomes: VecDeque<io::Result<Socket>>,
) -> SocketCreationAttemptV1 {
    let mut creator = TestSocketCreatorV1 {
        outcomes,
        attempts: Vec::new(),
    };
    let result = create_socket_from_policy_with(policy, &mut creator);
    (result, creator.attempts)
}

fn create_socket_from_policy_with(
    policy: SocketCreationPlan,
    create: &mut impl SocketCreatorV1,
) -> Result<(RealizingSocket<Created>, SocketCreateSpec), SocketCreationError> {
    let primary = create_socket_with_retry(policy.primary, create)?;
    match primary {
        SocketCreationAttempt::Created(socket) => {
            Ok((socket.into_realizing(policy.primary), policy.primary))
        }
        SocketCreationAttempt::Failed(primary_error) => {
            let Some(fallback) = policy.fallback else {
                return Err(SocketCreationError::Candidate(primary_error));
            };
            if fallback.from != policy.primary || !fallback.permits(primary_error.class) {
                return Err(SocketCreationError::Candidate(primary_error));
            }
            match create_socket_with_retry(fallback.to, create)? {
                SocketCreationAttempt::Created(socket) => {
                    Ok((socket.into_realizing(fallback.to), fallback.to))
                }
                SocketCreationAttempt::Failed(fallback_error) => {
                    Err(SocketCreationError::CandidatesExhausted {
                        primary: primary_error,
                        fallback: fallback_error,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
struct TestSocketCreatorV1 {
    outcomes: VecDeque<io::Result<Socket>>,
    attempts: Vec<SocketCreateSpec>,
}

#[cfg(test)]
impl SocketCreatorV1 for TestSocketCreatorV1 {
    fn create(&mut self, spec: SocketCreateSpec) -> io::Result<CreatedSocketOwnershipV1> {
        self.attempts.push(spec);
        self.outcomes
            .pop_front()
            .unwrap_or_else(|| {
                Err(io::Error::other(
                    "scripted socket creator exhausted its exact outcomes",
                ))
            })
            .map(CreatedSocketOwnershipV1::scripted)
    }
}

enum SocketCreationAttempt {
    Created(CreatedSocketOwnershipV1),
    Failed(SocketCreationFailure),
}

#[derive(Debug)]
struct SocketCreationFailure {
    spec: SocketCreateSpec,
    class: SocketCreationFailureClass,
    attempts: u8,
    source: io::Error,
}

#[derive(Debug)]
enum SocketCreationError {
    Candidate(SocketCreationFailure),
    CandidatesExhausted {
        primary: SocketCreationFailure,
        fallback: SocketCreationFailure,
    },
    RetryDeadlineOverflow,
}

impl fmt::Display for SocketCreationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} failed as {:?} after {} attempt(s), OS code {:?}: {}",
            self.spec,
            self.class,
            self.attempts,
            self.source.raw_os_error(),
            self.source
        )
    }
}

impl fmt::Display for SocketCreationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Candidate(failure) => {
                write!(formatter, "socket candidate creation failed: {failure}")
            }
            Self::CandidatesExhausted { primary, fallback } => write!(
                formatter,
                "socket creation candidates failed; primary {primary}; fallback {fallback}"
            ),
            Self::RetryDeadlineOverflow => {
                formatter.write_str("socket creation retry deadline overflowed")
            }
        }
    }
}

impl std::error::Error for SocketCreationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Candidate(failure)
            | Self::CandidatesExhausted {
                primary: failure, ..
            } => Some(&failure.source),
            Self::RetryDeadlineOverflow => None,
        }
    }
}

fn create_socket_with_retry(
    spec: SocketCreateSpec,
    create: &mut impl SocketCreatorV1,
) -> Result<SocketCreationAttempt, SocketCreationError> {
    let deadline = std::time::Instant::now()
        .checked_add(SOCKET_CREATION_RETRY_DEADLINE)
        .ok_or(SocketCreationError::RetryDeadlineOverflow)?;
    let mut attempts = 0_u8;
    loop {
        attempts = attempts
            .checked_add(1)
            .ok_or(SocketCreationError::RetryDeadlineOverflow)?;
        match create.create(spec) {
            Ok(socket) => return Ok(SocketCreationAttempt::Created(socket)),
            Err(error)
                if classify_creation_error(&error)
                    == SocketCreationFailureClass::TransientInterrupted
                    && attempts < MAX_INTERRUPTED_SOCKET_CREATE_ATTEMPTS
                    && std::time::Instant::now() < deadline => {}
            Err(error) => {
                return Ok(SocketCreationAttempt::Failed(SocketCreationFailure {
                    spec,
                    class: classify_creation_error(&error),
                    attempts,
                    source: error,
                }));
            }
        }
    }
}

#[cfg(test)]
fn create_socket_with_retry_using(
    spec: SocketCreateSpec,
    outcomes: VecDeque<io::Result<Socket>>,
) -> (
    Result<SocketCreationAttempt, SocketCreationError>,
    Vec<SocketCreateSpec>,
) {
    let mut creator = TestSocketCreatorV1 {
        outcomes,
        attempts: Vec::new(),
    };
    let result = create_socket_with_retry(spec, &mut creator);
    (result, creator.attempts)
}

fn classify_creation_error(error: &io::Error) -> SocketCreationFailureClass {
    platform::classify_socket_creation_error(error)
}

#[cfg(not(windows))]
fn create_socket_locally(spec: SocketCreateSpec) -> io::Result<Socket> {
    let operation = audited_operation(SocketCreate);
    let result = Socket::new(spec.domain, spec.socket_type, spec.protocol);
    operation.terminal_release();
    result
}

fn bind_socket(socket: &Socket, address: SocketAddr) -> io::Result<()> {
    let operation = audited_operation(SocketBind);
    let result = socket.bind(&SockAddr::from(address));
    operation.terminal_release();
    result
}

fn inspect_local_addr(socket: &Socket) -> io::Result<SockAddr> {
    let operation = audited_operation(SocketLocalInspection);
    let result = socket.local_addr();
    operation.terminal_release();
    result
}

fn inspect_inet_local_addr(socket: &Socket, stage: &str) -> io::Result<SocketAddr> {
    inspect_local_addr(socket)?.as_socket().ok_or_else(|| {
        io::Error::other(format!(
            "socket exposed a non-INET local address during {stage}"
        ))
    })
}

pub(in crate::net) fn configure_unpublished_listener_socket_before_bind(
    sock: &Socket,
    policy: ListenerSocketSetupPolicy,
) -> io::Result<()> {
    set_best_effort_socket_buffers(sock);
    if policy.worker.reuse_address {
        set_reuse_address(sock)?;
    }
    set_reuse_port_from_policy(sock, policy.worker.reuse_port, "listener")?;
    if !policy.bind_requested_address {
        return Err(io::Error::other(
            "listener setup policy omitted its required bind operation",
        ));
    }
    Ok(())
}

pub(in crate::net) fn finish_unpublished_listener_socket_bind(
    sock: &Socket,
    bind_addr: SocketAddr,
    post_bind: SocketPostBindPolicy,
) -> io::Result<()> {
    bind_socket(sock, bind_addr)?;
    apply_post_bind_policy(sock, post_bind)
}

pub(in crate::net) fn configure_unpublished_upstream_socket(
    sock: &Socket,
    spec: SocketCreateSpec,
    requested_bind: SocketAddr,
    bind_policy: UpstreamSocketBindPolicy,
    worker_policy: UpstreamWorkerSocketPolicy,
    should_connect: bool,
) -> io::Result<()> {
    set_best_effort_socket_buffers(sock);
    if worker_policy.reuse_address {
        set_reuse_address(sock)?;
    }
    set_reuse_port_from_policy(sock, worker_policy.reuse_port, "upstream worker")?;
    if !should_connect || bind_policy.bind_before_connect {
        bind_socket(sock, requested_bind)?;
    }
    apply_post_bind_policy(sock, socket_post_bind_policy(spec.path))
}

/// Create and connect a socket suitable for forwarding data to `dest`.
#[derive(Clone, Copy)]
pub(crate) struct UpstreamSocketRequest {
    pub(crate) dest: LogicalEndpoint,
    pub(crate) proto: SupportedProtocol,
    pub(crate) req_local_id: u16,
    pub(crate) creation: pkthere_socket_policy::v1::SocketCreationPlan,
    pub(crate) timeout_act: TimeoutAction,
    pub(crate) debug_unconnected: bool,
    pub(crate) force_raw_wildcard_icmp: bool,
    pub(crate) allow_debug_kernel_echo_self_handshake: bool,
    pub(crate) worker_socket_policy: UpstreamWorkerSocketPolicy,
    pub(crate) authority_identity: (u32, u64, bool),
}

/// Fully realized upstream descriptor and the policy-derived identities that
/// must be published with it. Keeping these values together prevents manager
/// initialization and replacement from accidentally mixing metadata from a
/// different socket realization.
pub(crate) struct RealizedUpstreamSocket {
    pub(crate) socket: ManagedSocket,
    pub(crate) local_filter: LogicalEndpoint,
    pub(crate) remote_filter: LogicalEndpoint,
    pub(crate) local_kernel_addr: SocketAddr,
    pub(crate) socket_type: Type,
    pub(crate) policy: ResolvedSocketPolicy,
}

/// Unpublished upstream descriptor plus the exact bind, peer, policy, and
/// authority identity prepared before topology admission closes.  Binding is
/// deliberately deferred so a fixed local port can be reused only after the
/// old descriptor has been physically retired.
#[must_use = "prepared upstream socket must be realized or retired"]
pub(crate) struct PreparedUpstreamSocketV1 {
    socket: PreparedManagedUpstreamSocketV1,
    socket_type: Type,
    policy: ResolvedSocketPolicy,
    requested_destination: SocketAddr,
    planned_local_id: u16,
    planned_remote_id: u16,
}

pub(crate) fn make_upstream_socket_for(
    request: UpstreamSocketRequest,
) -> io::Result<RealizedUpstreamSocket> {
    prepare_upstream_socket_for(request)?.realize()
}

pub(crate) fn prepare_upstream_socket_for(
    request: UpstreamSocketRequest,
) -> io::Result<PreparedUpstreamSocketV1> {
    let UpstreamSocketRequest {
        dest,
        proto,
        req_local_id,
        creation,
        timeout_act,
        debug_unconnected,
        force_raw_wildcard_icmp,
        allow_debug_kernel_echo_self_handshake,
        worker_socket_policy,
        authority_identity,
    } = request;
    let domain = dest.domain();
    let is_icmp = proto == SupportedProtocol::ICMP;
    let force_raw_wildcard =
        is_icmp && force_raw_wildcard_icmp && dest.id() == 0 && req_local_id == 0;
    if force_raw_wildcard_icmp && !force_raw_wildcard {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--debug-force-raw-icmp-wildcard-upstream requires upstream ICMP wildcard remote/local ids",
        ));
    }

    if creation.primary.domain != domain {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "resolved upstream socket plan belongs to a different address family",
        ));
    }
    let (realizing, created) = create_socket_from_policy(creation).map_err(|err| {
        if force_raw_wildcard {
            io::Error::other(format!(
                "--debug-force-raw-icmp-wildcard-upstream requires RAW ICMP socket support: {err}"
            ))
        } else {
            io::Error::other(err)
        }
    })?;
    let sock_type = created.socket_type;

    let icmp_intent = IcmpPolicyIntent {
        disable_disjoint_ids: force_raw_wildcard || allow_debug_kernel_echo_self_handshake,
        allow_debug_kernel_echo_self_handshake,
    };
    let preliminary_policy = resolve_socket_policy_for_creation_path_with_lifecycle(
        SocketRole::Upstream,
        protocol_policy_intent(proto, icmp_intent),
        sock_type,
        timeout_act,
        debug_unconnected,
        SocketPolicyContext {
            path: SocketPathContext {
                family: dest.domain(),
                creation_path: created.path,
            },
            lifecycle: SocketLifecycleContext::for_requested_bind(
                wildcard_bind_addr(domain, req_local_id),
                worker_socket_policy.reuse_address,
                worker_socket_policy.reuse_port,
            ),
        },
    );

    // Resolve any IDs needed before connect/bind. ICMP DGRAM wildcard stays
    // at 0 here so the kernel can assign the concrete ping-socket ID.
    let identity_plan =
        resolve_upstream_socket_identity_plan(req_local_id, dest.id(), preliminary_policy);
    let planned_local_id = identity_plan.local_id;
    let planned_remote_id = identity_plan.remote_id;
    let final_dest = dest.with_id(planned_remote_id);
    let preliminary_connect = preliminary_policy.reuse.starts_connected();
    let requested_bind = match identity_plan.bind.address {
        UpstreamBindAddress::RouteSelected => {
            let bind_ip = resolve_route_local_ip(dest.to_socket_addr())?;
            socket_addr_for_domain(domain, bind_ip, identity_plan.bind.kernel_id)?
        }
        UpstreamBindAddress::Wildcard => wildcard_bind_addr(domain, identity_plan.bind.kernel_id),
    };
    let policy = resolve_socket_policy_for_creation_path_with_lifecycle(
        SocketRole::Upstream,
        protocol_policy_intent(proto, icmp_intent),
        sock_type,
        timeout_act,
        debug_unconnected,
        SocketPolicyContext {
            path: SocketPathContext {
                family: dest.domain(),
                creation_path: created.path,
            },
            lifecycle: SocketLifecycleContext::for_requested_bind(
                requested_bind,
                worker_socket_policy.reuse_address,
                worker_socket_policy.reuse_port,
            ),
        },
    );
    let should_connect = policy.reuse.starts_connected();
    if should_connect != preliminary_connect {
        return Err(io::Error::other(
            "exact upstream bind fingerprint changed startup connection policy",
        ));
    }
    let bind_policy = upstream_socket_bind_policy(policy, planned_local_id, req_local_id);
    if bind_policy != identity_plan.bind {
        return Err(io::Error::other(
            "exact upstream socket policy changed the planned kernel bind identity",
        ));
    }

    let (socket_slot, generation, unpublished_replacement) = authority_identity;
    let construction_authority_identity =
        SocketAuthorityIdentity::for_role(SocketRole::Upstream, socket_slot, generation);
    let socket = realizing.prepare_upstream_before_bind(
        construction_authority_identity,
        requested_bind,
        final_dest.to_socket_addr(),
        bind_policy,
        worker_socket_policy,
        policy,
    )?;
    let mut prepared = PreparedUpstreamSocketV1 {
        socket,
        socket_type: sock_type,
        policy,
        requested_destination: dest.to_socket_addr(),
        planned_local_id,
        planned_remote_id,
    };
    prepared.socket = prepared
        .socket
        .bind_authority_identity(socket_slot, generation, unpublished_replacement)
        .map_err(io::Error::other)?
        .into_prepared();
    Ok(prepared)
}

impl PreparedUpstreamSocketV1 {
    pub(crate) fn retire_unpublished(self) -> io::Result<()> {
        self.socket.retire_unpublished().map_err(io::Error::other)
    }

    pub(crate) fn configure_worker_publication(
        self,
        socket_slot: u32,
        generation: u64,
        worker_count: RuntimeWorkspaceCapacityV1,
    ) -> io::Result<Self> {
        Ok(Self {
            socket: self
                .socket
                .configure_worker_publication(socket_slot, generation, worker_count)
                .map_err(io::Error::other)?
                .into_prepared(),
            ..self
        })
    }

    pub(crate) fn realize(self) -> io::Result<RealizedUpstreamSocket> {
        let Self {
            socket,
            socket_type,
            policy,
            requested_destination,
            planned_local_id,
            planned_remote_id,
        } = self;
        let should_connect = policy.reuse.starts_connected();
        let (managed, actual_local_sa) =
            socket.bind_connect_and_verify().map_err(io::Error::other)?;

        if !should_connect && actual_local_sa.ip().is_unspecified() {
            managed.terminal_release();
            return Err(io::Error::other(
                "unconnected upstream socket must have a concrete local IP address for packet admission filtering",
            ));
        }

        let identity = resolve_upstream_endpoint_identity(
            requested_destination,
            planned_local_id,
            planned_remote_id,
            actual_local_sa,
            policy,
        );
        Ok(RealizedUpstreamSocket {
            socket: managed,
            local_filter: identity.local.logical_filter,
            remote_filter: identity.remote_filter,
            local_kernel_addr: identity.local.kernel_addr,
            socket_type,
            policy,
        })
    }
}

#[cfg(all(test, not(miri)))]
mod tests;
