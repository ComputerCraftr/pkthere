#[cfg(windows)]
use crate::authority::OperationId::SocketCaptureEnable;
#[cfg(unix)]
use crate::authority::OperationId::SocketConfigure;
use crate::authority::audited_operation;
#[cfg(all(test, loom, not(miri), not(windows)))]
use crate::net::managed_socket::PreparedWorkerManagedListenerSocketV1;
use crate::runtime_support::acknowledge_unavailable_target_input;
use pkthere_socket_policy::v1::{SocketCaptureAction, SocketCreationFailureClass};
use socket2::Socket;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    RCVALL_IPLEVEL, SIO_RCVALL, WSAEAFNOSUPPORT, WSAEMFILE, WSAENOBUFS, WSAEPROTONOSUPPORT,
    WSAEPROTOTYPE, WSAESOCKTNOSUPPORT, WSAGetLastError, WSAIoctl,
};

#[cfg(not(windows))]
pub(in crate::net) fn unavailable_platform_io_error(error: &io::Error) -> bool {
    acknowledge_unavailable_target_input(error);
    false
}

pub(super) fn classify_socket_creation_error(error: &io::Error) -> SocketCreationFailureClass {
    if unsupported_candidate(error) {
        return SocketCreationFailureClass::UnsupportedCandidate;
    }
    match error.kind() {
        io::ErrorKind::PermissionDenied => SocketCreationFailureClass::PermissionDenied,
        io::ErrorKind::Interrupted => SocketCreationFailureClass::TransientInterrupted,
        io::ErrorKind::OutOfMemory => SocketCreationFailureClass::ResourceExhausted,
        io::ErrorKind::InvalidInput => SocketCreationFailureClass::InvalidSpecification,
        io::ErrorKind::Unsupported => {
            SocketCreationFailureClass::UnavailableInCurrentExecutionDomain
        }
        _ if resource_exhausted(error) => SocketCreationFailureClass::ResourceExhausted,
        _ => SocketCreationFailureClass::Unexpected,
    }
}

pub(crate) fn resolve_first(addr: &str) -> io::Result<SocketAddr> {
    if let Ok(address) = addr.parse::<SocketAddr>() {
        return Ok(address);
    }
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::other("No address resolved"))
}

pub(crate) const fn family_changed(a: SocketAddr, b: SocketAddr) -> bool {
    !matches!(
        (a, b),
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_))
    )
}

#[cfg(all(test, loom, not(miri), not(windows)))]
impl super::PreparedWorkerListenerSocketV1 {
    pub(in crate::net) fn modeled_for_reresolve_loom(
        socket: PreparedWorkerManagedListenerSocketV1,
    ) -> Self {
        Self {
            socket,
            requested_bind: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            kernel_bind: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            socket_type: socket2::Type::DGRAM,
            policy: pkthere_socket_policy::v1::resolve_socket_policy_with_protocol_intent(
                pkthere_socket_policy::v1::SocketRole::Listener,
                pkthere_socket_policy::v1::ProtocolPolicyIntent::Udp,
                socket2::Type::DGRAM,
                pkthere_socket_policy::v1::TimeoutAction::Drop,
                false,
                socket2::Domain::IPV4,
            ),
        }
    }
}

#[cfg(unix)]
fn unsupported_candidate(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ESOCKTNOSUPPORT | libc::EPROTOTYPE)
    )
}

#[cfg(windows)]
fn unsupported_candidate(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(WSAEAFNOSUPPORT | WSAEPROTONOSUPPORT | WSAEPROTOTYPE | WSAESOCKTNOSUPPORT)
    )
}

#[cfg(not(any(unix, windows)))]
fn unsupported_candidate(error: &io::Error) -> bool {
    unavailable_platform_io_error(error)
}

#[cfg(unix)]
fn resource_exhausted(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
    )
}

#[cfg(windows)]
fn resource_exhausted(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(WSAEMFILE | WSAENOBUFS))
}

#[cfg(not(any(unix, windows)))]
fn resource_exhausted(error: &io::Error) -> bool {
    unavailable_platform_io_error(error)
}

#[cfg(unix)]
pub(super) fn enable_reuse_port(socket: &Socket) -> io::Result<()> {
    let operation = audited_operation(SocketConfigure);
    let result = socket.set_reuse_port(true);
    operation.terminal_release();
    result
}

#[cfg(not(unix))]
pub(super) fn enable_reuse_port(socket: &Socket) -> io::Result<()> {
    acknowledge_unavailable_target_input(socket);
    Err(io::Error::other(
        "resolved SO_REUSEPORT policy contradicted the compiled socket backend",
    ))
}

#[cfg(windows)]
pub(super) fn apply_capture_action(socket: &Socket, action: SocketCaptureAction) -> io::Result<()> {
    match action {
        SocketCaptureAction::Disabled => Ok(()),
        SocketCaptureAction::WindowsReceiveAllIp => enable_windows_receive_all_ip(socket),
    }
}

#[cfg(not(windows))]
pub(super) fn apply_capture_action(socket: &Socket, action: SocketCaptureAction) -> io::Result<()> {
    acknowledge_unavailable_target_input(socket);
    match action {
        SocketCaptureAction::Disabled => Ok(()),
        SocketCaptureAction::WindowsReceiveAllIp => Err(io::Error::other(
            "resolved Windows packet-capture policy contradicted the compiled socket backend",
        )),
    }
}

#[cfg(windows)]
fn enable_windows_receive_all_ip(socket: &Socket) -> io::Result<()> {
    let mut bytes_returned = 0;
    let option = RCVALL_IPLEVEL;
    let result = {
        let operation = audited_operation(SocketCaptureEnable);
        // SAFETY: the socket handle is live for this synchronous call; the
        // input option and output-length pointers remain valid throughout it.
        let result = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as _,
                SIO_RCVALL,
                &option as *const _ as _,
                std::mem::size_of_val(&option) as _,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        operation.terminal_release();
        result
    };
    if result == 0 {
        Ok(())
    } else {
        // SAFETY: WSAGetLastError has no pointer preconditions and is queried
        // immediately on the thread where WSAIoctl failed.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}
