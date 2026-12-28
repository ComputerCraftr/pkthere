use super::bind_socket;
use super::inspect_inet_local_addr;
use super::inspect_local_addr;
use super::platform;
use crate::authority::OperationId::SocketConfigure;
use crate::authority::OperationId::SocketConnect;
use crate::authority::OperationId::SocketCreate;
use crate::authority::audited_operation;
use crate::cli::SupportedProtocol;
use pkthere_socket_policy::v1::Ipv4HeaderAction;
use pkthere_socket_policy::v1::SocketPostBindPolicy;
use socket2::Domain;
use socket2::SockAddr;
use socket2::Socket;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;

pub(super) fn apply_post_bind_policy(
    sock: &Socket,
    policy: SocketPostBindPolicy,
) -> io::Result<()> {
    platform::apply_capture_action(sock, policy.capture)?;
    match policy.ipv4_header {
        Ipv4HeaderAction::KernelManaged => {}
        Ipv4HeaderAction::ApplicationIncluded => {
            let operation = audited_operation(SocketConfigure);
            let result = sock.set_header_included_v4(true);
            operation.terminal_release();
            result?;
        }
    }
    Ok(())
}

pub(super) fn wildcard_bind_addr(domain: Domain, id: u16) -> SocketAddr {
    if domain == Domain::IPV6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), id)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), id)
    }
}

pub(super) fn socket_addr_for_domain(
    domain: Domain,
    ip: IpAddr,
    id: u16,
) -> io::Result<SocketAddr> {
    match (domain, ip) {
        (Domain::IPV6, IpAddr::V6(ip)) => Ok(SocketAddr::new(IpAddr::V6(ip), id)),
        (Domain::IPV4, IpAddr::V4(ip)) => Ok(SocketAddr::new(IpAddr::V4(ip), id)),
        _ => Err(io::Error::other("socket bind IP family mismatch")),
    }
}

pub(super) fn resolve_route_local_ip(dest: SocketAddr) -> io::Result<IpAddr> {
    // UDP connect performs a local routing-table lookup without transmitting a
    // datagram. Keep this separate from the unconnected production socket: RAW
    // receive filtering must remain under application policy, and Windows IPv4
    // must know the concrete interface before bind + SIO_RCVALL.
    let domain = Domain::for_address(dest);
    let route_spec = pkthere_socket_policy::v1::socket_create_spec(
        pkthere_socket_policy::v1::SocketCreationPath::Datagram,
        SupportedProtocol::UDP,
        domain,
    );
    let route_socket = {
        let operation = audited_operation(SocketCreate);
        let result = Socket::new(
            route_spec.domain,
            route_spec.socket_type,
            route_spec.protocol,
        );
        operation.terminal_release();
        result?
    };
    let mut route_probe_dest = dest;
    if route_probe_dest.port() == 0 {
        // ICMP identifier 0 is valid, but UDP connect(2) rejects destination
        // port 0 on some platforms. This lookup never sends, so use a nonzero
        // placeholder UDP port.
        route_probe_dest.set_port(9);
    }
    if inspect_local_addr(&route_socket).is_err() {
        bind_socket(&route_socket, wildcard_bind_addr(domain, 0))?;
        inspect_inet_local_addr(&route_socket, "route-probe bind")?;
    }
    {
        let operation = audited_operation(SocketConnect);
        let result = route_socket.connect(&SockAddr::from(route_probe_dest));
        operation.terminal_release();
        result?;
    }
    let local_ip = inspect_inet_local_addr(&route_socket, "route-probe connect")?.ip();
    if local_ip.is_unspecified() {
        Err(io::Error::other(
            "route lookup did not yield a concrete local address",
        ))
    } else {
        Ok(local_ip)
    }
}
