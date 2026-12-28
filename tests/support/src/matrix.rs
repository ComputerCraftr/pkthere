use crate::network::{
    UdpEchoServer, bind_udp_client, default_test_icmp_upstream_arg, localhost_addr,
    spawn_udp_echo_server,
};
use pkthere_wire::SupportedProtocol;
use socket2::Domain;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

pub const PRODUCTION_CONNECTION_SCENARIOS: [MatrixConnectionScenario; 1] =
    [MatrixConnectionScenario::ProductionPolicy];
pub const FORCED_UNCONNECTED_DEBUG_SCENARIOS: [MatrixConnectionScenario; 1] =
    [MatrixConnectionScenario::ForcedUnconnectedDebug];
pub const IPV4_ONLY_FAMILIES: [Domain; 1] = [Domain::IPV4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatrixConnectionScenario {
    ProductionPolicy,
    ForcedUnconnectedDebug,
}

impl MatrixConnectionScenario {
    pub const fn debug_force_unconnected(self) -> bool {
        matches!(self, Self::ForcedUnconnectedDebug)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MatrixCase {
    pub family: Domain,
    pub proto: SupportedProtocol,
    pub client_connection: MatrixConnectionScenario,
    pub upstream_connection: MatrixConnectionScenario,
}

pub fn run_matrix_cases(
    families: &[Domain],
    protos: &[&str],
    client_connection_scenarios: &[MatrixConnectionScenario],
    upstream_connection_scenarios: &[MatrixConnectionScenario],
    mut run: impl FnMut(MatrixCase),
) {
    let cases = families
        .iter()
        .copied()
        .flat_map(|family| {
            protos.iter().map(move |proto| {
                (
                    family,
                    SupportedProtocol::from_str(proto).expect("matrix protocol must be supported"),
                )
            })
        })
        .flat_map(|(family, proto)| {
            client_connection_scenarios
                .iter()
                .copied()
                .map(move |client_connection| (family, proto, client_connection))
        })
        .flat_map(|(family, proto, client_connection)| {
            upstream_connection_scenarios
                .iter()
                .copied()
                .map(move |upstream_connection| MatrixCase {
                    family,
                    proto,
                    client_connection,
                    upstream_connection,
                })
        });

    for case in cases {
        run(case);
    }
}

pub fn bind_required_client(family: Domain) -> UdpSocket {
    bind_udp_client(family).unwrap_or_else(|error| {
        panic!("{family:?} loopback is required by the test matrix: {error}")
    })
}

pub fn spawn_required_echo(family: Domain) -> (SocketAddr, UdpEchoServer) {
    let server = spawn_udp_echo_server(family).unwrap_or_else(|error| {
        panic!("{family:?} echo server is required by the test matrix: {error}")
    });
    (server.address(), server)
}

#[must_use = "the echo owner must remain alive while its endpoint is in use"]
pub struct UpstreamEchoV1 {
    pub argument: String,
    pub address: SocketAddr,
    server: Option<UdpEchoServer>,
}

impl UpstreamEchoV1 {
    pub fn udp(argument: String, address: SocketAddr, server: UdpEchoServer) -> Self {
        Self {
            argument,
            address,
            server: Some(server),
        }
    }

    fn icmp(argument: String, address: SocketAddr) -> Self {
        Self {
            argument,
            address,
            server: None,
        }
    }

    pub fn is_kernel_echo(&self) -> bool {
        self.server.is_none()
    }

    pub fn shutdown(self, deadline: Instant) -> io::Result<()> {
        match self.server {
            Some(server) => server.shutdown(deadline),
            None => Ok(()),
        }
    }
}

pub fn spawn_required_upstream_echo(family: Domain, proto: &str) -> UpstreamEchoV1 {
    if proto.eq_ignore_ascii_case("icmp") {
        let addr = localhost_addr(family, 0);
        UpstreamEchoV1::icmp(default_test_icmp_upstream_arg(addr.ip()), addr)
    } else {
        let (addr, server) = spawn_required_echo(family);
        UpstreamEchoV1::udp(format!("{proto}:{addr}"), addr, server)
    }
}
