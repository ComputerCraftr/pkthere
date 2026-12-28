use crate::types::SocketCreationPath;
use pkthere_wire::packet_headers::{IpVersion, Ipv4PacketLengthEncoding, ReceiveHeaderMode};
use socket2::{Domain, Type};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedSocketDomain(pub Domain);

impl fmt::Display for UnsupportedSocketDomain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported socket domain: {:?}", self.0)
    }
}

impl std::error::Error for UnsupportedSocketDomain {}

pub fn ip_version_for_domain(domain: Domain) -> Result<IpVersion, UnsupportedSocketDomain> {
    if domain == Domain::IPV4 {
        Ok(IpVersion::V4)
    } else if domain == Domain::IPV6 {
        Ok(IpVersion::V6)
    } else {
        Err(UnsupportedSocketDomain(domain))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketPlatform {
    Linux,
    Android,
    Macos,
    Ios,
    Windows,
    Freebsd,
    Other,
}

impl SocketPlatform {
    pub fn from_target_os(target_os: &str) -> Self {
        match target_os {
            "linux" => Self::Linux,
            "android" => Self::Android,
            "macos" => Self::Macos,
            "ios" => Self::Ios,
            "windows" => Self::Windows,
            "freebsd" => Self::Freebsd,
            _ => Self::Other,
        }
    }

    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "ios")]
        {
            Self::Ios
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "freebsd")]
        {
            Self::Freebsd
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "freebsd"
        )))]
        {
            Self::Other
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpSocketRealityEvidenceIdV1 {
    LinuxAndroidDatagram,
    LinuxAndroidRaw,
    DarwinDatagram,
    DarwinRaw,
    FreebsdDatagram,
    FreebsdRaw,
    WindowsDatagram,
    WindowsRaw,
    WindowsProtocolZero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpSocketRealityKeyV1 {
    pub platform: SocketPlatform,
    pub family: Domain,
    pub socket_type: Type,
    pub creation_path: SocketCreationPath,
}

/// Exact committed semantic evidence for one realized ICMP socket identity.
///
/// This record deliberately excludes socket availability. Creation is always
/// attempted, and an unavailable candidate remains a typed measured outcome.
/// These facts may be consumed only after the realized descriptor matches the
/// complete key and carries the named native evidence identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "exact socket reality evidence must be consumed by policy resolution"]
pub struct IcmpSocketRealityRecordV1 {
    pub key: IcmpSocketRealityKeyV1,
    pub evidence_id: IcmpSocketRealityEvidenceIdV1,
    pub shared_dgram_echo_id: bool,
    pub kernel_assigned_dgram_ids: bool,
    pub kernel_computed_dgram_checksum: bool,
    pub fixed_dgram_ids_honored: bool,
    pub icmp_v4_dgram_receive_header: ReceiveHeaderMode,
    pub ipv4_receive_length: Ipv4PacketLengthEncoding,
}

pub fn icmp_socket_reality_record_v1(
    key: IcmpSocketRealityKeyV1,
) -> Option<IcmpSocketRealityRecordV1> {
    if !matches!(key.family, Domain::IPV4 | Domain::IPV6) {
        return None;
    }
    let datagram =
        key.socket_type == Type::DGRAM && matches!(key.creation_path, SocketCreationPath::Datagram);
    let raw = key.socket_type == Type::RAW
        && matches!(
            key.creation_path,
            SocketCreationPath::RawIcmp | SocketCreationPath::WindowsProtocolZeroCapture
        );
    if !datagram && !raw {
        return None;
    }
    let darwin = matches!(key.platform, SocketPlatform::Macos | SocketPlatform::Ios);
    let linux = matches!(
        key.platform,
        SocketPlatform::Linux | SocketPlatform::Android
    );
    let evidence_id = match (key.platform, key.creation_path) {
        (SocketPlatform::Linux | SocketPlatform::Android, SocketCreationPath::Datagram) => {
            IcmpSocketRealityEvidenceIdV1::LinuxAndroidDatagram
        }
        (SocketPlatform::Linux | SocketPlatform::Android, SocketCreationPath::RawIcmp) => {
            IcmpSocketRealityEvidenceIdV1::LinuxAndroidRaw
        }
        (SocketPlatform::Macos | SocketPlatform::Ios, SocketCreationPath::Datagram) => {
            IcmpSocketRealityEvidenceIdV1::DarwinDatagram
        }
        (SocketPlatform::Macos | SocketPlatform::Ios, SocketCreationPath::RawIcmp) => {
            IcmpSocketRealityEvidenceIdV1::DarwinRaw
        }
        (SocketPlatform::Freebsd, SocketCreationPath::Datagram) => {
            IcmpSocketRealityEvidenceIdV1::FreebsdDatagram
        }
        (SocketPlatform::Freebsd, SocketCreationPath::RawIcmp) => {
            IcmpSocketRealityEvidenceIdV1::FreebsdRaw
        }
        (SocketPlatform::Windows, SocketCreationPath::Datagram) => {
            IcmpSocketRealityEvidenceIdV1::WindowsDatagram
        }
        (SocketPlatform::Windows, SocketCreationPath::RawIcmp) => {
            IcmpSocketRealityEvidenceIdV1::WindowsRaw
        }
        (SocketPlatform::Windows, SocketCreationPath::WindowsProtocolZeroCapture) => {
            IcmpSocketRealityEvidenceIdV1::WindowsProtocolZero
        }
        _ => return None,
    };
    Some(IcmpSocketRealityRecordV1 {
        key,
        evidence_id,
        shared_dgram_echo_id: datagram
            && matches!(
                key.platform,
                SocketPlatform::Linux | SocketPlatform::Android | SocketPlatform::Macos
            ),
        kernel_assigned_dgram_ids: datagram && linux,
        kernel_computed_dgram_checksum: datagram && linux,
        fixed_dgram_ids_honored: raw
            || (datagram
                && matches!(
                    key.platform,
                    SocketPlatform::Linux | SocketPlatform::Android | SocketPlatform::Macos
                )),
        icmp_v4_dgram_receive_header: if datagram && key.family == Domain::IPV4 && darwin {
            ReceiveHeaderMode::IpHeaderIncluded
        } else {
            ReceiveHeaderMode::TransportHeaderOnly
        },
        ipv4_receive_length: if darwin {
            Ipv4PacketLengthEncoding::DarwinHostPayload
        } else {
            Ipv4PacketLengthEncoding::NetworkTotal
        },
    })
}
