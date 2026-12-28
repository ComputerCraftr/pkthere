//! Target socket policy resolved independently from runtime kernel evidence.
#![deny(unused_must_use)]
//!
//! ```
//! use pkthere_socket_policy::v1::{
//!     IcmpSocketRealityKeyV1, SocketCreationPath, SocketPlatform,
//!     icmp_socket_reality_record_v1,
//! };
//!
//! let current = icmp_socket_reality_record_v1(IcmpSocketRealityKeyV1 {
//!     platform: SocketPlatform::current(),
//!     family: socket2::Domain::IPV4,
//!     socket_type: socket2::Type::DGRAM,
//!     creation_path: SocketCreationPath::Datagram,
//! });
//! assert!(current.is_some());
//! ```

#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::undocumented_unsafe_blocks,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod listener_lifecycle;
mod platform;
mod resolution_api;
mod upstream_worker;
pub mod v1;

mod creation;
mod disconnect;
mod resolution;
mod types;

pub(crate) use pkthere_wire::SupportedProtocol;
pub(crate) use resolution::{
    SocketPolicyRequest, inferred_socket_creation_path, resolve_receive_header_mode,
    resolve_receive_header_mode_for_platform, resolve_socket_policy,
};
pub(crate) use types::resolve_peer_verification;

#[cfg(test)]
mod tests;
