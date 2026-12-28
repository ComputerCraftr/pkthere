//! Complete immutable encoded framing shared by control and data sends.
use super::send::PreparedWireSlicesV1;
use crate::net::framing_shim::ICMP_TUNNEL_SHIM_MAX_LEN;

/// Fully encoded, checksum-complete syscall payload. The payload segment
/// continues borrowing the worker-owned receive storage; all mutable framing
/// bytes are owned here and cannot change after construction.
#[must_use = "prepared wire storage must remain alive through its socket submission"]
pub(crate) enum PreparedWirePacketV1<'payload> {
    Transport {
        payload: &'payload [u8],
    },
    Icmp {
        ip_header: Option<[u8; 20]>,
        icmp_header: [u8; 8],
        shim: [u8; ICMP_TUNNEL_SHIM_MAX_LEN],
        shim_len: usize,
        payload: &'payload [u8],
    },
}

pub(crate) struct OwnedIcmpFrameV1 {
    ip: Option<[u8; 20]>,
    icmp: [u8; 8],
    shim: [u8; ICMP_TUNNEL_SHIM_MAX_LEN],
    shim_len: usize,
}

impl OwnedIcmpFrameV1 {
    pub(crate) fn from_encoded(wire: PreparedWirePacketV1<'_>) -> Option<Self> {
        let PreparedWirePacketV1::Icmp {
            ip_header,
            icmp_header,
            shim,
            shim_len,
            ..
        } = wire
        else {
            return None;
        };
        Some(Self {
            ip: ip_header,
            icmp: icmp_header,
            shim,
            shim_len,
        })
    }

    pub(crate) fn slices<'wire>(&'wire self, payload: &'wire [u8]) -> PreparedWireSlicesV1<'wire> {
        PreparedWireSlicesV1::from_icmp_parts(
            self.ip.as_ref(),
            &self.icmp,
            &self.shim[..self.shim_len],
            payload,
        )
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{OwnedIcmpFrameV1, PreparedWirePacketV1};
    use crate::allocation_test_support::{count_allocations, count_payload_copies};
    use crate::cli::SupportedProtocol::ICMP;
    use crate::net::framing_shim::ICMP_TUNNEL_SHIM_MAX_LEN;
    use crate::net::framing_shim::SessionId;
    use crate::net::icmp_sequence::{IcmpSequenceArenaOwnerV1, install_outbound_request_session};
    use crate::net::packet_transaction::StableProtocolReservationV1;
    use crate::net::payload::{PayloadEvent, prepare_outbound_data_event};
    use pkthere_socket_policy::v1::{IcmpChecksumMode, IpHeaderMode, SocketSendPolicy};
    use socket2::SockAddr;
    use std::net::SocketAddr;

    #[test]
    #[doc = "pkthere-allocation-supplement|retained-wire-encoding-no-copy-v1"]
    fn retained_protocol_encodes_its_own_bound_frame_without_allocation_or_payload_copy() {
        let arena = IcmpSequenceArenaOwnerV1::new();
        let anchor = arena.worker_capability();
        let session = SessionId::new(713).expect("session");
        install_outbound_request_session(&arena, session).expect("install actual request owner");
        let payload = b"the packet bound before retention";
        let event = PayloadEvent::user_payload_plain(ICMP, payload);
        let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
        let policy = SocketSendPolicy {
            icmp_checksum: IcmpChecksumMode::ApplicationComputed,
            ip_header: IpHeaderMode::PayloadOnly,
        };
        let bound =
            prepare_outbound_data_event(&event, 2107, true, 2107, Some(session), None, &anchor)
                .expect("prepare actual event")
                .bind_protocol(true, false)
                .acquire_protocol()
                .expect("claim actual sequence")
                .seal_without_relay();
        let expected: Vec<Vec<u8>> = bound
            .prepare_wire(&destination, policy, None)
            .expect("encode the bound protocol")
            .slices()
            .as_slice()
            .iter()
            .map(|part| part.to_vec())
            .collect();
        let ((retained, copies), allocations) = count_allocations(|| {
            count_payload_copies(|| {
                bound
                    .retain_prepared(&destination, policy, None)
                    .expect("retain whole owner")
            })
        });
        assert_eq!(allocations, 0);
        assert_eq!(copies, 0);
        let actual = retained.frame.slices(payload);
        assert_eq!(actual.as_slice().len(), expected.len());
        for (actual, expected) in actual.as_slice().iter().zip(&expected) {
            assert_eq!(&actual[..], expected);
        }
        assert_eq!(
            actual.as_slice().last().expect("payload vector").as_ptr(),
            payload.as_ptr()
        );
        retained.cancel();
        anchor.retire_control_plane();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|retained-control-and-data-framing-parity"]
    fn fixed_retained_frame_preserves_control_and_data_vectors_without_copy_or_allocation() {
        for ip_header in [None, Some([0x45; 20])] {
            for payload in [&[][..], &b"retained user payload"[..]] {
                let encoded = PreparedWirePacketV1::Icmp {
                    ip_header,
                    icmp_header: [8, 0, 11, 12, 0, 1, 0, 4],
                    shim: [0x37; ICMP_TUNNEL_SHIM_MAX_LEN],
                    shim_len: ICMP_TUNNEL_SHIM_MAX_LEN,
                    payload,
                };
                let expected: Vec<Vec<u8>> = encoded
                    .slices()
                    .as_slice()
                    .iter()
                    .map(|part| part.to_vec())
                    .collect();
                let (((), copies), allocations) = count_allocations(|| {
                    count_payload_copies(|| {
                        let frame =
                            OwnedIcmpFrameV1::from_encoded(encoded).expect("fixed ICMP frame");
                        let slices = frame.slices(payload);
                        assert_eq!(slices.as_slice().len(), expected.len());
                        for (actual, expected) in slices.as_slice().iter().zip(&expected) {
                            assert_eq!(&actual[..], expected);
                        }
                        let last = slices.as_slice().last().expect("payload vector");
                        assert_eq!(last.as_ptr(), payload.as_ptr());
                    })
                });
                assert_eq!(allocations, 0);
                assert_eq!(copies, 0);
            }
        }
    }
}
