#![cfg(test)]

use pkthere_wire::checksum::checksum16_bytes;
use std::net::Ipv4Addr;

#[inline]
pub(crate) fn build_test_icmp_echo_packet(hdr: &[u8; 8], prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(hdr.len() + prefix.len() + payload.len());
    packet.extend_from_slice(hdr);
    packet.extend_from_slice(prefix);
    packet.extend_from_slice(payload);
    packet
}

pub(crate) fn build_test_ipv4_icmp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    icmp_packet: &[u8],
) -> Vec<u8> {
    let total_len = 20usize + icmp_packet.len();
    assert!(total_len <= u16::MAX as usize);

    let len_bytes = (total_len as u16).to_be_bytes();
    let src_bytes = src.octets();
    let dst_bytes = dst.octets();

    let mut ip = [
        0x45,
        0,
        len_bytes[0],
        len_bytes[1],
        0,
        0,
        0,
        0,
        64,
        1,
        0,
        0,
        src_bytes[0],
        src_bytes[1],
        src_bytes[2],
        src_bytes[3],
        dst_bytes[0],
        dst_bytes[1],
        dst_bytes[2],
        dst_bytes[3],
    ];
    let checksum = checksum16_bytes(&ip).to_be_bytes();
    ip[10] = checksum[0];
    ip[11] = checksum[1];

    let mut packet = Vec::with_capacity(total_len);
    packet.extend_from_slice(&ip);
    packet.extend_from_slice(icmp_packet);
    packet
}
