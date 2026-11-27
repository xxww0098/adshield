//! Pure-Rust IPv4 / IPv6 + UDP packet parser and response builder for mobile TUN interfaces.
//!
//! Shared identically by Android `android.net.VpnService` and iOS `NEPacketTunnelProvider`
//! to intercept UDP/53 DNS frames from the local VPN TUN file descriptor without needing
//! an external C TCP/IP stack.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::DnsError;

/// IP protocol number for UDP.
const IP_PROTO_UDP: u8 = 17;

/// IPv6 Hop-by-Hop Options extension header.
const IPV6_EXT_HOP_BY_HOP: u8 = 0;

/// IPv6 Routing extension header.
const IPV6_EXT_ROUTING: u8 = 43;

/// IPv6 Fragment extension header.
const IPV6_EXT_FRAGMENT: u8 = 44;

/// IPv6 Destination Options extension header.
const IPV6_EXT_DEST_OPTIONS: u8 = 60;

/// Upper bound on IPv6 extension headers walked per packet to prevent malformed loops.
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Standard DNS destination port.
pub const DNS_PORT: u16 = 53;

/// Fixed IPv6 header length in bytes.
const IPV6_HEADER_LEN: usize = 40;

/// Standard IPv4 header length without options in bytes.
const IPV4_MIN_HEADER_LEN: usize = 20;

/// UDP header length in bytes.
const UDP_HEADER_LEN: usize = 8;

/// Source and destination IP address pair from a TUN packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpTuple {
    /// IPv4 address pair.
    V4 {
        /// Original source address (client).
        src: Ipv4Addr,
        /// Original destination address (local fake DNS server).
        dst: Ipv4Addr,
    },
    /// IPv6 address pair.
    V6 {
        /// Original source address (client).
        src: Ipv6Addr,
        /// Original destination address (local fake DNS server).
        dst: Ipv6Addr,
    },
}

/// Borrowed view of a parsed UDP packet read from a TUN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTunUdpPacket<'a> {
    /// Source and destination IP addresses.
    pub ip: IpTuple,
    /// Original client UDP port.
    pub src_port: u16,
    /// Original destination UDP port (e.g. 53).
    pub dst_port: u16,
    /// Borrowed UDP payload bytes (e.g. wire-format DNS query).
    pub payload: &'a [u8],
}

/// Parses an IPv4 or IPv6 UDP packet from raw TUN bytes.
///
/// Returns `Ok(None)` for valid non-UDP traffic (e.g. TCP or ICMP) so the tunnel
/// can safely ignore packets outside the DNS interception scope.
///
/// # Errors
///
/// Returns [`DnsError::MalformedTunPacket`] if header lengths or payload bounds are invalid.
pub fn parse_tun_udp_packet(packet: &[u8]) -> Result<Option<ParsedTunUdpPacket<'_>>, DnsError> {
    if packet.is_empty() {
        return Err(DnsError::MalformedTunPacket("empty TUN packet"));
    }

    let version = packet[0] >> 4;
    match version {
        4 => parse_ipv4_udp(packet),
        6 => parse_ipv6_udp(packet),
        _ => Err(DnsError::MalformedTunPacket("unsupported IP version")),
    }
}

fn parse_ipv4_udp(packet: &[u8]) -> Result<Option<ParsedTunUdpPacket<'_>>, DnsError> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(DnsError::MalformedTunPacket(
            "packet shorter than 20-byte IPv4 header",
        ));
    }

    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > packet.len() {
        return Err(DnsError::MalformedTunPacket("invalid IPv4 IHL"));
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || total_len > packet.len() {
        return Err(DnsError::MalformedTunPacket("invalid IPv4 total length"));
    }

    // Ignore IPv4 fragments (More Fragments flag or non-zero fragment offset) safely so
    // non-initial fragments are never misinterpreted as UDP headers.
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if (frag_field & 0x3fff) != 0 {
        return Ok(None);
    }

    // Ignore non-UDP packets gracefully.
    if packet[9] != IP_PROTO_UDP {
        return Ok(None);
    }

    let udp_slice = &packet[ihl..total_len];
    if udp_slice.len() < UDP_HEADER_LEN {
        return Err(DnsError::MalformedTunPacket("truncated IPv4 UDP header"));
    }

    let src_port = u16::from_be_bytes([udp_slice[0], udp_slice[1]]);
    let dst_port = u16::from_be_bytes([udp_slice[2], udp_slice[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp_slice[4], udp_slice[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > udp_slice.len() {
        return Err(DnsError::MalformedTunPacket("invalid IPv4 UDP length"));
    }

    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    Ok(Some(ParsedTunUdpPacket {
        ip: IpTuple::V4 { src, dst },
        src_port,
        dst_port,
        payload: &udp_slice[UDP_HEADER_LEN..udp_len],
    }))
}

fn parse_ipv6_udp(packet: &[u8]) -> Result<Option<ParsedTunUdpPacket<'_>>, DnsError> {
    if packet.len() < IPV6_HEADER_LEN {
        return Err(DnsError::MalformedTunPacket(
            "packet shorter than 40-byte IPv6 header",
        ));
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN + payload_len;
    if total_len > packet.len() {
        return Err(DnsError::MalformedTunPacket(
            "IPv6 payload length exceeds packet size",
        ));
    }

    let mut next_header = packet[6];
    let mut offset = IPV6_HEADER_LEN;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if next_header == IP_PROTO_UDP {
            break;
        }
        match next_header {
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTIONS => {
                if offset + 2 > total_len {
                    return Err(DnsError::MalformedTunPacket(
                        "truncated IPv6 extension header",
                    ));
                }
                let ext_next = packet[offset];
                let ext_len = (usize::from(packet[offset + 1]) + 1) * 8;
                let next_offset =
                    offset
                        .checked_add(ext_len)
                        .ok_or(DnsError::MalformedTunPacket(
                            "IPv6 extension length overflow",
                        ))?;
                if next_offset > total_len {
                    return Err(DnsError::MalformedTunPacket(
                        "IPv6 extension header exceeds packet bounds",
                    ));
                }
                next_header = ext_next;
                offset = next_offset;
            }
            IPV6_EXT_FRAGMENT => {
                if offset + 8 > total_len {
                    return Err(DnsError::MalformedTunPacket(
                        "truncated IPv6 fragment header",
                    ));
                }
                let frag_off_and_flags =
                    u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                // Ignore actual fragmented packets (non-zero offset or More Fragments bit).
                if (frag_off_and_flags & 0xfff9) != 0 {
                    return Ok(None);
                }
                next_header = packet[offset];
                offset += 8;
            }
            _ => return Ok(None),
        }
    }

    if next_header != IP_PROTO_UDP {
        return Ok(None);
    }

    let udp_slice = &packet[offset..total_len];
    if udp_slice.len() < UDP_HEADER_LEN {
        return Err(DnsError::MalformedTunPacket("truncated IPv6 UDP header"));
    }

    let src_port = u16::from_be_bytes([udp_slice[0], udp_slice[1]]);
    let dst_port = u16::from_be_bytes([udp_slice[2], udp_slice[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp_slice[4], udp_slice[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > udp_slice.len() {
        return Err(DnsError::MalformedTunPacket("invalid IPv6 UDP length"));
    }

    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);

    Ok(Some(ParsedTunUdpPacket {
        ip: IpTuple::V6 {
            src: Ipv6Addr::from(src_bytes),
            dst: Ipv6Addr::from(dst_bytes),
        },
        src_port,
        dst_port,
        payload: &udp_slice[UDP_HEADER_LEN..udp_len],
    }))
}

/// Builds a complete IPv4/IPv6 + UDP response packet ready to be written back to a TUN device,
/// swapping source/destination addresses and ports and computing valid RFC 1071/768/2460 checksums.
///
/// # Errors
///
/// Returns [`DnsError::MalformedTunPacket`] if `udp_payload` is too large for an IP/UDP packet.
pub fn build_tun_udp_reply(
    request: &ParsedTunUdpPacket<'_>,
    udp_payload: &[u8],
) -> Result<Vec<u8>, DnsError> {
    match request.ip {
        IpTuple::V4 { src, dst } => {
            build_ipv4_udp_packet(dst, src, request.dst_port, request.src_port, udp_payload)
        }
        IpTuple::V6 { src, dst } => {
            build_ipv6_udp_packet(dst, src, request.dst_port, request.src_port, udp_payload)
        }
    }
}

/// Builds a raw IPv4 + UDP packet with valid IPv4 header checksum and UDP checksum.
///
/// # Errors
///
/// Returns [`DnsError::MalformedTunPacket`] if the packet exceeds 65,535 bytes.
pub fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(DnsError::MalformedTunPacket("UDP payload too large"))?;
    let total_len = IPV4_MIN_HEADER_LEN
        .checked_add(usize::from(udp_len))
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(DnsError::MalformedTunPacket("IPv4 packet too large"))?;

    let mut pkt = vec![0u8; usize::from(total_len)];

    // IPv4 header
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00; // DSCP/ECN
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IP_PROTO_UDP;
    pkt[10..12].copy_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());

    let ip_cksum = internet_checksum(&pkt[..IPV4_MIN_HEADER_LEN]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP header + payload
    let udp_start = IPV4_MIN_HEADER_LEN;
    pkt[udp_start..udp_start + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[udp_start + 2..udp_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[udp_start + 4..udp_start + 6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&0u16.to_be_bytes());
    pkt[udp_start + UDP_HEADER_LEN..].copy_from_slice(payload);

    let udp_cksum = udp_checksum_v4(src, dst, &pkt[udp_start..]);
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_cksum.to_be_bytes());

    Ok(pkt)
}

/// Builds a raw IPv6 + UDP packet with a valid RFC 2460 UDP pseudo-header checksum.
///
/// # Errors
///
/// Returns [`DnsError::MalformedTunPacket`] if the UDP length exceeds `u16::MAX`.
pub fn build_ipv6_udp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, DnsError> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(DnsError::MalformedTunPacket("IPv6 UDP payload too large"))?;

    let mut pkt = vec![0u8; IPV6_HEADER_LEN + usize::from(udp_len)];

    // IPv6 header
    pkt[0] = 0x60; // Version 6
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = IP_PROTO_UDP;
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    // UDP header + payload
    let udp_start = IPV6_HEADER_LEN;
    pkt[udp_start..udp_start + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[udp_start + 2..udp_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[udp_start + 4..udp_start + 6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&0u16.to_be_bytes());
    pkt[udp_start + UDP_HEADER_LEN..].copy_from_slice(payload);

    let udp_cksum = udp_checksum_v6(src, dst, &pkt[udp_start..]);
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_cksum.to_be_bytes());

    Ok(pkt)
}

/// Computes the RFC 1071 one's-complement internet checksum over `bytes`.
#[must_use]
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let sum = checksum_acc(0, bytes);
    finalize_checksum(sum)
}

/// Computes the UDP checksum over an IPv4 pseudo-header and UDP segment.
#[must_use]
pub fn udp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let udp_len = udp_segment.len() as u16;
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = IP_PROTO_UDP;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());

    let sum = checksum_acc(0, &pseudo);
    let sum = checksum_acc(sum, udp_segment);
    let cksum = finalize_checksum(sum);
    if cksum == 0 { 0xffff } else { cksum }
}

/// Computes the mandatory UDP checksum over an IPv6 pseudo-header and UDP segment.
#[must_use]
pub fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let udp_len = udp_segment.len() as u32;
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&udp_len.to_be_bytes());
    pseudo[39] = IP_PROTO_UDP;

    let sum = checksum_acc(0, &pseudo);
    let sum = checksum_acc(sum, udp_segment);
    let cksum = finalize_checksum(sum);
    if cksum == 0 { 0xffff } else { cksum }
}

fn checksum_acc(mut acc: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        acc += u32::from(u16::from_be_bytes([hi, lo]));
    }
    if let [last] = remainder {
        acc += u32::from(u16::from_be_bytes([*last, 0]));
    }
    acc
}

fn finalize_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}
