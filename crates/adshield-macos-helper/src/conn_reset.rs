//! Optional, explicitly authorized pre-existing TCP connection resetter replacing AdGuard's
//! setuid `adguard-tcpkill` tool.
//!
//! Only used when the user explicitly opts in to disconnecting pre-existing connections of
//! newly-filtered applications; SysExt-captured flows are closed directly via `NEAppProxyTCPFlow`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::HelperError;

/// Parameters describing an existing TCP 4-tuple to reset with bidirectional `RST` segments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetRequest {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub seq_num: u32,
    pub ack_num: u32,
    /// Must be `true` (explicit user opt-in) or reset is refused.
    pub explicitly_authorized: bool,
}

/// Builds a minimal RFC 791 + RFC 793 40-byte IPv4/TCP `RST` packet with valid header and
/// TCP pseudo-header checksums (pure Rust, unit-tested on all platforms).
#[must_use]
pub fn build_ipv4_tcp_rst_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq_num: u32,
) -> [u8; 40] {
    let mut pkt = [0u8; 40];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00; // DSCP/ECN
    pkt[2..4].copy_from_slice(&(40u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&[0xAD, 0x54]); // Identification
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 6; // Protocol = TCP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // TCP header (20 bytes)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq_num.to_be_bytes());
    pkt[28..32].copy_from_slice(&0u32.to_be_bytes()); // ACK = 0
    pkt[32] = 0x50; // Data offset = 5 (20 bytes)
    pkt[33] = 0x04; // Flags = RST
    pkt[34..36].copy_from_slice(&0u16.to_be_bytes()); // Window = 0

    let tcp_cksum = tcp_ipv4_checksum(src_ip, dst_ip, &pkt[20..40]);
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    pkt
}

/// Computes standard RFC 1071 16-bit one's complement Internet checksum.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u32::from(u16::from_be_bytes([hi, lo]));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6); // TCP
    pseudo.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_segment);
    internet_checksum(&pseudo)
}

/// Sends an authorized bidirectional TCP `RST` on macOS via raw IPv4 socket (`IP_HDRINCL`),
/// refusing any request without `explicitly_authorized == true` or targeting loopback.
///
/// # Errors
///
/// Returns [`HelperError::Unauthorized`] or [`HelperError::Unsupported`].
pub fn reset_existing_connection(req: &ResetRequest) -> Result<(), HelperError> {
    if !req.explicitly_authorized {
        return Err(HelperError::Unauthorized(
            "connection reset requires explicit user authorization".into(),
        ));
    }
    if req.local.ip().is_loopback() || req.remote.ip().is_loopback() {
        return Err(HelperError::Unauthorized(
            "refusing raw RST injection on loopback addresses".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (req.local.ip(), req.remote.ip()) else {
            return Err(HelperError::Unsupported("raw IPv6 RST reset not enabled"));
        };
        let pkt_out = build_ipv4_tcp_rst_packet(
            src_ip,
            req.local.port(),
            dst_ip,
            req.remote.port(),
            req.seq_num,
        );
        let pkt_in = build_ipv4_tcp_rst_packet(
            dst_ip,
            req.remote.port(),
            src_ip,
            req.local.port(),
            req.ack_num,
        );
        send_raw_ipv4_packet(dst_ip, &pkt_out)?;
        send_raw_ipv4_packet(src_ip, &pkt_in)?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), req);
        Err(HelperError::Unsupported(
            "privileged raw socket RST reset is macOS-only",
        ))
    }
}

#[cfg(target_os = "macos")]
fn send_raw_ipv4_packet(dst: Ipv4Addr, packet: &[u8; 40]) -> Result<(), HelperError> {
    // SAFETY: Creating and closing a raw IPv4 socket with `IP_HDRINCL` set; all pointers and
    // lengths passed to libc syscalls point to valid stack-allocated structures.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW);
        if fd < 0 {
            return Err(HelperError::Io(std::io::Error::last_os_error()));
        }
        let one: libc::c_int = 1;
        let opt_rc = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if opt_rc != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(HelperError::Io(err));
        }

        // On macOS raw sockets with IP_HDRINCL, `ip_len` and `ip_off` are passed in host byte order.
        let mut darwin_pkt = *packet;
        let ip_len_host = (40u16).to_ne_bytes();
        darwin_pkt[2..4].copy_from_slice(&ip_len_host);
        darwin_pkt[6..8].copy_from_slice(&(0u16).to_ne_bytes());

        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(dst.octets()),
        };

        let sent = libc::sendto(
            fd,
            darwin_pkt.as_ptr().cast(),
            darwin_pkt.len(),
            0,
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        if sent < 0 {
            return Err(HelperError::Io(err));
        }
    }
    Ok(())
}
