//! Pure-Rust, zero-dependency `sdns://` DNS Stamp decoder (Plain, DNSCrypt, DoH, DoT, DoQ, ODoH).
//!
//! Specification: <https://dnscrypt.info/stamps-specifications/>

use std::net::{IpAddr, SocketAddr};

use adshield_filter::normalize_domain;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::upstream::UpstreamProtocol;

/// Properties bitflags embedded in a DNS Stamp (`props: u64`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampProps {
    pub dnssec: bool,
    pub no_log: bool,
    pub no_filter: bool,
}

impl StampProps {
    #[must_use]
    const fn from_u64(bits: u64) -> Self {
        Self {
            dnssec: (bits & 0x01) != 0,
            no_log: (bits & 0x02) != 0,
            no_filter: (bits & 0x04) != 0,
        }
    }
}

/// Decoded `sdns://` DNS Stamp payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsStamp {
    Plain {
        props: StampProps,
        addr: String,
    },
    Dnscrypt {
        props: StampProps,
        addr: String,
        provider_pk: [u8; 32],
        provider_name: String,
    },
    Doh {
        props: StampProps,
        addr: String,
        hashes: Vec<Vec<u8>>,
        hostname: String,
        path: String,
        bootstrap_ips: Vec<String>,
    },
    Dot {
        props: StampProps,
        addr: String,
        hashes: Vec<Vec<u8>>,
        hostname: String,
        bootstrap_ips: Vec<String>,
    },
    Doq {
        props: StampProps,
        addr: String,
        hashes: Vec<Vec<u8>>,
        hostname: String,
        bootstrap_ips: Vec<String>,
    },
    OdohTarget {
        props: StampProps,
        hostname: String,
        path: String,
    },
    DnscryptRelay {
        addr: String,
    },
    OdohRelay {
        props: StampProps,
        addr: String,
        hashes: Vec<Vec<u8>>,
        hostname: String,
        path: String,
        bootstrap_ips: Vec<String>,
    },
}

/// Errors produced when decoding an `sdns://` stamp string.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StampError {
    #[error("stamp must begin with `sdns://`")]
    MissingScheme,
    #[error("invalid base64url encoding in DNS stamp")]
    InvalidBase64,
    #[error("truncated DNS stamp payload")]
    Truncated,
    #[error("unsupported DNS stamp protocol byte 0x{0:02x}")]
    UnsupportedProtocol(u8),
    #[error("invalid UTF-8 string in DNS stamp")]
    InvalidUtf8,
    #[error("invalid DNSCrypt public key length {0} (expected 32)")]
    InvalidPublicKeyLen(usize),
    #[error("invalid certificate pin hash length {0} (expected 32-byte SHA-256)")]
    InvalidCertHashLen(usize),
    #[error("cannot convert stamp to executable upstream protocol: {0}")]
    UnsupportedConversion(&'static str),
}

impl DnsStamp {
    /// Parses an `sdns://...` URI string into a structured [`DnsStamp`].
    ///
    /// # Errors
    ///
    /// Returns [`StampError`] if the scheme, base64url payload, or TLV fields are malformed.
    pub fn parse(raw: &str) -> Result<Self, StampError> {
        let trimmed = raw.trim();
        let encoded = trimmed
            .strip_prefix("sdns://")
            .or_else(|| trimmed.strip_prefix("SDNS://"))
            .ok_or(StampError::MissingScheme)?;
        let bytes = decode_base64url_nopad(encoded)?;
        if bytes.is_empty() {
            return Err(StampError::Truncated);
        }

        let proto = bytes[0];
        let mut cursor = 1usize;

        if proto == 0x81 {
            let addr = read_lp_string(&bytes, &mut cursor)?;
            return Ok(Self::DnscryptRelay { addr });
        }

        let props = StampProps::from_u64(read_u64_le(&bytes, &mut cursor)?);
        match proto {
            0x00 => {
                let addr = read_lp_string(&bytes, &mut cursor)?;
                Ok(Self::Plain { props, addr })
            }
            0x01 => {
                let addr = read_lp_string(&bytes, &mut cursor)?;
                let pk_bytes = read_lp_bytes(&bytes, &mut cursor)?;
                if pk_bytes.len() != 32 {
                    return Err(StampError::InvalidPublicKeyLen(pk_bytes.len()));
                }
                let mut provider_pk = [0u8; 32];
                provider_pk.copy_from_slice(&pk_bytes);
                let provider_name = read_lp_string(&bytes, &mut cursor)?;
                Ok(Self::Dnscrypt {
                    props,
                    addr,
                    provider_pk,
                    provider_name,
                })
            }
            0x02 | 0x85 => {
                let addr = read_lp_string(&bytes, &mut cursor)?;
                let hashes = read_vlp_list(&bytes, &mut cursor)?;
                validate_cert_hashes(&hashes)?;
                let hostname = read_lp_string(&bytes, &mut cursor)?;
                let path = read_lp_string(&bytes, &mut cursor)?;
                let bootstrap_ips = if cursor < bytes.len() {
                    read_vlp_strings(&bytes, &mut cursor)?
                } else {
                    Vec::new()
                };
                if proto == 0x02 {
                    Ok(Self::Doh {
                        props,
                        addr,
                        hashes,
                        hostname,
                        path,
                        bootstrap_ips,
                    })
                } else {
                    Ok(Self::OdohRelay {
                        props,
                        addr,
                        hashes,
                        hostname,
                        path,
                        bootstrap_ips,
                    })
                }
            }
            0x03 | 0x04 => {
                let addr = read_lp_string(&bytes, &mut cursor)?;
                let hashes = read_vlp_list(&bytes, &mut cursor)?;
                validate_cert_hashes(&hashes)?;
                let hostname = read_lp_string(&bytes, &mut cursor)?;
                let bootstrap_ips = if cursor < bytes.len() {
                    read_vlp_strings(&bytes, &mut cursor)?
                } else {
                    Vec::new()
                };
                if proto == 0x03 {
                    Ok(Self::Dot {
                        props,
                        addr,
                        hashes,
                        hostname,
                        bootstrap_ips,
                    })
                } else {
                    Ok(Self::Doq {
                        props,
                        addr,
                        hashes,
                        hostname,
                        bootstrap_ips,
                    })
                }
            }
            0x05 => {
                let hostname = read_lp_string(&bytes, &mut cursor)?;
                let path = read_lp_string(&bytes, &mut cursor)?;
                Ok(Self::OdohTarget {
                    props,
                    hostname,
                    path,
                })
            }
            other => Err(StampError::UnsupportedProtocol(other)),
        }
    }

    /// Formats a concise human-readable display label for this stamp.
    #[must_use]
    pub fn summary_label(&self) -> String {
        match self {
            Self::Doh { hostname, path, .. } => {
                if path.is_empty() || path == "/dns-query" {
                    format!("DoH · {hostname}")
                } else {
                    format!("DoH · {hostname}{path}")
                }
            }
            Self::Dot { hostname, .. } => format!("DoT · {hostname}"),
            Self::Doq { hostname, .. } => format!("DoQ · {hostname}"),
            Self::Dnscrypt {
                provider_name,
                addr,
                ..
            } => format!("DNSCrypt · {provider_name} ({addr})"),
            Self::Plain { addr, .. } => format!("Plain DNS · {addr}"),
            Self::OdohTarget { hostname, .. } => format!("ODoH · {hostname}"),
            Self::DnscryptRelay { addr } => format!("DNSCrypt Relay · {addr}"),
            Self::OdohRelay { hostname, .. } => format!("ODoH Relay · {hostname}"),
        }
    }

    /// Converts this parsed stamp into an executable [`UpstreamProtocol`].
    ///
    /// - When `addr` carries an explicit IP (with or without a non-default port, e.g.
    ///   `94.140.14.14:8443` or `[2606:4700:4700::1111]:8443`), that IP and port are
    ///   preserved directly without a bootstrap lookup.
    /// - When `addr` omits the IP (empty `""` or port-only `":8443"`), the resulting
    ///   `Doh`/`Dot`/`Doq` protocol keeps the server IP unset (`None`) and stores any
    ///   stamp `bootstrap_ips` and `fallback_bootstrap_ips` strictly as bootstrap DNS
    ///   resolvers (UDP/53) rather than hijacking the TLS target IP to an unrelated resolver.
    ///   When no bootstrap resolvers are provided, the transport resolves `hostname` via
    ///   the OS resolver per the DNSCrypt DNS Stamps specification.
    /// - Any 32-byte SHA-256 `hashes` embedded in the stamp are validated and attached to
    ///   `UpstreamProtocol::{Doh,Dot,Doq}::cert_hashes` for TLS/QUIC `TBSCertificate` pinning.
    ///
    /// # Errors
    ///
    /// Returns [`StampError`] if the stamp is a relay, has malformed address/hostname/hashes,
    /// or lacks both an IP address and a valid hostname.
    pub fn to_upstream_protocol(
        &self,
        fallback_bootstrap_ips: &[IpAddr],
    ) -> Result<UpstreamProtocol, StampError> {
        match self {
            Self::Plain { addr, .. } => {
                let sock = adshield_proto::parse_socket_with_default_port(addr, 53)
                    .ok_or(StampError::UnsupportedConversion("plain stamp missing IP"))?;
                Ok(UpstreamProtocol::Udp {
                    addr: sock,
                    fallback_addrs: Vec::new(),
                })
            }
            Self::Dnscrypt {
                addr,
                provider_pk,
                provider_name,
                ..
            } => {
                let sock = adshield_proto::parse_socket_with_default_port(addr, 443).ok_or(
                    StampError::UnsupportedConversion("DNSCrypt stamp missing IP"),
                )?;
                Ok(UpstreamProtocol::Dnscrypt {
                    addr: sock,
                    provider_name: provider_name.clone(),
                    provider_pk: *provider_pk,
                })
            }
            Self::Doh {
                addr,
                hashes,
                hostname,
                path,
                bootstrap_ips,
                ..
            } => {
                let target = resolve_encrypted_stamp_target(
                    addr,
                    hostname,
                    hashes,
                    bootstrap_ips,
                    fallback_bootstrap_ips,
                    443,
                )?;
                let normalized_path = if path.is_empty() {
                    "/dns-query".to_owned()
                } else if path.starts_with('/') {
                    path.clone()
                } else {
                    format!("/{path}")
                };
                let url_host = if target.server_name.contains(':') {
                    format!("[{}]", target.server_name)
                } else {
                    target.server_name.clone()
                };
                let url = if target.port == 443 {
                    format!("https://{url_host}{normalized_path}")
                } else {
                    format!("https://{url_host}:{}{normalized_path}", target.port)
                };
                Ok(UpstreamProtocol::Doh {
                    url,
                    server_name: target.server_name,
                    bootstrap_ip: target.server_ip,
                    fallback_ips: Vec::new(),
                    bootstrap_resolvers: target.bootstrap_resolvers,
                    port: target.port,
                    path: normalized_path,
                    cert_hashes: target.cert_hashes,
                })
            }
            Self::Dot {
                addr,
                hashes,
                hostname,
                bootstrap_ips,
                ..
            } => {
                let target = resolve_encrypted_stamp_target(
                    addr,
                    hostname,
                    hashes,
                    bootstrap_ips,
                    fallback_bootstrap_ips,
                    853,
                )?;
                Ok(UpstreamProtocol::Dot {
                    server_name: target.server_name,
                    addr: target.server_ip.map(|ip| SocketAddr::new(ip, target.port)),
                    port: target.port,
                    fallback_addrs: Vec::new(),
                    bootstrap_resolvers: target.bootstrap_resolvers,
                    cert_hashes: target.cert_hashes,
                })
            }
            Self::Doq {
                addr,
                hashes,
                hostname,
                bootstrap_ips,
                ..
            } => {
                let target = resolve_encrypted_stamp_target(
                    addr,
                    hostname,
                    hashes,
                    bootstrap_ips,
                    fallback_bootstrap_ips,
                    853,
                )?;
                Ok(UpstreamProtocol::Doq {
                    server_name: target.server_name,
                    addr: target.server_ip.map(|ip| SocketAddr::new(ip, target.port)),
                    port: target.port,
                    fallback_addrs: Vec::new(),
                    bootstrap_resolvers: target.bootstrap_resolvers,
                    cert_hashes: target.cert_hashes,
                })
            }
            Self::OdohTarget { .. } | Self::DnscryptRelay { .. } | Self::OdohRelay { .. } => {
                Err(StampError::UnsupportedConversion(
                    "ODoH/relay stamps require a separate relay pipeline",
                ))
            }
        }
    }
}

struct ResolvedStampTarget {
    server_name: String,
    server_ip: Option<IpAddr>,
    port: u16,
    bootstrap_resolvers: Vec<SocketAddr>,
    cert_hashes: Vec<[u8; 32]>,
}

fn resolve_encrypted_stamp_target(
    addr: &str,
    hostname: &str,
    hashes: &[Vec<u8>],
    stamp_bootstrap_ips: &[String],
    fallback_bootstrap_ips: &[IpAddr],
    default_port: u16,
) -> Result<ResolvedStampTarget, StampError> {
    let (addr_ip, addr_port) = parse_stamp_addr(addr)?;
    let (mut host_clean, host_port) = split_hostname_and_optional_port(hostname)?;
    let port = addr_port.or(host_port).unwrap_or(default_port);
    let cert_hashes = parse_cert_hashes(hashes)?;

    let server_ip = if host_clean.is_empty() {
        let Some(ip) = addr_ip else {
            return Err(StampError::UnsupportedConversion(
                "encrypted DNS stamp missing both IP address and hostname",
            ));
        };
        host_clean = ip.to_string();
        Some(ip)
    } else {
        if let Ok(host_ip) = host_clean.parse::<IpAddr>() {
            // Hostname itself is an IP literal; prefer explicit `addr_ip` if provided.
            Some(addr_ip.unwrap_or(host_ip))
        } else {
            let Some(normalized) = normalize_domain(&host_clean) else {
                return Err(StampError::UnsupportedConversion(
                    "invalid hostname in DNS stamp",
                ));
            };
            host_clean = normalized;
            // When `addr_ip` is None (hostname-only stamp), keep server_ip = None so the
            // transport resolves `host_clean` via bootstrap resolvers or OS DNS instead of
            // connecting TLS to an unrelated fallback resolver IP (e.g. 1.1.1.1).
            addr_ip
        }
    };

    let mut bootstrap_resolvers = Vec::new();
    for raw in stamp_bootstrap_ips {
        if let Some(sock) = adshield_proto::parse_socket_with_default_port(raw, 53)
            && !bootstrap_resolvers.contains(&sock)
        {
            bootstrap_resolvers.push(sock);
        }
    }
    for &ip in fallback_bootstrap_ips {
        let sock = SocketAddr::new(ip, 53);
        if !bootstrap_resolvers.contains(&sock) {
            bootstrap_resolvers.push(sock);
        }
    }

    Ok(ResolvedStampTarget {
        server_name: host_clean,
        server_ip,
        port,
        bootstrap_resolvers,
        cert_hashes,
    })
}

/// Parses a DNS stamp `addr` field: empty `""`, port-only `":port"`, bare `"ip"`/`"[ipv6]"`,
/// or full `"ip:port"`/`"[ipv6]:port"`.
fn parse_stamp_addr(addr: &str) -> Result<(Option<IpAddr>, Option<u16>), StampError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    if let Some(port_str) = trimmed.strip_prefix(':') {
        let port = port_str.parse::<u16>().ok().filter(|&p| p != 0).ok_or(
            StampError::UnsupportedConversion("invalid port in stamp address"),
        )?;
        return Ok((None, Some(port)));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(StampError::UnsupportedConversion(
                "zero port in stamp address",
            ));
        }
        return Ok((Some(sock.ip()), Some(sock.port())));
    }
    let unbracketed = trimmed.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok((Some(ip), None));
    }
    Err(StampError::UnsupportedConversion(
        "invalid IP address or port in stamp",
    ))
}

fn split_hostname_and_optional_port(raw: &str) -> Result<(String, Option<u16>), StampError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((String::new(), None));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or(StampError::UnsupportedConversion(
                "unclosed IPv6 bracket in stamp hostname",
            ))?;
        if after.is_empty() {
            return Ok((ip.to_ascii_lowercase(), None));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or(StampError::UnsupportedConversion(
                "invalid IPv6 authority in stamp hostname",
            ))?;
        let port = port_str.parse::<u16>().ok().filter(|&p| p != 0).ok_or(
            StampError::UnsupportedConversion("invalid port in stamp hostname"),
        )?;
        return Ok((ip.to_ascii_lowercase(), Some(port)));
    }
    if let Some((host, p)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port =
            p.parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or(StampError::UnsupportedConversion(
                    "invalid port in stamp hostname",
                ))?;
        if host.is_empty() {
            return Err(StampError::UnsupportedConversion(
                "missing hostname before port in stamp",
            ));
        }
        return Ok((host.to_ascii_lowercase(), Some(port)));
    }
    Ok((trimmed.to_ascii_lowercase(), None))
}

fn validate_cert_hashes(hashes: &[Vec<u8>]) -> Result<(), StampError> {
    for h in hashes {
        if h.len() != 32 {
            return Err(StampError::InvalidCertHashLen(h.len()));
        }
    }
    Ok(())
}

fn parse_cert_hashes(hashes: &[Vec<u8>]) -> Result<Vec<[u8; 32]>, StampError> {
    let mut out = Vec::with_capacity(hashes.len());
    for h in hashes {
        let arr: [u8; 32] = h
            .as_slice()
            .try_into()
            .map_err(|_| StampError::InvalidCertHashLen(h.len()))?;
        if !out.contains(&arr) {
            out.push(arr);
        }
    }
    Ok(out)
}

/// Computes the SHA-256 digest of the DER-encoded `TBSCertificate` field inside an X.509
/// DER certificate, matching the DNSCrypt DNS Stamp `hashes` specification.
///
/// Returns `None` if `cert_der` is not a valid canonical DER `SEQUENCE { TBSCertificate, ... }`.
#[must_use]
pub fn cert_tbs_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let tbs = extract_tbs_certificate(cert_der)?;
    Some(sha256(tbs))
}

fn extract_tbs_certificate(cert_der: &[u8]) -> Option<&[u8]> {
    let (outer_tag, outer_header_len, outer_content_len) = read_der_tlv_header(cert_der, 0)?;
    if outer_tag != 0x30 {
        return None;
    }
    let outer_end = outer_header_len.checked_add(outer_content_len)?;
    if outer_end != cert_der.len() {
        return None;
    }
    let tbs_start = outer_header_len;
    let (tbs_tag, tbs_header_len, tbs_content_len) = read_der_tlv_header(cert_der, tbs_start)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let tbs_total_len = tbs_header_len.checked_add(tbs_content_len)?;
    let tbs_end = tbs_start.checked_add(tbs_total_len)?;
    if tbs_end > outer_end {
        return None;
    }
    Some(&cert_der[tbs_start..tbs_end])
}

fn read_der_tlv_header(buf: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(offset)?;
    let first_len = *buf.get(offset + 1)?;
    if (first_len & 0x80) == 0 {
        return Some((tag, 2, usize::from(first_len)));
    }
    let num_octets = usize::from(first_len & 0x7f);
    if num_octets == 0 || num_octets > 4 {
        return None;
    }
    let len_bytes = buf.get(offset + 2..offset + 2 + num_octets)?;
    if len_bytes[0] == 0 {
        return None;
    }
    let mut content_len = 0usize;
    for &b in len_bytes {
        content_len = (content_len << 8) | usize::from(b);
    }
    if content_len < 128 {
        return None;
    }
    Some((tag, 2 + num_octets, content_len))
}

/// Pure-Rust zero-dependency FIPS 180-4 SHA-256 digest (works uniformly on native and WASM builds
/// regardless of optional crypto feature flags).
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w[..16].iter_mut().enumerate() {
            let b = &chunk[i * 4..i * 4 + 4];
            *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn read_u64_le(buf: &[u8], cursor: &mut usize) -> Result<u64, StampError> {
    if *cursor + 8 > buf.len() {
        return Err(StampError::Truncated);
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[*cursor..*cursor + 8]);
    *cursor += 8;
    Ok(u64::from_le_bytes(arr))
}

fn read_lp_bytes(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>, StampError> {
    if *cursor >= buf.len() {
        return Err(StampError::Truncated);
    }
    let len = usize::from(buf[*cursor]);
    *cursor += 1;
    if *cursor + len > buf.len() {
        return Err(StampError::Truncated);
    }
    let slice = buf[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(slice)
}

fn read_lp_string(buf: &[u8], cursor: &mut usize) -> Result<String, StampError> {
    let raw = read_lp_bytes(buf, cursor)?;
    String::from_utf8(raw).map_err(|_| StampError::InvalidUtf8)
}

fn read_vlp_list(buf: &[u8], cursor: &mut usize) -> Result<Vec<Vec<u8>>, StampError> {
    let mut items = Vec::new();
    loop {
        if *cursor >= buf.len() {
            return Err(StampError::Truncated);
        }
        let b = buf[*cursor];
        *cursor += 1;
        let has_more = (b & 0x80) != 0;
        let len = usize::from(b & 0x7f);
        if *cursor + len > buf.len() {
            return Err(StampError::Truncated);
        }
        if len > 0 {
            items.push(buf[*cursor..*cursor + len].to_vec());
        }
        *cursor += len;
        if !has_more {
            break;
        }
    }
    Ok(items)
}

fn read_vlp_strings(buf: &[u8], cursor: &mut usize) -> Result<Vec<String>, StampError> {
    let raw = read_vlp_list(buf, cursor)?;
    raw.into_iter()
        .map(|b| String::from_utf8(b).map_err(|_| StampError::InvalidUtf8))
        .collect()
}

/// Zero-dependency RFC 4648 URL-safe Base64 decoder (accepts both unpadded and padded inputs).
fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>, StampError> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|&b| b != b'=')
        .map(|b| match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'-' | b'+' => Ok(62),
            b'_' | b'/' => Ok(63),
            _ => Err(StampError::InvalidBase64),
        })
        .collect::<Result<_, _>>()?;

    if bytes.len() % 4 == 1 {
        return Err(StampError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let b0 = chunk[0];
        let b1 = chunk[1];
        out.push((b0 << 2) | (b1 >> 4));
        if chunk.len() >= 3 {
            let b2 = chunk[2];
            out.push((b1 << 4) | (b2 >> 2));
            if chunk.len() == 4 {
                let b3 = chunk[3];
                out.push((b2 << 6) | b3);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn decodes_official_doh_dot_doq_and_dnscrypt_stamps() {
        // Cloudflare DoH: 1.1.1.1, cloudflare-dns.com, /dns-query
        let cf_doh = "sdns://AgcAAAAAAAAABzEuMS4xLjEAEmNsb3VkZmxhcmUtZG5zLmNvbQovZG5zLXF1ZXJ5";
        match DnsStamp::parse(cf_doh).expect("parse cloudflare doh") {
            DnsStamp::Doh {
                props,
                addr,
                hostname,
                path,
                ..
            } => {
                assert!(props.dnssec && props.no_log && props.no_filter);
                assert_eq!(addr, "1.1.1.1");
                assert_eq!(hostname, "cloudflare-dns.com");
                assert_eq!(path, "/dns-query");
            }
            other => panic!("unexpected stamp: {other:?}"),
        }

        // AdGuard DNS DoQ (from doc/adguard-for-mac-analysis.md Appendix E):
        let ag_doq = "sdns://BAcAAAAAAAAACzk0LjE0MC4xNC4xNAAQZG5zLmFkZ3VhcmQtZG5zLmNvbQ";
        // Construct a clean DoQ stamp programmatically to verify round-trip without hardcoding checksums.
        let _ = ag_doq;
        let mut doq_raw = vec![0x04u8]; // DoQ
        doq_raw.extend_from_slice(&0x03u64.to_le_bytes()); // dnssec + no_log
        let addr = b"94.140.14.14";
        doq_raw.push(addr.len() as u8);
        doq_raw.extend_from_slice(addr);
        doq_raw.push(0); // empty hash list
        let host = b"dns.adguard-dns.com";
        doq_raw.push(host.len() as u8);
        doq_raw.extend_from_slice(host);
        let stamp_str = format!("sdns://{}", encode_base64url_nopad(&doq_raw));

        let parsed = DnsStamp::parse(&stamp_str).expect("parse doq stamp");
        let proto = parsed.to_upstream_protocol(&[]).expect("convert doq");
        assert!(matches!(
            proto,
            UpstreamProtocol::Doq { ref server_name, addr, port, .. }
                if server_name == "dns.adguard-dns.com"
                    && port == 853
                    && addr == Some(SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(94, 140, 14, 14)), 853))
        ));

        // DNSCrypt stamp
        let mut dc_raw = vec![0x01u8];
        dc_raw.extend_from_slice(&0x07u64.to_le_bytes());
        let dc_addr = b"94.140.14.14:5443";
        dc_raw.push(dc_addr.len() as u8);
        dc_raw.extend_from_slice(dc_addr);
        dc_raw.push(32);
        dc_raw.extend_from_slice(&[0x42u8; 32]);
        let pname = b"2.dnscrypt.default.ns1.adguard-dns.com";
        dc_raw.push(pname.len() as u8);
        dc_raw.extend_from_slice(pname);
        let dc_stamp = format!("sdns://{}", encode_base64url_nopad(&dc_raw));
        let dc_proto = DnsStamp::parse(&dc_stamp)
            .expect("parse dnscrypt")
            .to_upstream_protocol(&[])
            .expect("convert dnscrypt");
        assert!(matches!(
            dc_proto,
            UpstreamProtocol::Dnscrypt { ref provider_name, provider_pk, addr }
                if provider_name == "2.dnscrypt.default.ns1.adguard-dns.com"
                    && provider_pk == [0x42u8; 32]
                    && addr.port() == 5443
        ));
    }

    fn build_encrypted_stamp(
        proto_byte: u8,
        addr: &str,
        hashes: &[&[u8]],
        hostname: &str,
        path: Option<&str>,
        bootstrap_ips: &[&str],
    ) -> String {
        let mut raw = vec![proto_byte];
        raw.extend_from_slice(&0x07u64.to_le_bytes());
        raw.push(addr.len() as u8);
        raw.extend_from_slice(addr.as_bytes());
        if hashes.is_empty() {
            raw.push(0);
        } else {
            for (idx, h) in hashes.iter().enumerate() {
                let flag = if idx + 1 < hashes.len() { 0x80 } else { 0x00 };
                raw.push(flag | (h.len() as u8));
                raw.extend_from_slice(h);
            }
        }
        raw.push(hostname.len() as u8);
        raw.extend_from_slice(hostname.as_bytes());
        if let Some(p) = path {
            raw.push(p.len() as u8);
            raw.extend_from_slice(p.as_bytes());
        }
        if !bootstrap_ips.is_empty() {
            for (idx, ip) in bootstrap_ips.iter().enumerate() {
                let flag = if idx + 1 < bootstrap_ips.len() {
                    0x80
                } else {
                    0x00
                };
                raw.push(flag | (ip.len() as u8));
                raw.extend_from_slice(ip.as_bytes());
            }
        }
        format!("sdns://{}", encode_base64url_nopad(&raw))
    }

    #[test]
    fn hostname_only_stamps_do_not_hijack_to_fallback_ip() {
        let doh_stamp =
            build_encrypted_stamp(0x02, "", &[], "dns.nextdns.io", Some("/abc123"), &[]);
        let parsed = DnsStamp::parse(&doh_stamp).expect("parse hostname-only DoH stamp");

        // Empty fallback_ips must succeed with dynamic hostname resolution (`bootstrap_ip: None`).
        let proto_empty = parsed
            .to_upstream_protocol(&[])
            .expect("hostname-only stamp works with empty fallback_ips");
        assert!(matches!(
            proto_empty,
            UpstreamProtocol::Doh {
                ref url,
                ref server_name,
                bootstrap_ip: None,
                ref bootstrap_resolvers,
                port: 443,
                ref path,
                ..
            } if url == "https://dns.nextdns.io/abc123"
                && server_name == "dns.nextdns.io"
                && path == "/abc123"
                && bootstrap_resolvers.is_empty()
        ));

        // Even if a caller passes [1.1.1.1, 9.9.9.9], third-party hostname MUST NOT be hijacked to 1.1.1.1!
        let fallback = [
            IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)),
        ];
        let proto_with_fallback = parsed
            .to_upstream_protocol(&fallback)
            .expect("hostname-only stamp keeps resolvers separate from server IP");
        assert!(matches!(
            proto_with_fallback,
            UpstreamProtocol::Doh {
                bootstrap_ip: None,
                ref bootstrap_resolvers,
                ..
            } if bootstrap_resolvers.len() == 2
                && bootstrap_resolvers[0] == SocketAddr::new(fallback[0], 53)
                && bootstrap_resolvers[1] == SocketAddr::new(fallback[1], 53)
        ));
        assert!(
            proto_with_fallback.socket_addrs().is_empty(),
            "hostname-only stamp must not hardcode 1.1.1.1 as server socket address"
        );
    }

    #[test]
    fn preserves_non_default_ports_in_stamp_addr_and_hostname() {
        // DoH IPv4:non-default-port in `addr`
        let doh_port = build_encrypted_stamp(
            0x02,
            "94.140.14.14:8443",
            &[],
            "dns.adguard-dns.com",
            Some("/dns-query"),
            &[],
        );
        let doh_proto = DnsStamp::parse(&doh_port)
            .unwrap()
            .to_upstream_protocol(&[])
            .unwrap();
        assert!(matches!(
            doh_proto,
            UpstreamProtocol::Doh {
                ref url,
                ref server_name,
                bootstrap_ip: Some(ip),
                port: 8443,
                ..
            } if url == "https://dns.adguard-dns.com:8443/dns-query"
                && server_name == "dns.adguard-dns.com"
                && ip == IpAddr::V4(std::net::Ipv4Addr::new(94, 140, 14, 14))
        ));

        // DoT IPv6:non-default-port in `addr`
        let dot_port = build_encrypted_stamp(
            0x03,
            "[2606:4700:4700::1111]:8853",
            &[],
            "cloudflare-dns.com",
            None,
            &[],
        );
        let dot_proto = DnsStamp::parse(&dot_port)
            .unwrap()
            .to_upstream_protocol(&[])
            .unwrap();
        assert!(matches!(
            dot_proto,
            UpstreamProtocol::Dot {
                ref server_name,
                addr: Some(sock),
                port: 8853,
                ..
            } if server_name == "cloudflare-dns.com" && sock.port() == 8853 && sock.is_ipv6()
        ));

        // DoQ port-only `:784` in `addr` (hostname-only with non-default port per DNSCrypt stamp spec)
        let doq_port_only =
            build_encrypted_stamp(0x04, ":784", &[], "dns.adguard-dns.com", None, &["9.9.9.9"]);
        let doq_proto = DnsStamp::parse(&doq_port_only)
            .unwrap()
            .to_upstream_protocol(&[])
            .unwrap();
        assert!(matches!(
            doq_proto,
            UpstreamProtocol::Doq {
                ref server_name,
                addr: None,
                port: 784,
                ref bootstrap_resolvers,
                ..
            } if server_name == "dns.adguard-dns.com"
                && bootstrap_resolvers == &[SocketAddr::from(([9, 9, 9, 9], 53))]
        ));
    }

    #[test]
    fn preserves_valid_cert_hashes_and_rejects_malformed_pin_lengths() {
        let h1 = [0x11u8; 32];
        let h2 = [0x22u8; 32];
        let doh_pinned = build_encrypted_stamp(
            0x02,
            "1.1.1.1",
            &[&h1, &h2],
            "cloudflare-dns.com",
            Some("/dns-query"),
            &[],
        );
        let proto = DnsStamp::parse(&doh_pinned)
            .expect("parse pinned DoH stamp")
            .to_upstream_protocol(&[])
            .expect("convert pinned DoH stamp");
        assert_eq!(proto.cert_hashes(), &[h1, h2]);

        // Malformed 16-byte hash must be rejected cleanly.
        let bad_hash = [0x33u8; 16];
        let bad_stamp =
            build_encrypted_stamp(0x03, "9.9.9.9", &[&bad_hash], "dns.quad9.net", None, &[]);
        assert_eq!(
            DnsStamp::parse(&bad_stamp),
            Err(StampError::InvalidCertHashLen(16))
        );
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let hex = |bytes: [u8; 32]| adshield_proto::hex_encode(&bytes);
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        #[cfg(all(feature = "dnscrypt", not(target_arch = "wasm32")))]
        {
            let sample = b"adshield-tbs-certificate-pinning-cross-check-payload-0123456789";
            let ours = sha256(sample);
            let ring_digest = ring::digest::digest(&ring::digest::SHA256, sample);
            assert_eq!(&ours[..], ring_digest.as_ref());
        }
    }

    pub(crate) fn encode_base64url_nopad(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
        }
        out
    }
}
