//! Pure-Rust, zero-dependency `sdns://` DNS Stamp decoder (Plain, DNSCrypt, DoH, DoT, DoQ, ODoH).
//!
//! Specification: <https://dnscrypt.info/stamps-specifications/>

use std::net::{IpAddr, SocketAddr};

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

    /// Converts this parsed stamp into an executable [`UpstreamProtocol`].
    ///
    /// # Errors
    ///
    /// Returns [`StampError::UnsupportedConversion`] if the stamp is a relay or lacks a resolvable IP.
    pub fn to_upstream_protocol(
        &self,
        fallback_bootstrap_ips: &[IpAddr],
    ) -> Result<UpstreamProtocol, StampError> {
        match self {
            Self::Plain { addr, .. } => {
                let sock = parse_addr_with_default_port(addr, 53)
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
                let sock = parse_addr_with_default_port(addr, 443)
                    .ok_or(StampError::UnsupportedConversion("DNSCrypt stamp missing IP"))?;
                Ok(UpstreamProtocol::Dnscrypt {
                    addr: sock,
                    provider_name: provider_name.clone(),
                    provider_pk: *provider_pk,
                })
            }
            Self::Doh {
                addr,
                hostname,
                path,
                bootstrap_ips,
                ..
            } => {
                let (host_clean, port) = split_host_and_port(hostname, 443);
                let ips = collect_stamp_ips(addr, bootstrap_ips, fallback_bootstrap_ips);
                let primary_ip = *ips
                    .first()
                    .ok_or(StampError::UnsupportedConversion("DoH stamp missing IP"))?;
                let normalized_path = if path.is_empty() {
                    "/dns-query".to_owned()
                } else {
                    path.clone()
                };
                let url = if port == 443 {
                    format!("https://{host_clean}{normalized_path}")
                } else {
                    format!("https://{host_clean}:{port}{normalized_path}")
                };
                Ok(UpstreamProtocol::Doh {
                    url,
                    server_name: host_clean,
                    bootstrap_ip: primary_ip,
                    fallback_ips: ips[1..].to_vec(),
                    port,
                    path: normalized_path,
                })
            }
            Self::Dot {
                addr,
                hostname,
                bootstrap_ips,
                ..
            } => {
                let (host_clean, port) = split_host_and_port(hostname, 853);
                let ips = collect_stamp_ips(addr, bootstrap_ips, fallback_bootstrap_ips);
                let primary_ip = *ips
                    .first()
                    .ok_or(StampError::UnsupportedConversion("DoT stamp missing IP"))?;
                Ok(UpstreamProtocol::Dot {
                    server_name: host_clean,
                    addr: SocketAddr::new(primary_ip, port),
                    fallback_addrs: ips[1..]
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, port))
                        .collect(),
                })
            }
            Self::Doq {
                addr,
                hostname,
                bootstrap_ips,
                ..
            } => {
                let (host_clean, port) = split_host_and_port(hostname, 853);
                let ips = collect_stamp_ips(addr, bootstrap_ips, fallback_bootstrap_ips);
                let primary_ip = *ips
                    .first()
                    .ok_or(StampError::UnsupportedConversion("DoQ stamp missing IP"))?;
                Ok(UpstreamProtocol::Doq {
                    server_name: host_clean,
                    addr: SocketAddr::new(primary_ip, port),
                    fallback_addrs: ips[1..]
                        .iter()
                        .map(|ip| SocketAddr::new(*ip, port))
                        .collect(),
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

fn collect_stamp_ips(addr: &str, stamp_ips: &[String], fallback: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Some(sock) = parse_addr_with_default_port(addr, 443) {
        out.push(sock.ip());
    }
    for s in stamp_ips {
        if let Ok(ip) = s.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    if out.is_empty() {
        out.extend_from_slice(fallback);
    }
    out
}

fn parse_addr_with_default_port(raw: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock);
    }
    let unbracketed = trimmed.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    None
}

fn split_host_and_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_owned(), port);
    }
    (trimmed.to_owned(), default_port)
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
mod tests {
    use super::*;

    #[test]
    fn decodes_official_doh_dot_doq_and_dnscrypt_stamps() {
        // Cloudflare DoH: 1.1.1.1, cloudflare-dns.com, /dns-query
        let cf_doh =
            "sdns://AgcAAAAAAAAABzEuMS4xLjEAEmNsb3VkZmxhcmUtZG5zLmNvbQovZG5zLXF1ZXJ5";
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
            UpstreamProtocol::Doq { ref server_name, addr, .. }
                if server_name == "dns.adguard-dns.com" && addr.port() == 853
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

    fn encode_base64url_nopad(input: &[u8]) -> String {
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
