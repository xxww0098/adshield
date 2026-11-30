//! Canonical low-level network, authority, glob, hex, and hash helpers shared across crates.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

/// Returns `true` if `host` refers to `localhost`, `*.localhost`, or a loopback IP literal
/// (tolerating whitespace, `[ipv6]` brackets, and trailing DNS root dots).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("localhost")
        || (trimmed.len() > ".localhost".len()
            && trimmed[trimmed.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost"))
    {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Returns `true` if `ip` is private, link-local, unspecified, broadcast, multicast, CGNAT, or ULA.
#[must_use]
pub const fn is_private_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Returns `true` if `host` is loopback, `.local`, `.internal`, or any private/link-local IP.
#[must_use]
pub fn is_local_or_private_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    if is_loopback_host(trimmed) {
        return true;
    }
    let ends_ci = |suffix: &str| {
        trimmed.len() > suffix.len()
            && trimmed[trimmed.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    if ends_ci(".local") || ends_ci(".internal") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || is_private_or_link_local(ip))
}

/// Parses `host:port`, `[ipv6]:port`, `[ipv6]`, or bare `host` using `default_port`.
///
/// Hostnames are normalized to ASCII lowercase.
///
/// # Errors
///
/// Returns a static error description if the authority or explicit port is malformed.
pub fn parse_authority_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), &'static str> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err("empty authority");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']').ok_or("unclosed IPv6 bracket")?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid IPv6 port")?
        } else if after.is_empty() {
            default_port
        } else {
            return Err("invalid IPv6 authority");
        };
        return Ok((ip.to_ascii_lowercase(), port));
    }
    if let Some((host, p)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        if host.is_empty() {
            return Err("missing host");
        }
        return Ok((host.to_ascii_lowercase(), port));
    }
    Ok((trimmed.to_ascii_lowercase(), default_port))
}

/// Parses `ip:port`, `[ipv6]:port`, or bare `ip` / `[ipv6]` with `default_port`.
#[must_use]
pub fn parse_socket_with_default_port(raw: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock);
    }
    let unbracketed = trimmed.trim_matches(|c| c == '[' || c == ']');
    unbracketed
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

/// Evaluates an ASCII glob pattern supporting `*` and `?` against `text`.
#[must_use]
pub fn wildcard_glob_matches(pattern: &str, text: &str) -> bool {
    wildcard_match_inner(pattern.as_bytes(), text.as_bytes(), true)
}

/// Evaluates an ASCII glob pattern supporting `*` only (treating `?` as literal) against `text`.
#[must_use]
pub fn wildcard_star_matches(pattern: &str, text: &str) -> bool {
    wildcard_match_inner(pattern.as_bytes(), text.as_bytes(), false)
}

fn wildcard_match_inner(p: &[u8], t: &[u8], question_wildcard: bool) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && ((question_wildcard && p[pi] == b'?') || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Encodes `bytes` as uppercase hexadecimal.
#[must_use]
pub fn hex_encode_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// Computes deterministic 64-bit FNV-1a hash of `bytes`.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_private_host_checks() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST."));
        assert!(is_loopback_host("sub.localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("example.com"));

        assert!(is_local_or_private_host("router.local"));
        assert!(is_local_or_private_host("api.internal."));
        assert!(is_local_or_private_host("192.168.1.1"));
        assert!(is_local_or_private_host("100.64.0.1"));
        assert!(is_local_or_private_host("[fe80::1]"));
        assert!(!is_local_or_private_host("1.1.1.1"));
    }

    #[test]
    fn authority_and_glob_helpers() {
        assert_eq!(
            parse_authority_host_port("Example.COM:8443", 443),
            Ok(("example.com".to_owned(), 8443))
        );
        assert_eq!(
            parse_authority_host_port("[::1]:853", 443),
            Ok(("::1".to_owned(), 853))
        );
        assert!(parse_authority_host_port("[::1", 443).is_err());

        assert!(wildcard_glob_matches(
            "*/App?.app/*",
            "/Applications/App1.app/MacOS"
        ));
        assert!(!wildcard_star_matches("a?c", "abc"));
        assert!(wildcard_star_matches("a?c", "a?c"));
        assert_eq!(hex_encode(&[0x0a, 0xff]), "0aff");
        assert_eq!(hex_encode_upper(&[0x0a, 0xff]), "0AFF");
    }
}
