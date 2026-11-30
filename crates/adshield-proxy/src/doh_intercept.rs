//! In-process RFC 8484 DNS-over-HTTPS (DoH) interception unit (`DohInterceptUnit`).
//!
//! When a browser sends a DoH query (`POST application/dns-message` or `GET ?dns=<base64url>`)
//! over an intercepted HTTPS connection and `dns.filter_browser_doh` is enabled, this unit
//! dispatches the raw DNS wire query directly into [`adshield_dns::DnsResolver`] in-process
//! and returns a complete RFC 8484 `200 OK` response without leaking DNS bypass traffic upstream.

use std::sync::Arc;

use adshield_dns::DnsResolver;
use base64::Engine as _;
use http::{HeaderMap, Method, StatusCode, Uri, header};

/// Maximum RFC 8484 DNS wire payload accepted for in-process interception (64 KiB).
pub const MAX_DOH_WIRE_BYTES: usize = 64 * 1024;

/// Decoded DoH wire query extracted from an intercepted HTTP request.
#[derive(Debug, Clone)]
pub struct InterceptedDohQuery {
    pub wire_query: Vec<u8>,
}

/// Complete RFC 8484 HTTP response produced by [`resolve_intercepted_doh`].
#[derive(Debug, Clone)]
pub struct DohInterceptResponse {
    pub status: StatusCode,
    pub wire_response: Vec<u8>,
    pub cache_control: String,
}

/// Returns `true` if the HTTP request headers/URI identify an RFC 8484 DoH request.
#[must_use]
pub fn is_doh_http_request(method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    if method == Method::POST {
        return headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                ct.split(';')
                    .next()
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/dns-message"))
            });
    }
    if method == Method::GET {
        let accepts_dns = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.to_ascii_lowercase().contains("application/dns-message"));
        let has_dns_query_param = extract_dns_query_param(uri.query()).is_some();
        let path_looks_like_doh = uri.path().to_ascii_lowercase().contains("dns-query");
        return has_dns_query_param && (accepts_dns || path_looks_like_doh);
    }
    false
}

/// Extracts the raw RFC 1035 DNS wire payload from a DoH `POST` body or `GET ?dns=` query string.
#[must_use]
pub fn extract_doh_wire_query(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<InterceptedDohQuery> {
    if !is_doh_http_request(method, uri, headers) {
        return None;
    }
    if method == Method::POST {
        if body.len() < 12 || body.len() > MAX_DOH_WIRE_BYTES {
            return None;
        }
        return Some(InterceptedDohQuery {
            wire_query: body.to_vec(),
        });
    }
    if method == Method::GET {
        let encoded = extract_dns_query_param(uri.query())?;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim_end_matches('='))
            .ok()?;
        if decoded.len() < 12 || decoded.len() > MAX_DOH_WIRE_BYTES {
            return None;
        }
        return Some(InterceptedDohQuery {
            wire_query: decoded,
        });
    }
    None
}

/// Resolves an intercepted RFC 8484 DoH request directly in-process via `resolver`.
pub async fn resolve_intercepted_doh(
    resolver: &Arc<DnsResolver>,
    query: &InterceptedDohQuery,
) -> DohInterceptResponse {
    match resolver.resolve_wire(&query.wire_query).await {
        Ok(resolved) => {
            let ttl = adshield_dns::parse_message(&resolved.wire)
                .ok()
                .and_then(|m| m.min_ttl)
                .unwrap_or(60)
                .clamp(5, 3600);
            DohInterceptResponse {
                status: StatusCode::OK,
                wire_response: resolved.wire,
                cache_control: format!("max-age={ttl}"),
            }
        }
        Err(_) => {
            // Synthesize SERVFAIL (rcode=2) preserving request TXID.
            let mut fail = query.wire_query.clone();
            if fail.len() >= 12 {
                fail[2] = (fail[2] & 0x01) | 0x80; // QR=1, preserve RD
                fail[3] = 0x82; // RA=1, RCODE=SERVFAIL
                fail[6..12].fill(0);
            }
            DohInterceptResponse {
                status: StatusCode::OK,
                wire_response: fail,
                cache_control: "no-store".to_owned(),
            }
        }
    }
}

fn extract_dns_query_param(query: Option<&str>) -> Option<&str> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k.eq_ignore_ascii_case("dns") && !v.is_empty() {
            return Some(v);
        }
    }
    None
}
