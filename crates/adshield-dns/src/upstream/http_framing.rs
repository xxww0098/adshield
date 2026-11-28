//! HTTP/1.1 DoH response status, Content-Length, and chunked framing parser.

use super::MAX_DNS_RESPONSE_BYTES;
use crate::error::DnsError;


#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HttpParseStatus {
    Complete(Vec<u8>),
    Incomplete,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedHttpResponse {
    pub(super) body: Vec<u8>,
    pub(super) consumed: usize,
    pub(super) keep_alive: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HttpDetailedStatus {
    Complete(ParsedHttpResponse),
    Incomplete,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn try_parse_http_dns_response(raw: &[u8]) -> Result<HttpParseStatus, DnsError> {
    match try_parse_http_dns_response_detailed(raw)? {
        HttpDetailedStatus::Complete(parsed) => Ok(HttpParseStatus::Complete(parsed.body)),
        HttpDetailedStatus::Incomplete => Ok(HttpParseStatus::Incomplete),
    }
}

pub(super) fn try_parse_http_dns_response_detailed(
    raw: &[u8],
) -> Result<HttpDetailedStatus, DnsError> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(HttpDetailedStatus::Incomplete);
    };

    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| DnsError::Upstream("non-UTF8 DoH HTTP headers".into()))?;
    let body_start = header_end + 4;
    let body = &raw[body_start..];

    validate_http_status(header_text)?;

    let mut keep_alive = is_http_1_1(header_text) && !header_has_connection_close(header_text);
    let content_length = parse_content_length(header_text)?;

    if header_is_chunked(header_text) {
        if content_length.is_some() {
            keep_alive = false;
        }
        return match try_decode_chunked_body_detailed(body)? {
            Some((decoded, body_consumed)) => {
                Ok(HttpDetailedStatus::Complete(ParsedHttpResponse {
                    body: decoded,
                    consumed: body_start + body_consumed,
                    keep_alive,
                }))
            }
            None => Ok(HttpDetailedStatus::Incomplete),
        };
    }

    if let Some(content_length) = content_length {
        if content_length > MAX_DNS_RESPONSE_BYTES {
            return Err(DnsError::Upstream(
                "DoH Content-Length exceeded maximum DNS response size".into(),
            ));
        }
        if body.len() < content_length {
            return Ok(HttpDetailedStatus::Incomplete);
        }
        return Ok(HttpDetailedStatus::Complete(ParsedHttpResponse {
            body: body[..content_length].to_vec(),
            consumed: body_start + content_length,
            keep_alive,
        }));
    }

    Ok(HttpDetailedStatus::Incomplete)
}

pub(crate) fn parse_http_dns_response(raw: &[u8]) -> Result<Vec<u8>, DnsError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DnsError::Upstream("malformed DoH HTTP response headers".into()))?;

    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| DnsError::Upstream("non-UTF8 DoH HTTP headers".into()))?;
    let body = &raw[header_end + 4..];

    validate_http_status(header_text)?;

    if header_is_chunked(header_text) {
        return match try_decode_chunked_body_detailed(body)? {
            Some((decoded, _)) => Ok(decoded),
            None => Err(DnsError::Upstream(
                "truncated chunked DoH response body".into(),
            )),
        };
    }

    if let Some(content_length) = parse_content_length(header_text)? {
        if content_length > MAX_DNS_RESPONSE_BYTES {
            return Err(DnsError::Upstream(
                "DoH Content-Length exceeded maximum DNS response size".into(),
            ));
        }
        if body.len() < content_length {
            return Err(DnsError::Upstream(
                "DoH response body shorter than Content-Length".into(),
            ));
        }
        return Ok(body[..content_length].to_vec());
    }

    if body.len() > MAX_DNS_RESPONSE_BYTES {
        return Err(DnsError::Upstream(
            "DoH response body exceeded maximum DNS response size".into(),
        ));
    }
    Ok(body.to_vec())
}

fn is_http_1_1(header_text: &str) -> bool {
    header_text
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.1 "))
}

fn header_is_chunked(header_text: &str) -> bool {
    header_text.lines().skip(1).any(|line| {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
        {
            val.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        } else {
            false
        }
    })
}

fn header_has_connection_close(header_text: &str) -> bool {
    header_text.lines().skip(1).any(|line| {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("connection")
        {
            val.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        } else {
            false
        }
    })
}

fn validate_http_status(header_text: &str) -> Result<(), DnsError> {
    let status_line = header_text
        .lines()
        .next()
        .ok_or_else(|| DnsError::Upstream("empty DoH HTTP status line".into()))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            DnsError::Upstream(format!("unparseable HTTP status `{status_line}`"))
        })?;

    if !(200..300).contains(&status_code) {
        return Err(DnsError::Upstream(format!(
            "DoH upstream returned HTTP {status_code}"
        )));
    }
    Ok(())
}

fn parse_content_length(header_text: &str) -> Result<Option<usize>, DnsError> {
    let mut parsed_len: Option<usize> = None;
    for line in header_text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            for part in val.split(',') {
                let len = part.trim().parse::<usize>().map_err(|_| {
                    DnsError::Upstream(format!("invalid Content-Length `{val}`"))
                })?;
                if let Some(existing) = parsed_len {
                    if existing != len {
                        return Err(DnsError::Upstream(format!(
                            "conflicting Content-Length headers ({existing} vs {len})"
                        )));
                    }
                } else {
                    parsed_len = Some(len);
                }
            }
        }
    }
    Ok(parsed_len)
}

fn try_decode_chunked_body_detailed(data: &[u8]) -> Result<Option<(Vec<u8>, usize)>, DnsError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    loop {
        let rest = &data[cursor..];
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_str = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| DnsError::Upstream("invalid chunk size encoding".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| DnsError::Upstream(format!("invalid hex chunk size `{size_str}`")))?;
        cursor += crlf + 2;
        let after_size = &data[cursor..];
        if chunk_len == 0 {
            if after_size.starts_with(b"\r\n") {
                return Ok(Some((out, cursor + 2)));
            }
            if let Some(trailer_end) = after_size.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some((out, cursor + trailer_end + 4)));
            }
            return Ok(None);
        }
        let next_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| DnsError::Upstream("chunked DoH payload size overflow".into()))?;
        if next_total > MAX_DNS_RESPONSE_BYTES {
            return Err(DnsError::Upstream(
                "chunked DoH payload exceeded maximum DNS response size".into(),
            ));
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| DnsError::Upstream("chunked DoH length overflow".into()))?;
        if after_size.len() < needed {
            return Ok(None);
        }
        if &after_size[chunk_len..needed] != b"\r\n" {
            return Err(DnsError::Upstream(
                "missing CRLF delimiter after chunked DoH payload".into(),
            ));
        }
        out.extend_from_slice(&after_size[..chunk_len]);
        cursor += needed;
    }
}
