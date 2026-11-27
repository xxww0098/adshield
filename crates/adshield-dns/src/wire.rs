//! RFC 1035 DNS wire-format parser, query builder, CNAME extractor, and blocked-response synthesizer.

use std::net::{Ipv4Addr, Ipv6Addr};

use adshield_filter::{DnsRecordType, normalize_domain};
use serde::{Deserialize, Serialize};

use crate::error::DnsError;

/// Size of a DNS header in bytes per RFC 1035 Section 4.1.1.
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum label compression pointer hops allowed before aborting to prevent infinite loops.
const MAX_COMPRESSION_JUMPS: usize = 64;

/// Maximum wire-format domain name length in octets per RFC 1035 Section 2.3.4.
const MAX_WIRE_NAME_LEN: usize = 255;

/// Default TTL (seconds) stamped onto synthesized blocked DNS answers.
const BLOCKED_ANSWER_TTL_SECS: u32 = 60;

/// DNS class IN (Internet).
const CLASS_IN: u16 = 1;

/// Response synthesis policy for blocked domains (matching AdGuard Home / Pi-hole / blocky).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BlockMode {
    /// Respond with `0.0.0.0` (A), `::` (AAAA), or empty NOERROR for HTTPS/other (AdGuard default).
    #[default]
    NullIp,
    /// Respond with `NXDOMAIN` (RCODE 3).
    NxDomain,
    /// Respond with `REFUSED` (RCODE 5).
    Refused,
    /// Respond with custom sinkhole IPv4/IPv6 addresses.
    CustomIp {
        /// Sinkhole IPv4 address for `A` queries.
        ipv4: Ipv4Addr,
        /// Sinkhole IPv6 address for `AAAA` queries.
        ipv6: Ipv6Addr,
    },
}

impl BlockMode {
    /// Short display label for UI controls.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NullIp => "Null IP (0.0.0.0)",
            Self::NxDomain => "NXDOMAIN",
            Self::Refused => "REFUSED",
            Self::CustomIp { .. } => "Custom IP",
        }
    }
}

/// Decoded DNS message header (12 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction identifier.
    pub id: u16,
    /// Raw 16-bit flags field.
    pub flags: u16,
    /// Number of entries in the question section.
    pub qdcount: u16,
    /// Number of resource records in the answer section.
    pub ancount: u16,
    /// Number of name server records in the authority section.
    pub nscount: u16,
    /// Number of resource records in the additional section.
    pub arcount: u16,
}

impl DnsHeader {
    /// Returns `true` when the QR bit indicates a response.
    #[must_use]
    pub const fn is_response(self) -> bool {
        (self.flags & 0x8000) != 0
    }

    /// Returns the 4-bit response code (`RCODE`).
    #[must_use]
    pub const fn rcode(self) -> u8 {
        (self.flags & 0x000f) as u8
    }

    /// Returns whether the Recursion Desired (`RD`) flag is set.
    #[must_use]
    pub const fn recursion_desired(self) -> bool {
        (self.flags & 0x0100) != 0
    }

    /// Returns whether the Truncated (`TC`) flag is set.
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        (self.flags & 0x0200) != 0
    }
}

/// First question entry decoded from a DNS packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Normalized lowercase queried domain name without trailing dot.
    pub name: String,
    /// Query record type (`A`, `AAAA`, `HTTPS`, etc.).
    pub record_type: DnsRecordType,
    /// Query class (typically `1` for `IN`).
    pub class: u16,
    /// Byte offset immediately after the question section in the wire packet.
    pub question_end_offset: usize,
}

/// Parsed view of a DNS wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsMessage {
    /// Message header.
    pub header: DnsHeader,
    /// First question, if present.
    pub question: Option<DnsQuestion>,
    /// All CNAME target domains extracted from the answer section (for CNAME uncloaking).
    pub cname_targets: Vec<String>,
    /// Minimum TTL across answer resource records, if any exist.
    pub min_ttl: Option<u32>,
}

/// Parses a DNS wire-format message (query or response), including safe decompression
/// of the first question and answer CNAME targets + minimum TTL.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] or [`DnsError::CompressionLoop`] on invalid wire bytes.
pub fn parse_message(packet: &[u8]) -> Result<ParsedDnsMessage, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket(
            "packet shorter than 12-byte header",
        ));
    }

    let header = DnsHeader {
        id: u16::from_be_bytes([packet[0], packet[1]]),
        flags: u16::from_be_bytes([packet[2], packet[3]]),
        qdcount: u16::from_be_bytes([packet[4], packet[5]]),
        ancount: u16::from_be_bytes([packet[6], packet[7]]),
        nscount: u16::from_be_bytes([packet[8], packet[9]]),
        arcount: u16::from_be_bytes([packet[10], packet[11]]),
    };

    let mut offset = DNS_HEADER_LEN;
    let mut first_question = None;

    for idx in 0..header.qdcount {
        let (name, next_offset) = read_name(packet, offset)?;
        if next_offset + 4 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question record"));
        }
        let qtype = u16::from_be_bytes([packet[next_offset], packet[next_offset + 1]]);
        let qclass = u16::from_be_bytes([packet[next_offset + 2], packet[next_offset + 3]]);
        offset = next_offset + 4;

        if idx == 0 {
            first_question = Some(DnsQuestion {
                name,
                record_type: DnsRecordType::from_wire_u16(qtype),
                class: qclass,
                question_end_offset: offset,
            });
        }
    }

    let mut cname_targets = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..header.ancount {
        if offset >= packet.len() {
            if header.is_truncated() {
                break;
            }
            return Err(DnsError::MalformedPacket("truncated answer section"));
        }
        let (_, after_name) = read_name(packet, offset)?;
        if after_name + 10 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated answer RR header"));
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            packet[after_name + 4],
            packet[after_name + 5],
            packet[after_name + 6],
            packet[after_name + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([
            packet[after_name + 8],
            packet[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(DnsError::MalformedPacket("answer RR length overflow"))?;
        if rdata_end > packet.len() {
            return Err(DnsError::MalformedPacket("truncated answer RDATA"));
        }

        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));

        match DnsRecordType::from_wire_u16(rtype) {
            DnsRecordType::Cname => {
                let (target, name_end) = read_name(packet, rdata_start)?;
                if name_end > rdata_end {
                    return Err(DnsError::MalformedPacket(
                        "CNAME target exceeds answer RDATA bounds",
                    ));
                }
                if !target.is_empty() {
                    cname_targets.push(target);
                }
            }
            // RFC 9460 §2.2: HTTPS (65) and SVCB (64) records carry a 2-byte SvcPriority
            // followed by an uncompressed TargetName. Non-root targets (AliasMode prio=0
            // or cross-domain ServiceMode) act like CNAME aliases on iOS/Cronet/TTNet.
            DnsRecordType::Https | DnsRecordType::Svcb => {
                if rdata_start + 2 >= rdata_end {
                    return Err(DnsError::MalformedPacket(
                        "truncated HTTPS/SVCB answer RDATA",
                    ));
                }
                let (target, _name_end) =
                    read_uncompressed_name(packet, rdata_start + 2, rdata_end)?;
                if !target.is_empty() {
                    cname_targets.push(target);
                }
            }
            _ => {}
        }

        offset = rdata_end;
    }

    Ok(ParsedDnsMessage {
        header,
        question: first_question,
        cname_targets,
        min_ttl,
    })
}

/// Builds a standard recursive RFC 1035 DNS wire query packet (`RD=1`).
///
/// # Errors
///
/// Returns [`DnsError::InvalidDomain`] if `domain` is empty or fails RFC 1035 validation.
pub fn build_query_packet(
    id: u16,
    domain: &str,
    record_type: DnsRecordType,
) -> Result<Vec<u8>, DnsError> {
    let normalized =
        normalize_domain(domain).ok_or_else(|| DnsError::InvalidDomain(domain.to_owned()))?;

    let mut buf = Vec::with_capacity(DNS_HEADER_LEN + normalized.len() + 6);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    write_name(&mut buf, &normalized)?;
    buf.extend_from_slice(&record_type.to_wire_u16().to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());

    Ok(buf)
}

/// Synthesizes a valid RFC 1035 blocked response directly from the incoming query wire bytes.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] if `query_wire` lacks a valid header or question.
pub fn synthesize_blocked_response(
    query_wire: &[u8],
    mode: BlockMode,
) -> Result<Vec<u8>, DnsError> {
    let parsed = parse_message(query_wire)?;
    let question = parsed
        .question
        .ok_or(DnsError::MalformedPacket("query has no question section"))?;

    let rd_bit = if parsed.header.recursion_desired() {
        0x0100u16
    } else {
        0x0000u16
    };

    let (rcode, answer_rdata): (u16, Option<(u16, Vec<u8>)>) = match mode {
        BlockMode::NxDomain => (3, None),
        BlockMode::Refused => (5, None),
        BlockMode::NullIp => match question.record_type {
            DnsRecordType::A => (0, Some((1, Ipv4Addr::UNSPECIFIED.octets().to_vec()))),
            DnsRecordType::Aaaa => (0, Some((28, Ipv6Addr::UNSPECIFIED.octets().to_vec()))),
            _ => (0, None),
        },
        BlockMode::CustomIp { ipv4, ipv6 } => match question.record_type {
            DnsRecordType::A => (0, Some((1, ipv4.octets().to_vec()))),
            DnsRecordType::Aaaa => (0, Some((28, ipv6.octets().to_vec()))),
            _ => (0, None),
        },
    };

    let flags: u16 = 0x8000 | 0x0080 | rd_bit | (rcode & 0x000f); // QR=1, RA=1, RD copied, RCODE
    let ancount: u16 = u16::from(answer_rdata.is_some());

    let question_bytes = &query_wire[DNS_HEADER_LEN..question.question_end_offset];
    let mut out = Vec::with_capacity(
        DNS_HEADER_LEN
            + question_bytes.len()
            + answer_rdata.as_ref().map_or(0, |(_, d)| 12 + d.len()),
    );

    out.extend_from_slice(&parsed.header.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(question_bytes);

    if let Some((rtype, rdata)) = answer_rdata {
        // Compression pointer to question QNAME at byte offset 12 (0xC00C).
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&question.class.to_be_bytes());
        out.extend_from_slice(&BLOCKED_ANSWER_TTL_SECS.to_be_bytes());
        let rdlen = u16::try_from(rdata.len())
            .map_err(|_| DnsError::MalformedPacket("answer RDATA exceeds u16"))?;
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rdata);
    }

    Ok(out)
}

/// Rewrites the 2-byte transaction ID at the beginning of a DNS wire packet.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] if `packet` is shorter than 2 bytes.
pub fn rewrite_transaction_id(packet: &mut [u8], new_id: u16) -> Result<(), DnsError> {
    if packet.len() < 2 {
        return Err(DnsError::MalformedPacket("packet shorter than 2 bytes"));
    }
    let bytes = new_id.to_be_bytes();
    packet[0] = bytes[0];
    packet[1] = bytes[1];
    Ok(())
}

/// Encodes a domain name into wire-format length-prefixed labels terminated by `0x00`.
fn write_name(buf: &mut Vec<u8>, normalized_domain: &str) -> Result<(), DnsError> {
    for label in normalized_domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::InvalidDomain(normalized_domain.to_owned()));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    Ok(())
}

/// Decodes a potentially compressed RFC 1035 domain name starting at `start_offset`.
/// Returns `(lowercase_domain, offset_after_name_in_stream)`.
fn read_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = start_offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut decoded_wire_len = 0usize;

    loop {
        if cursor >= packet.len() {
            return Err(DnsError::MalformedPacket("unexpected end of DNS name"));
        }

        let len_byte = packet[cursor];

        // End of name marker (counts as 1 octet in RFC 1035 255-octet name budget).
        if len_byte == 0 {
            if decoded_wire_len + 1 > MAX_WIRE_NAME_LEN {
                return Err(DnsError::MalformedPacket(
                    "DNS name exceeds 255-octet RFC 1035 limit",
                ));
            }
            let final_offset = end_offset.unwrap_or(cursor + 1);
            return Ok((labels.join("."), final_offset));
        }

        // Compression pointer (top two bits = 11).
        if (len_byte & 0xc0) == 0xc0 {
            if cursor + 1 >= packet.len() {
                return Err(DnsError::MalformedPacket("truncated compression pointer"));
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(DnsError::CompressionLoop);
            }
            if end_offset.is_none() {
                end_offset = Some(cursor + 2);
            }
            let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3f, packet[cursor + 1]]));
            if ptr >= packet.len() {
                return Err(DnsError::MalformedPacket(
                    "compression pointer out of packet bounds",
                ));
            }
            cursor = ptr;
            continue;
        }

        // Reserved label types (01 or 10).
        if (len_byte & 0xc0) != 0 {
            return Err(DnsError::MalformedPacket("unsupported DNS label type bits"));
        }

        let label_len = usize::from(len_byte);
        decoded_wire_len = decoded_wire_len
            .checked_add(1 + label_len)
            .ok_or(DnsError::MalformedPacket("DNS name length overflow"))?;
        if decoded_wire_len >= MAX_WIRE_NAME_LEN {
            return Err(DnsError::MalformedPacket(
                "DNS name exceeds 255-octet RFC 1035 limit",
            ));
        }
        let label_start = cursor + 1;
        let label_end = label_start + label_len;
        if label_end > packet.len() {
            return Err(DnsError::MalformedPacket("DNS label exceeds packet bounds"));
        }

        let label_str = std::str::from_utf8(&packet[label_start..label_end])
            .map_err(|_| DnsError::MalformedPacket("non-UTF8 bytes in DNS label"))?;
        labels.push(label_str.to_ascii_lowercase());
        cursor = label_end;
    }
}

/// Decodes an uncompressed RFC 1035 / RFC 9460 domain name bounded strictly by `limit`
/// (used for `HTTPS` / `SVCB` `TargetName`, where compression pointers are forbidden).
fn read_uncompressed_name(
    packet: &[u8],
    start_offset: usize,
    limit: usize,
) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = start_offset;
    let mut decoded_wire_len = 0usize;

    loop {
        if cursor >= limit {
            return Err(DnsError::MalformedPacket(
                "unterminated uncompressed DNS name in RDATA",
            ));
        }
        let len_byte = packet[cursor];
        if len_byte == 0 {
            if decoded_wire_len + 1 > MAX_WIRE_NAME_LEN {
                return Err(DnsError::MalformedPacket(
                    "DNS name exceeds 255-octet RFC 1035 limit",
                ));
            }
            return Ok((labels.join("."), cursor + 1));
        }
        if (len_byte & 0xc0) != 0 {
            return Err(DnsError::MalformedPacket(
                "compression pointer or invalid label type in uncompressed RDATA name",
            ));
        }

        let label_len = usize::from(len_byte);
        decoded_wire_len = decoded_wire_len
            .checked_add(1 + label_len)
            .ok_or(DnsError::MalformedPacket("DNS name length overflow"))?;
        if decoded_wire_len >= MAX_WIRE_NAME_LEN {
            return Err(DnsError::MalformedPacket(
                "DNS name exceeds 255-octet RFC 1035 limit",
            ));
        }
        let label_start = cursor + 1;
        let label_end = label_start + label_len;
        if label_end > limit {
            return Err(DnsError::MalformedPacket(
                "uncompressed DNS label exceeds RDATA bounds",
            ));
        }

        let label_str = std::str::from_utf8(&packet[label_start..label_end])
            .map_err(|_| DnsError::MalformedPacket("non-UTF8 bytes in DNS label"))?;
        labels.push(label_str.to_ascii_lowercase());
        cursor = label_end;
    }
}
