//! RFC 1035 DNS wire-format parser, query builder, CNAME/SOA extractor,
//! blocked-response & `$dnsrewrite` synthesizer, and EDNS0 `DO` helper.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use adshield_filter::{DnsRecordType, normalize_domain};
use adshield_proto::DnsBlockModeConfig;
use serde::{Deserialize, Serialize};

use crate::error::DnsError;

/// Size of a DNS header in bytes per RFC 1035 Section 4.1.1.
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum label compression pointer hops allowed before aborting to prevent infinite loops.
const MAX_COMPRESSION_JUMPS: usize = 64;

/// Maximum wire-format domain name length in octets per RFC 1035 Section 2.3.4.
const MAX_WIRE_NAME_LEN: usize = 255;

/// Default TTL (seconds) stamped onto synthesized blocked DNS answers when callers omit an override.
pub const DEFAULT_BLOCKED_ANSWER_TTL_SECS: u32 = 60;

/// Maximum SOA minimum TTL stamped onto synthesized `NXDOMAIN` Authority records per RFC 2308.
pub const DEFAULT_NXDOMAIN_SOA_TTL_SECS: u32 = 900;

/// DNS class IN (Internet).
const CLASS_IN: u16 = 1;

/// Response synthesis policy for blocked domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BlockMode {
    /// Respond with `0.0.0.0` (A), `::` (AAAA), or empty NOERROR for HTTPS/other (default).
    #[default]
    NullIp,
    /// Respond with `NXDOMAIN` (RCODE 3) plus an RFC 2308 Authority SOA record.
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

impl From<&DnsBlockModeConfig> for BlockMode {
    fn from(cfg: &DnsBlockModeConfig) -> Self {
        match cfg {
            DnsBlockModeConfig::NullIp => Self::NullIp,
            DnsBlockModeConfig::NxDomain => Self::NxDomain,
            DnsBlockModeConfig::Refused => Self::Refused,
            DnsBlockModeConfig::CustomIp { ipv4, ipv6 } => Self::CustomIp {
                ipv4: ipv4.trim().parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
                ipv6: ipv6.trim().parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
            },
        }
    }
}

impl From<DnsBlockModeConfig> for BlockMode {
    fn from(cfg: DnsBlockModeConfig) -> Self {
        Self::from(&cfg)
    }
}

impl From<BlockMode> for DnsBlockModeConfig {
    fn from(mode: BlockMode) -> Self {
        match mode {
            BlockMode::NullIp => Self::NullIp,
            BlockMode::NxDomain => Self::NxDomain,
            BlockMode::Refused => Self::Refused,
            BlockMode::CustomIp { ipv4, ipv6 } => Self::CustomIp {
                ipv4: ipv4.to_string(),
                ipv6: ipv6.to_string(),
            },
        }
    }
}

/// Synthesis action for `$dnsrewrite` rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRewriteAction {
    /// Return a specific DNS RCODE (e.g., `0` = NOERROR empty NODATA, `3` = NXDOMAIN + SOA, `5` = REFUSED).
    Rcode(u8),
    /// Return a rewritten IP address (`A` for IPv4, `AAAA` for IPv6; empty NOERROR for mismatched QTYPE).
    Ip(IpAddr),
    /// Return a synthesized CNAME record pointing to `target`.
    Cname(String),
    /// Return a synthesized TXT record containing `text`.
    Txt(String),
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
    /// All CNAME / HTTPS / SVCB target domains extracted from the answer section (for CNAME uncloaking).
    pub cname_targets: Vec<String>,
    /// All `A` (IPv4) and `AAAA` (IPv6) IP addresses extracted from class-`IN` answer records.
    pub answer_ips: Vec<IpAddr>,
    /// Minimum TTL across answer resource records, if any exist.
    pub min_ttl: Option<u32>,
    /// RFC 2308 negative-caching TTL extracted from an Authority SOA record (`min(rr_ttl, soa_minimum)`).
    pub negative_ttl: Option<u32>,
}

/// Parses a DNS wire-format message (query or response), including safe decompression
/// of the first question, answer `A`/`AAAA` IP addresses, CNAME/SVCB targets,
/// minimum answer TTL, and Authority SOA negative TTL.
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
    let mut answer_ips = Vec::new();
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
            if header.is_truncated() {
                break;
            }
            return Err(DnsError::MalformedPacket("truncated answer RR header"));
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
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
            if header.is_truncated() {
                break;
            }
            return Err(DnsError::MalformedPacket("truncated answer RDATA"));
        }

        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));

        match DnsRecordType::from_wire_u16(rtype) {
            DnsRecordType::A if rclass == CLASS_IN => {
                if rdlength != 4 {
                    return Err(DnsError::MalformedPacket("invalid A record RDATA length"));
                }
                let octets: [u8; 4] = packet[rdata_start..rdata_end]
                    .try_into()
                    .map_err(|_| DnsError::MalformedPacket("invalid A record RDATA length"))?;
                answer_ips.push(IpAddr::V4(Ipv4Addr::from(octets)));
            }
            DnsRecordType::Aaaa if rclass == CLASS_IN => {
                if rdlength != 16 {
                    return Err(DnsError::MalformedPacket(
                        "invalid AAAA record RDATA length",
                    ));
                }
                let octets: [u8; 16] = packet[rdata_start..rdata_end]
                    .try_into()
                    .map_err(|_| DnsError::MalformedPacket("invalid AAAA record RDATA length"))?;
                answer_ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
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
            // or cross-domain ServiceMode) act like CNAME aliases for modern DNS clients.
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

    // Parse Authority section for RFC 2308 SOA negative-caching TTL (best-effort on truncated packets).
    let mut negative_ttl: Option<u32> = None;
    for _ in 0..header.nscount {
        if offset >= packet.len() {
            break;
        }
        let Ok((_, after_name)) = read_name(packet, offset) else {
            break;
        };
        if after_name + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rr_ttl = u32::from_be_bytes([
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
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            break;
        };
        if rdata_end > packet.len() {
            break;
        }
        if rtype == 6 {
            // SOA RDATA: MNAME (name) + RNAME (name) + 5x u32 (serial, refresh, retry, expire, minimum)
            if let Ok((_, after_mname)) = read_name(packet, rdata_start)
                && let Ok((_, after_rname)) = read_name(packet, after_mname)
                && after_rname + 20 <= rdata_end
            {
                let soa_min = u32::from_be_bytes([
                    packet[after_rname + 16],
                    packet[after_rname + 17],
                    packet[after_rname + 18],
                    packet[after_rname + 19],
                ]);
                let eff = rr_ttl.min(soa_min);
                negative_ttl = Some(negative_ttl.map_or(eff, |cur| cur.min(eff)));
            }
        }
        offset = rdata_end;
    }

    Ok(ParsedDnsMessage {
        header,
        question: first_question,
        cname_targets,
        answer_ips,
        min_ttl,
        negative_ttl,
    })
}

/// Extracts unique `A` (IPv4) and `AAAA` (IPv6) answer IP addresses from a DNS wire response.
///
/// Returns an empty `Vec` when the message is not a DNS response (`QR = 0`), carries a
/// non-zero `RCODE` (such as `NXDOMAIN`, `SERVFAIL`, or `REFUSED`), or contains no
/// class-`IN` `A`/`AAAA` records in the answer section.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] or [`DnsError::CompressionLoop`] on invalid wire bytes.
pub fn extract_answer_ips(packet: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
    let parsed = parse_message(packet)?;
    if !parsed.header.is_response() || parsed.header.rcode() != 0 {
        return Ok(Vec::new());
    }
    let mut unique = Vec::with_capacity(parsed.answer_ips.len());
    for ip in parsed.answer_ips {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    Ok(unique)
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

/// Synthesizes a valid RFC 1035 blocked response directly from the incoming query wire bytes
/// using [`DEFAULT_BLOCKED_ANSWER_TTL_SECS`].
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] if `query_wire` lacks a valid header or question.
pub fn synthesize_blocked_response(
    query_wire: &[u8],
    mode: BlockMode,
) -> Result<Vec<u8>, DnsError> {
    synthesize_blocked_response_with_ttl(query_wire, mode, DEFAULT_BLOCKED_ANSWER_TTL_SECS)
}

/// Synthesizes a valid RFC 1035 blocked response with an explicit `ttl_secs`.
///
/// For [`BlockMode::NxDomain`], appends an RFC 2308 negative-caching SOA record in the
/// Authority section (`NSCOUNT = 1`) so stub resolvers cache the negative answer cleanly.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] if `query_wire` lacks a valid header or question.
pub fn synthesize_blocked_response_with_ttl(
    query_wire: &[u8],
    mode: BlockMode,
    ttl_secs: u32,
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

    let (rcode, answer_rdata, include_soa): (u16, Option<(u16, Vec<u8>)>, bool) = match mode {
        BlockMode::NxDomain => (3, None, true),
        BlockMode::Refused => (5, None, false),
        BlockMode::NullIp => match question.record_type {
            DnsRecordType::A => (0, Some((1, Ipv4Addr::UNSPECIFIED.octets().to_vec())), false),
            DnsRecordType::Aaaa => (
                0,
                Some((28, Ipv6Addr::UNSPECIFIED.octets().to_vec())),
                false,
            ),
            _ => (0, None, false),
        },
        BlockMode::CustomIp { ipv4, ipv6 } => match question.record_type {
            DnsRecordType::A => (0, Some((1, ipv4.octets().to_vec())), false),
            DnsRecordType::Aaaa => (0, Some((28, ipv6.octets().to_vec())), false),
            _ => (0, None, false),
        },
    };

    let flags: u16 = 0x8000 | 0x0080 | rd_bit | (rcode & 0x000f); // QR=1, RA=1, RD copied, RCODE
    let ancount: u16 = u16::from(answer_rdata.is_some());
    let nscount: u16 = u16::from(include_soa);

    let question_bytes = &query_wire[DNS_HEADER_LEN..question.question_end_offset];
    let mut out = Vec::with_capacity(
        DNS_HEADER_LEN
            + question_bytes.len()
            + answer_rdata.as_ref().map_or(0, |(_, d)| 12 + d.len())
            + if include_soa { 96 } else { 0 },
    );

    out.extend_from_slice(&parsed.header.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(question_bytes);

    if let Some((rtype, rdata)) = answer_rdata {
        // Compression pointer to question QNAME at byte offset 12 (0xC00C).
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&question.class.to_be_bytes());
        out.extend_from_slice(&ttl_secs.to_be_bytes());
        let rdlen = u16::try_from(rdata.len())
            .map_err(|_| DnsError::MalformedPacket("answer RDATA exceeds u16"))?;
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rdata);
    }

    if include_soa {
        let soa_ttl = ttl_secs.clamp(60, DEFAULT_NXDOMAIN_SOA_TTL_SECS);
        append_negative_soa(&mut out, question.class, soa_ttl)?;
    }

    Ok(out)
}

/// Synthesizes a DNS wire response for a `$dnsrewrite` rule action.
///
/// # Errors
///
/// Returns [`DnsError`] if the incoming query is malformed or a CNAME target is invalid.
pub fn synthesize_dnsrewrite_response(
    query_wire: &[u8],
    action: &DnsRewriteAction,
    ttl_secs: u32,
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

    let (rcode, answer_rdata, include_soa): (u16, Option<(u16, Vec<u8>)>, bool) = match action {
        DnsRewriteAction::Rcode(rc) => (u16::from(*rc & 0x0f), None, (*rc & 0x0f) == 3),
        DnsRewriteAction::Ip(IpAddr::V4(v4)) => {
            if question.record_type == DnsRecordType::A {
                (0, Some((1, v4.octets().to_vec())), false)
            } else {
                (0, None, false)
            }
        }
        DnsRewriteAction::Ip(IpAddr::V6(v6)) => {
            if question.record_type == DnsRecordType::Aaaa {
                (0, Some((28, v6.octets().to_vec())), false)
            } else {
                (0, None, false)
            }
        }
        DnsRewriteAction::Cname(target) => {
            let norm =
                normalize_domain(target).ok_or_else(|| DnsError::InvalidDomain(target.clone()))?;
            let mut rdata = Vec::with_capacity(norm.len() + 2);
            write_name(&mut rdata, &norm)?;
            (0, Some((5, rdata)), false)
        }
        DnsRewriteAction::Txt(text) => {
            let bytes = text.as_bytes();
            let mut rdata = Vec::with_capacity(bytes.len() + bytes.len() / 255 + 1);
            if bytes.is_empty() {
                rdata.push(0);
            } else {
                for chunk in bytes.chunks(255) {
                    rdata.push(chunk.len() as u8);
                    rdata.extend_from_slice(chunk);
                }
            }
            if question.record_type == DnsRecordType::Txt
                || question.record_type == DnsRecordType::Any
            {
                (0, Some((16, rdata)), false)
            } else {
                (0, None, false)
            }
        }
    };

    let flags: u16 = 0x8000 | 0x0080 | rd_bit | (rcode & 0x000f);
    let ancount = u16::from(answer_rdata.is_some());
    let nscount = u16::from(include_soa);
    let question_bytes = &query_wire[DNS_HEADER_LEN..question.question_end_offset];
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len() + 96);

    out.extend_from_slice(&parsed.header.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question_bytes);

    if let Some((rtype, rdata)) = answer_rdata {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&question.class.to_be_bytes());
        out.extend_from_slice(&ttl_secs.to_be_bytes());
        let rdlen = u16::try_from(rdata.len())
            .map_err(|_| DnsError::MalformedPacket("answer RDATA exceeds u16"))?;
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rdata);
    }

    if include_soa {
        let soa_ttl = ttl_secs.clamp(60, DEFAULT_NXDOMAIN_SOA_TTL_SECS);
        append_negative_soa(&mut out, question.class, soa_ttl)?;
    }

    Ok(out)
}

/// Ensures an outgoing DNS query carries an EDNS0 OPT record with the DNSSEC OK (`DO`) bit set.
///
/// If the query already has an OPT record (`ARCOUNT > 0` with type 41), sets the `DO` bit (`0x8000`)
/// in place; otherwise appends a minimal 11-byte OPT record with UDP payload size 1232 and `DO=1`.
#[must_use]
pub fn ensure_edns0_do_bit(query_wire: &[u8]) -> Vec<u8> {
    let mut out = query_wire.to_vec();
    if out.len() < DNS_HEADER_LEN {
        return out;
    }
    let qdcount = u16::from_be_bytes([out[4], out[5]]);
    let ancount = u16::from_be_bytes([out[6], out[7]]);
    let nscount = u16::from_be_bytes([out[8], out[9]]);
    let arcount = u16::from_be_bytes([out[10], out[11]]);

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Ok((_, next)) = read_name(&out, offset) else {
            return out;
        };
        if next + 4 > out.len() {
            return out;
        }
        offset = next + 4;
    }
    for _ in 0..(usize::from(ancount) + usize::from(nscount)) {
        let Ok((_, after_name)) = read_name(&out, offset) else {
            return out;
        };
        if after_name + 10 > out.len() {
            return out;
        }
        let rdlen = usize::from(u16::from_be_bytes([
            out[after_name + 8],
            out[after_name + 9],
        ]));
        if after_name + 10 + rdlen > out.len() {
            return out;
        }
        offset = after_name + 10 + rdlen;
    }
    for _ in 0..arcount {
        let Ok((_, after_name)) = read_name(&out, offset) else {
            return out;
        };
        if after_name + 10 > out.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([out[after_name], out[after_name + 1]]);
        if rtype == 41 {
            // EDNS0 flags live in TTL bytes [after_name + 6..after_name + 8]; DO bit = 0x8000.
            out[after_name + 6] |= 0x80;
            return out;
        }
        let rdlen = usize::from(u16::from_be_bytes([
            out[after_name + 8],
            out[after_name + 9],
        ]));
        if after_name + 10 + rdlen > out.len() {
            return out;
        }
        offset = after_name + 10 + rdlen;
    }

    // No OPT record present: append a standard 11-byte OPT RR with UDP size 1232 and DO=1.
    let new_arcount = arcount.saturating_add(1);
    out[10..12].copy_from_slice(&new_arcount.to_be_bytes());
    out.push(0); // Root owner name
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // ext RCODE=0, ver=0, DO=1
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    out
}

/// Appends a minimal RFC 2308 negative-caching SOA record to the Authority section.
fn append_negative_soa(out: &mut Vec<u8>, class: u16, soa_ttl: u32) -> Result<(), DnsError> {
    let mut rdata = Vec::with_capacity(64);
    write_name(&mut rdata, "ns.adshield.internal")?;
    write_name(&mut rdata, "hostmaster.adshield.internal")?;
    rdata.extend_from_slice(&1u32.to_be_bytes()); // SERIAL
    rdata.extend_from_slice(&7200u32.to_be_bytes()); // REFRESH
    rdata.extend_from_slice(&900u32.to_be_bytes()); // RETRY
    rdata.extend_from_slice(&1_209_600u32.to_be_bytes()); // EXPIRE
    rdata.extend_from_slice(&soa_ttl.to_be_bytes()); // MINIMUM

    // Owner name points to QNAME (0xC00C) so negative caching binds cleanly to the queried name.
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&6u16.to_be_bytes()); // TYPE = SOA
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&soa_ttl.to_be_bytes());
    let rdlen = u16::try_from(rdata.len())
        .map_err(|_| DnsError::MalformedPacket("SOA RDATA exceeds u16"))?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rdata);
    Ok(())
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
pub(crate) fn write_name(buf: &mut Vec<u8>, normalized_domain: &str) -> Result<(), DnsError> {
    if normalized_domain.is_empty() {
        buf.push(0);
        return Ok(());
    }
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
pub(crate) fn read_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), DnsError> {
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
pub(crate) fn read_uncompressed_name(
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
