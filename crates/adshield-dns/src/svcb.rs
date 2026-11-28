//! RFC 9460 SVCB (type 64) and HTTPS (type 65) SvcParam inspector and compression-safe rewriter.
//!
//! Supports two key AdGuard-equivalent capabilities:
//! - Extracting the raw `ECHConfigList` (SvcParam key `5`) so upstream TLS can use real ECH.
//! - Stripping `ech` (key `5`) and/or `"h3"` / `"h3-*"` from `alpn` (key `1`) before returning
//!   responses to local clients, rebuilding all RR names cleanly so compression pointers never break.

use crate::{
    error::DnsError,
    wire::{DNS_HEADER_LEN, read_name, read_uncompressed_name, write_name},
};

/// RFC 9460 SvcParam key for `alpn`.
pub const SVCPARAM_ALPN: u16 = 1;

/// RFC 9460 SvcParam key for `ech` (`ECHConfigList`).
pub const SVCPARAM_ECH: u16 = 5;

/// Output of inspecting/rewriting a DNS wire response containing SVCB/HTTPS records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcbRewriteOutcome {
    /// Wire-format DNS response (either original bytes if untouched or rebuilt bytes).
    pub wire: Vec<u8>,
    /// Extracted real `ECHConfigList` bytes (SvcParam key 5) before any stripping, if present.
    pub extracted_ech_config: Option<Vec<u8>>,
    /// `true` when at least one SVCB/HTTPS record was modified.
    pub modified: bool,
}

/// Inspects and optionally rewrites SVCB (64) / HTTPS (65) records inside a DNS wire response.
///
/// Even when `strip_ech` and `strip_h3_alpn` are both `false`, any `ECHConfigList` present in
/// Answer SVCB/HTTPS records is extracted so callers can populate the upstream ECH cache.
///
/// # Errors
///
/// Returns [`DnsError::MalformedPacket`] if the packet header or RR sections are malformed.
pub fn rewrite_svcb_https_response(
    packet: &[u8],
    strip_ech: bool,
    strip_h3_alpn: bool,
) -> Result<SvcbRewriteOutcome, DnsError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("packet shorter than 12 bytes"));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    // Fast path: if there are no answer/additional records, nothing to inspect.
    if ancount == 0 && arcount == 0 {
        return Ok(SvcbRewriteOutcome {
            wire: packet.to_vec(),
            extracted_ech_config: None,
            modified: false,
        });
    }

    // Parse all questions first.
    let mut offset = DNS_HEADER_LEN;
    let mut questions: Vec<(String, u16, u16)> = Vec::with_capacity(usize::from(qdcount));
    for _ in 0..qdcount {
        let (qname, next) = read_name(packet, offset)?;
        if next + 4 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated question"));
        }
        let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let qclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        questions.push((qname, qtype, qclass));
        offset = next + 4;
    }

    let total_rrs = usize::from(ancount) + usize::from(nscount) + usize::from(arcount);
    let mut decoded_rrs: Vec<DecodedRr> = Vec::with_capacity(total_rrs);
    let mut extracted_ech: Option<Vec<u8>> = None;
    let mut any_modified = false;

    for rr_idx in 0..total_rrs {
        if offset >= packet.len() {
            return Ok(SvcbRewriteOutcome {
                wire: packet.to_vec(),
                extracted_ech_config: extracted_ech,
                modified: false,
            });
        }
        let (owner, after_name) = read_name(packet, offset)?;
        if after_name + 10 > packet.len() {
            return Err(DnsError::MalformedPacket("truncated RR header"));
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            packet[after_name + 4],
            packet[after_name + 5],
            packet[after_name + 6],
            packet[after_name + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([
            packet[after_name + 8],
            packet[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsError::MalformedPacket("RR length overflow"))?;
        if rdata_end > packet.len() {
            return Err(DnsError::MalformedPacket("truncated RR RDATA"));
        }

        let is_answer_or_additional =
            rr_idx < usize::from(ancount) || rr_idx >= usize::from(ancount) + usize::from(nscount);

        let rdata = if is_answer_or_additional && (rtype == 64 || rtype == 65) {
            let rewritten =
                rewrite_svcb_rdata(packet, rdata_start, rdata_end, strip_ech, strip_h3_alpn)?;
            if extracted_ech.is_none() && rewritten.extracted_ech.is_some() {
                extracted_ech = rewritten.extracted_ech;
            }
            if rewritten.changed {
                any_modified = true;
            }
            rewritten.rdata
        } else {
            // Decompress embedded domain names in common RR types so rebuilding never breaks pointers.
            decompress_rr_rdata(packet, rtype, rdata_start, rdata_end)?
        };

        decoded_rrs.push(DecodedRr {
            owner,
            rtype,
            rclass,
            ttl,
            rdata,
        });
        offset = rdata_end;
    }

    if !any_modified {
        return Ok(SvcbRewriteOutcome {
            wire: packet.to_vec(),
            extracted_ech_config: extracted_ech,
            modified: false,
        });
    }

    // Rebuild packet cleanly without stale compression pointers.
    let mut out = Vec::with_capacity(packet.len());
    out.extend_from_slice(&packet[0..DNS_HEADER_LEN]);
    for (qname, qtype, qclass) in &questions {
        write_name(&mut out, qname)?;
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
    }
    for rr in &decoded_rrs {
        write_name(&mut out, &rr.owner)?;
        out.extend_from_slice(&rr.rtype.to_be_bytes());
        out.extend_from_slice(&rr.rclass.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        let rdlen = u16::try_from(rr.rdata.len())
            .map_err(|_| DnsError::MalformedPacket("rebuilt RDATA exceeds u16"))?;
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rr.rdata);
    }

    Ok(SvcbRewriteOutcome {
        wire: out,
        extracted_ech_config: extracted_ech,
        modified: true,
    })
}

struct DecodedRr {
    owner: String,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

struct RewrittenSvcbRdata {
    rdata: Vec<u8>,
    extracted_ech: Option<Vec<u8>>,
    changed: bool,
}

fn rewrite_svcb_rdata(
    packet: &[u8],
    rdata_start: usize,
    rdata_end: usize,
    strip_ech: bool,
    strip_h3_alpn: bool,
) -> Result<RewrittenSvcbRdata, DnsError> {
    if rdata_start + 2 >= rdata_end {
        return Err(DnsError::MalformedPacket("truncated SVCB/HTTPS RDATA"));
    }
    let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
    let (target_name, mut cursor) = read_uncompressed_name(packet, rdata_start + 2, rdata_end)?;

    // AliasMode (priority == 0) carries no SvcParams per RFC 9460 §2.4.2.
    if priority == 0 {
        return Ok(RewrittenSvcbRdata {
            rdata: packet[rdata_start..rdata_end].to_vec(),
            extracted_ech: None,
            changed: false,
        });
    }

    let mut out = Vec::with_capacity(rdata_end - rdata_start);
    out.extend_from_slice(&priority.to_be_bytes());
    write_name(&mut out, &target_name)?;

    let mut extracted_ech: Option<Vec<u8>> = None;
    let mut changed = false;

    while cursor < rdata_end {
        if cursor + 4 > rdata_end {
            return Err(DnsError::MalformedPacket("truncated SvcParam header"));
        }
        let key = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
        let val_len = usize::from(u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]));
        let val_start = cursor + 4;
        let val_end = val_start
            .checked_add(val_len)
            .ok_or(DnsError::MalformedPacket("SvcParam length overflow"))?;
        if val_end > rdata_end {
            return Err(DnsError::MalformedPacket("truncated SvcParam value"));
        }
        let val = &packet[val_start..val_end];
        cursor = val_end;

        if key == SVCPARAM_ECH {
            if extracted_ech.is_none() && !val.is_empty() {
                extracted_ech = Some(val.to_vec());
            }
            if strip_ech {
                changed = true;
                continue;
            }
        } else if key == SVCPARAM_ALPN && strip_h3_alpn {
            let (filtered, removed_any) = strip_h3_from_alpn_param(val)?;
            if removed_any {
                changed = true;
                if !filtered.is_empty() {
                    out.extend_from_slice(&key.to_be_bytes());
                    let new_len = u16::try_from(filtered.len())
                        .map_err(|_| DnsError::MalformedPacket("ALPN param exceeds u16"))?;
                    out.extend_from_slice(&new_len.to_be_bytes());
                    out.extend_from_slice(&filtered);
                }
                continue;
            }
        }

        out.extend_from_slice(&key.to_be_bytes());
        out.extend_from_slice(&(val_len as u16).to_be_bytes());
        out.extend_from_slice(val);
    }

    Ok(RewrittenSvcbRdata {
        rdata: out,
        extracted_ech,
        changed,
    })
}

/// Removes `"h3"` and draft `"h3-*"` tokens from an RFC 9460 ALPN SvcParam value.
fn strip_h3_from_alpn_param(raw: &[u8]) -> Result<(Vec<u8>, bool), DnsError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut cursor = 0usize;
    let mut removed = false;

    while cursor < raw.len() {
        let len = usize::from(raw[cursor]);
        let start = cursor + 1;
        let end = start + len;
        if len == 0 || end > raw.len() {
            return Err(DnsError::MalformedPacket("malformed ALPN SvcParam entry"));
        }
        let proto = &raw[start..end];
        if proto == b"h3" || proto.starts_with(b"h3-") {
            removed = true;
        } else {
            out.push(len as u8);
            out.extend_from_slice(proto);
        }
        cursor = end;
    }

    Ok((out, removed))
}

/// Expands compression pointers inside standard RR types whose RDATA contains compressed names.
fn decompress_rr_rdata(
    packet: &[u8],
    rtype: u16,
    rdata_start: usize,
    rdata_end: usize,
) -> Result<Vec<u8>, DnsError> {
    match rtype {
        // NS (2), CNAME (5), PTR (12)
        2 | 5 | 12 => {
            let (name, _) = read_name(packet, rdata_start)?;
            let mut buf = Vec::with_capacity(name.len() + 2);
            write_name(&mut buf, &name)?;
            Ok(buf)
        }
        // MX (15): 2-byte preference + compressed exchange name
        15 if rdata_start + 2 < rdata_end => {
            let (exchange, _) = read_name(packet, rdata_start + 2)?;
            let mut buf = Vec::with_capacity(exchange.len() + 4);
            buf.extend_from_slice(&packet[rdata_start..rdata_start + 2]);
            write_name(&mut buf, &exchange)?;
            Ok(buf)
        }
        // SOA (6): MNAME + RNAME + 20-byte timers
        6 => {
            let (mname, after_m) = read_name(packet, rdata_start)?;
            let (rname, after_r) = read_name(packet, after_m)?;
            if after_r + 20 > rdata_end {
                return Ok(packet[rdata_start..rdata_end].to_vec());
            }
            let mut buf = Vec::with_capacity(mname.len() + rname.len() + 24);
            write_name(&mut buf, &mname)?;
            write_name(&mut buf, &rname)?;
            buf.extend_from_slice(&packet[after_r..after_r + 20]);
            Ok(buf)
        }
        _ => Ok(packet[rdata_start..rdata_end].to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use adshield_filter::DnsRecordType;

    use super::*;
    use crate::wire::{build_query_packet, parse_message};

    fn build_sample_https_response(ech_bytes: &[u8]) -> Vec<u8> {
        let q = build_query_packet(0x4321, "crypto.example.test", DnsRecordType::Https).unwrap();
        let mut resp = q;
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ANCOUNT = 1

        // Build HTTPS RDATA: priority=1, target=".", alpn=[h3, h2, http/1.1], ech=<ech_bytes>
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0); // root target "."

        // SvcParam key=1 (alpn)
        let alpn_val: &[u8] = b"\x02h3\x02h2\x08http/1.1";
        rdata.extend_from_slice(&SVCPARAM_ALPN.to_be_bytes());
        rdata.extend_from_slice(&(alpn_val.len() as u16).to_be_bytes());
        rdata.extend_from_slice(alpn_val);

        // SvcParam key=5 (ech)
        rdata.extend_from_slice(&SVCPARAM_ECH.to_be_bytes());
        rdata.extend_from_slice(&(ech_bytes.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech_bytes);

        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&65u16.to_be_bytes()); // HTTPS
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&300u32.to_be_bytes());
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        resp
    }

    #[test]
    fn extracts_ech_and_strips_ech_and_h3_alpn_cleanly() {
        let fake_ech = b"\x00\x20FAKE_ECH_CONFIG_LIST_PAYLOAD";
        let resp = build_sample_https_response(fake_ech);

        // Extract without stripping
        let inspected = rewrite_svcb_https_response(&resp, false, false).expect("inspect");
        assert!(!inspected.modified);
        assert_eq!(
            inspected.extracted_ech_config.as_deref(),
            Some(fake_ech.as_slice())
        );

        // Strip both ECH and H3 ALPN
        let stripped = rewrite_svcb_https_response(&resp, true, true).expect("strip");
        assert!(stripped.modified);
        assert_eq!(
            stripped.extracted_ech_config.as_deref(),
            Some(fake_ech.as_slice())
        );

        // Re-parsing stripped wire packet must succeed and show zero ECH and no h3 token
        let parsed = parse_message(&stripped.wire).expect("valid rebuilt DNS packet");
        assert_eq!(parsed.header.ancount, 1);
        let after = rewrite_svcb_https_response(&stripped.wire, false, false).expect("re-inspect");
        assert!(after.extracted_ech_config.is_none());
        assert!(stripped.wire.windows(2).any(|w| w == b"h2"));
        assert!(!stripped.wire.windows(3).any(|w| w == b"\x02h3"));
    }
}
