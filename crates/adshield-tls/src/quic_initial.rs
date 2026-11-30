//! Bounded RFC 9001 / RFC 9369 QUIC Initial pre-reassembler with gQUIC blocking and
//! post-quantum (`X25519MLKEM768`) multi-datagram `CRYPTO` frame reassembly.
//!
//! Modern browsers with post-quantum key exchange routinely emit ClientHello payloads > 1,500 B
//! split across 2+ QUIC Initial datagrams. This module buffers at most **8 datagrams / 16 KiB /
//! 3s TTL** per DCID, removes QUIC Initial header protection, decrypts AEAD payloads, reassembles
//! fragmented `CRYPTO` frames, and extracts SNI + ALPN before deciding whether to passthrough
//! raw UDP or replay buffered datagrams into a local `quinn` endpoint.

use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

use ring::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, KeyType, Okm, Prk, Salt},
};

use crate::{TlsError, acceptor::parse_raw_client_hello_handshake};

/// Hard per-DCID buffered datagram cap (prevents memory exhaustion under spoofed Initial floods).
pub const MAX_QUIC_INITIAL_DATAGRAMS: usize = 8;

/// Hard per-DCID buffered byte cap (16 KiB).
pub const MAX_QUIC_INITIAL_BYTES: usize = 16 * 1024;

/// Hard per-DCID reassembly lifetime (3 seconds).
pub const QUIC_INITIAL_TTL: Duration = Duration::from_secs(3);

/// Hard total tracked DCID cap across the entire pre-reassembler.
const MAX_TRACKED_DCIDS: usize = 512;

/// QUIC v1 (RFC 9000) version number.
pub const QUIC_V1: u32 = 0x0000_0001;
/// QUIC v2 (RFC 9369) version number.
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// RFC 9001 §5.2 initial salt for QUIC v1.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.1 initial salt for QUIC v2.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Detects legacy Google QUIC (`gQUIC`) packets (`len >= 13`, byte 0 is `0x09`/`0x0D`,
/// bytes `9..13` match `Q0[2-9][0-9]`), matching AdGuard's forced fallback rule.
#[must_use]
pub fn is_gquic_packet(datagram: &[u8]) -> bool {
    if datagram.len() < 13 {
        return false;
    }
    if datagram[0] != 0x09 && datagram[0] != 0x0D {
        return false;
    }
    let ver = &datagram[9..13];
    ver[0] == b'Q' && ver[1] == b'0' && (b'2'..=b'9').contains(&ver[2]) && ver[3].is_ascii_digit()
}

/// Outcome of feeding one UDP datagram into [`QuicInitialReassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicReassemblyOutcome {
    /// Legacy gQUIC packet detected — caller should drop/reject to force IQUIC or TCP fallback.
    GquicBlocked,
    /// Not a QUIC v1/v2 Initial packet (or overflowed bounds) — passthrough directly.
    PassThrough,
    /// Valid Initial fragment buffered; waiting for remaining PQ ClientHello fragments.
    NeedMore,
    /// Complete TLS ClientHello assembled across `buffered_datagrams`.
    Complete {
        dcid: Vec<u8>,
        sni: Option<String>,
        alpns: Vec<String>,
        buffered_datagrams: Vec<Vec<u8>>,
    },
}

#[derive(Debug)]
struct PendingDcidState {
    created_at: Instant,
    buffered_datagrams: Vec<Vec<u8>>,
    buffered_bytes: usize,
    crypto_chunks: BTreeMap<usize, Vec<u8>>,
}

/// Bounded per-DCID QUIC Initial `CRYPTO` frame reassembler.
#[derive(Debug, Default)]
pub struct QuicInitialReassembler {
    pending: HashMap<Vec<u8>, PendingDcidState>,
}

impl QuicInitialReassembler {
    /// Creates an empty [`QuicInitialReassembler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evicts expired DCID reassembly buffers (> 3s TTL).
    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.pending
            .retain(|_, st| now.saturating_duration_since(st.created_at) < QUIC_INITIAL_TTL);
    }

    /// Feeds an incoming client UDP datagram and returns the reassembly decision.
    pub fn ingest(&mut self, datagram: &[u8]) -> QuicReassemblyOutcome {
        if is_gquic_packet(datagram) {
            return QuicReassemblyOutcome::GquicBlocked;
        }
        self.prune_expired();

        let Ok(decrypted) = decrypt_initial_crypto_frames(datagram) else {
            return QuicReassemblyOutcome::PassThrough;
        };
        let dcid = decrypted.dcid;
        let frames = decrypted.crypto_frames;

        if !self.pending.contains_key(&dcid) && self.pending.len() >= MAX_TRACKED_DCIDS {
            return QuicReassemblyOutcome::PassThrough;
        }

        let state = self
            .pending
            .entry(dcid.clone())
            .or_insert_with(|| PendingDcidState {
                created_at: Instant::now(),
                buffered_datagrams: Vec::new(),
                buffered_bytes: 0,
                crypto_chunks: BTreeMap::new(),
            });

        if state.buffered_datagrams.len() >= MAX_QUIC_INITIAL_DATAGRAMS
            || state.buffered_bytes.saturating_add(datagram.len()) > MAX_QUIC_INITIAL_BYTES
        {
            self.pending.remove(&dcid);
            return QuicReassemblyOutcome::PassThrough;
        }

        state.buffered_datagrams.push(datagram.to_vec());
        state.buffered_bytes += datagram.len();
        for (off, data) in frames {
            state.crypto_chunks.insert(off, data);
        }

        let assembled = assemble_contiguous_crypto(&state.crypto_chunks);
        if assembled.len() >= 4 && assembled[0] == 0x01 {
            let expected_len = 4
                + (((usize::from(assembled[1])) << 16)
                    | ((usize::from(assembled[2])) << 8)
                    | usize::from(assembled[3]));
            if assembled.len() >= expected_len {
                let finished = self.pending.remove(&dcid);
                let buffered_datagrams = finished.map_or_else(Vec::new, |s| s.buffered_datagrams);
                if let Some(preview) =
                    parse_raw_client_hello_handshake(&assembled[..expected_len], 0)
                {
                    return QuicReassemblyOutcome::Complete {
                        dcid,
                        sni: preview.sni,
                        alpns: preview.alpns,
                        buffered_datagrams,
                    };
                }
                return QuicReassemblyOutcome::PassThrough;
            }
        }

        QuicReassemblyOutcome::NeedMore
    }
}

fn assemble_contiguous_crypto(chunks: &BTreeMap<usize, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for (&offset, data) in chunks {
        if offset > out.len() {
            break;
        }
        let end = offset + data.len();
        if end > out.len() {
            let overlap = out.len() - offset;
            out.extend_from_slice(&data[overlap..]);
        }
    }
    out
}

/// Decrypted Destination Connection ID and extracted `(offset, payload)` `CRYPTO` frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedQuicInitial {
    pub dcid: Vec<u8>,
    pub crypto_frames: Vec<(usize, Vec<u8>)>,
}

/// Decrypts a QUIC v1/v2 Initial packet (removing RFC 9001 header protection) and returns
/// the DCID and extracted `(crypto_offset, crypto_bytes)` `CRYPTO` frames.
///
/// # Errors
///
/// Returns [`TlsError::Quic`] if the packet is not a valid Initial packet or fails AEAD verification.
pub fn decrypt_initial_crypto_frames(packet: &[u8]) -> Result<DecryptedQuicInitial, TlsError> {
    if packet.len() < 24 {
        return Err(TlsError::Quic("packet too short for QUIC Initial".into()));
    }
    let first_byte = packet[0];
    // Long header form bit (0x80) and fixed bit (0x40) must be set.
    if (first_byte & 0xC0) != 0xC0 {
        return Err(TlsError::Quic("not a QUIC long header".into()));
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let long_type = (first_byte & 0x30) >> 4;
    let is_initial = match version {
        QUIC_V1 => long_type == 0x00,
        QUIC_V2 => long_type == 0x01,
        _ => {
            return Err(TlsError::Quic(format!(
                "unsupported QUIC version 0x{version:08x}"
            )));
        }
    };
    if !is_initial {
        return Err(TlsError::Quic("not a QUIC Initial packet".into()));
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(
        *packet
            .get(pos)
            .ok_or_else(|| TlsError::Quic("truncated dcid len".into()))?,
    );
    pos += 1;
    let dcid = packet
        .get(pos..pos + dcid_len)
        .ok_or_else(|| TlsError::Quic("truncated dcid".into()))?
        .to_vec();
    pos += dcid_len;

    let scid_len = usize::from(
        *packet
            .get(pos)
            .ok_or_else(|| TlsError::Quic("truncated scid len".into()))?,
    );
    pos += 1 + scid_len;
    if pos >= packet.len() {
        return Err(TlsError::Quic("truncated scid".into()));
    }

    // Token length (varint) + token
    let (token_len, used) = decode_quic_varint(&packet[pos..])?;
    pos += used
        + usize::try_from(token_len).map_err(|_| TlsError::Quic("token len overflow".into()))?;
    if pos >= packet.len() {
        return Err(TlsError::Quic("truncated token".into()));
    }

    // Payload length (varint, includes packet number + ciphertext + 16B tag)
    let (payload_len_u64, used) = decode_quic_varint(&packet[pos..])?;
    pos += used;
    let pn_offset = pos;
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| TlsError::Quic("payload len overflow".into()))?;
    let packet_end = pn_offset
        .checked_add(payload_len)
        .ok_or_else(|| TlsError::Quic("packet length overflow".into()))?;
    if packet_end > packet.len() || payload_len < 20 {
        return Err(TlsError::Quic("truncated QUIC Initial payload".into()));
    }

    let keys = derive_client_initial_keys(&dcid, version)?;

    // Sample starts 4 bytes after pn_offset (RFC 9001 §5.4.2).
    let sample_start = pn_offset + 4;
    let sample: [u8; 16] = packet
        .get(sample_start..sample_start + 16)
        .ok_or_else(|| TlsError::Quic("truncated HP sample".into()))?
        .try_into()
        .map_err(|_| TlsError::Quic("bad sample".into()))?;
    let mask = aes128_encrypt_block(&keys.hp, &sample);

    let unmasked_first = packet[0] ^ (mask[0] & 0x0F);
    let pn_len = usize::from((unmasked_first & 0x03) + 1);

    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = header[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let mut nonce_bytes = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let mut ciphertext = packet[pn_offset + pn_len..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &keys.key)
        .map_err(|_| TlsError::Quic("AES-128-GCM key setup failed".into()))?;
    let key = LessSafeKey::new(unbound);
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header),
            &mut ciphertext,
        )
        .map_err(|_| TlsError::Quic("QUIC Initial AEAD decrypt failed".into()))?;

    let crypto_frames = extract_crypto_frames(plaintext)?;
    Ok(DecryptedQuicInitial {
        dcid,
        crypto_frames,
    })
}

struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn derive_client_initial_keys(dcid: &[u8], version: u32) -> Result<InitialKeys, TlsError> {
    let (salt_bytes, key_label, iv_label, hp_label) = if version == QUIC_V2 {
        (
            &QUIC_V2_INITIAL_SALT[..],
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        )
    } else {
        (
            &QUIC_V1_INITIAL_SALT[..],
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        )
    };

    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let initial_secret = salt.extract(dcid);
    let client_secret_bytes: [u8; 32] = hkdf_expand_label(&initial_secret, b"client in")?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret_bytes);

    let key: [u8; 16] = hkdf_expand_label(&client_prk, key_label)?;
    let iv: [u8; 12] = hkdf_expand_label(&client_prk, iv_label)?;
    let hp: [u8; 16] = hkdf_expand_label(&client_prk, hp_label)?;
    Ok(InitialKeys { key, iv, hp })
}

struct FixedLen(usize);

impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label<const N: usize>(prk: &Prk, label: &[u8]) -> Result<[u8; N], TlsError> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context

    let info_slices = [info.as_slice()];
    let okm: Okm<'_, FixedLen> = prk
        .expand(&info_slices, FixedLen(N))
        .map_err(|_| TlsError::Quic("HKDF expand failed".into()))?;
    let mut out = [0u8; N];
    okm.fill(&mut out)
        .map_err(|_| TlsError::Quic("HKDF fill failed".into()))?;
    Ok(out)
}

fn extract_crypto_frames(plaintext: &[u8]) -> Result<Vec<(usize, Vec<u8>)>, TlsError> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let ftype = plaintext[pos];
        pos += 1;
        match ftype {
            0x00 | 0x01 => {} // PADDING or PING
            0x06 => {
                // CRYPTO frame: offset(varint) | length(varint) | data
                let (off_u64, u1) = decode_quic_varint(&plaintext[pos..])?;
                pos += u1;
                let (len_u64, u2) = decode_quic_varint(&plaintext[pos..])?;
                pos += u2;
                let off =
                    usize::try_from(off_u64).map_err(|_| TlsError::Quic("crypto off".into()))?;
                let len =
                    usize::try_from(len_u64).map_err(|_| TlsError::Quic("crypto len".into()))?;
                let data = plaintext
                    .get(pos..pos + len)
                    .ok_or_else(|| TlsError::Quic("truncated CRYPTO frame".into()))?;
                frames.push((off, data.to_vec()));
                pos += len;
            }
            0x02 | 0x03 => {
                // ACK frame: skip largest_acked, ack_delay, ack_range_count, first_ack_range, ranges
                let (_, u1) = decode_quic_varint(&plaintext[pos..])?;
                pos += u1;
                let (_, u2) = decode_quic_varint(&plaintext[pos..])?;
                pos += u2;
                let (range_count, u3) = decode_quic_varint(&plaintext[pos..])?;
                pos += u3;
                let (_, u4) = decode_quic_varint(&plaintext[pos..])?;
                pos += u4;
                for _ in 0..range_count {
                    let (_, ug) = decode_quic_varint(&plaintext[pos..])?;
                    pos += ug;
                    let (_, ul) = decode_quic_varint(&plaintext[pos..])?;
                    pos += ul;
                }
                if ftype == 0x03 {
                    for _ in 0..3 {
                        let (_, ue) = decode_quic_varint(&plaintext[pos..])?;
                        pos += ue;
                    }
                }
            }
            _ => break,
        }
    }
    Ok(frames)
}

fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), TlsError> {
    let first = *buf
        .first()
        .ok_or_else(|| TlsError::Quic("truncated varint".into()))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(TlsError::Quic("truncated varint body".into()));
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

/// Minimal FIPS-197 AES-128 single-block encryptor (16-byte block) used exclusively for
/// RFC 9001 §5.4.3 QUIC Initial header protection mask generation.
pub(crate) fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 0..10 {
        let prev = rk[r];
        let mut next = [0u8; 16];
        next[0] = prev[0] ^ SBOX[usize::from(prev[13])] ^ RCON[r];
        next[1] = prev[1] ^ SBOX[usize::from(prev[14])];
        next[2] = prev[2] ^ SBOX[usize::from(prev[15])];
        next[3] = prev[3] ^ SBOX[usize::from(prev[12])];
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[r + 1] = next;
    }

    let xtime = |x: u8| -> u8 { (x << 1) ^ (((x >> 7) & 1) * 0x1b) };

    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = SBOX[usize::from(*b)];
        }
        // ShiftRows (column-major state)
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];

        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= tmp ^ xtime(a0 ^ a1);
                s[i + 1] ^= tmp ^ xtime(a1 ^ a2);
                s[i + 2] ^= tmp ^ xtime(a2 ^ a3);
                s[i + 3] ^= tmp ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a synthetic QUIC v1 Initial packet carrying `crypto_offset` + `crypto_data`
    /// to test multi-datagram PQ ClientHello reassembly cleanly offline.
    fn build_synthetic_initial_packet(
        dcid: &[u8],
        pn: u32,
        crypto_offset: usize,
        crypto_data: &[u8],
    ) -> Vec<u8> {
        let keys = derive_client_initial_keys(dcid, QUIC_V1).unwrap();
        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO frame
        encode_varint(&mut plaintext, crypto_offset as u64);
        encode_varint(&mut plaintext, crypto_data.len() as u64);
        plaintext.extend_from_slice(crypto_data);
        while plaintext.len() < 32 {
            plaintext.push(0x00); // PADDING so sample >= 16 bytes
        }

        let pn_bytes = pn.to_be_bytes();
        let payload_len = 4 + plaintext.len() + 16;

        let mut hdr = Vec::new();
        hdr.push(0xC3); // Long header, fixed=1, type=Initial(00), pn_len=4(0x03)
        hdr.extend_from_slice(&QUIC_V1.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0); // scid len 0
        hdr.push(0); // token len 0
        encode_varint(&mut hdr, payload_len as u64);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let mut nonce = keys.iv;
        let pn64 = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn64[i];
        }
        let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).unwrap();
        let key = LessSafeKey::new(unbound);
        let mut ct = plaintext;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&hdr),
            &mut ct,
        )
        .unwrap();

        let sample: [u8; 16] = ct[0..16].try_into().unwrap();
        let mask = aes128_encrypt_block(&keys.hp, &sample);
        hdr[0] ^= mask[0] & 0x0F;
        for i in 0..4 {
            hdr[pn_offset + i] ^= mask[1 + i];
        }
        hdr.extend_from_slice(&ct);
        hdr
    }

    fn encode_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            let b = (v as u16) | 0x4000;
            out.extend_from_slice(&b.to_be_bytes());
        } else {
            let b = (v as u32) | 0x8000_0000;
            out.extend_from_slice(&b.to_be_bytes());
        }
    }

    #[test]
    fn aes128_matches_fips197_test_vector_and_gquic_detection_works() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(aes128_encrypt_block(&key, &pt), expected);

        let mut gquic = [0u8; 16];
        gquic[0] = 0x09;
        gquic[9..13].copy_from_slice(b"Q046");
        assert!(is_gquic_packet(&gquic));
        gquic[9..13].copy_from_slice(b"Q019");
        assert!(!is_gquic_packet(&gquic));
    }

    #[test]
    fn reassembles_fragmented_post_quantum_client_hello_across_two_initial_datagrams() {
        // Build a synthetic >1,600B PQ-sized TLS ClientHello with SNI="pq.example.test" and ALPN="h3".
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch_body.extend_from_slice(&[0xAA; 32]); // random
        ch_body.push(0); // session_id_len
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite TLS_AES_128_GCM_SHA256
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression null

        let mut exts = Vec::new();
        // Fake large X25519MLKEM768 key_share extension (type 0x0033, 1216 bytes) BEFORE SNI
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&(1216u16).to_be_bytes());
        exts.extend_from_slice(&vec![0x55; 1216]);
        // SNI extension (type 0x0000)
        let host = b"pq.example.test";
        let sni_ext_len = (2 + 1 + 2 + host.len()) as u16;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);
        // ALPN extension (type 0x0010, "h3")
        exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);

        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let len = ch_body.len();
        handshake.push(((len >> 16) & 0xFF) as u8);
        handshake.push(((len >> 8) & 0xFF) as u8);
        handshake.push((len & 0xFF) as u8);
        handshake.extend_from_slice(&ch_body);

        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let split_at = 900;
        let pkt1 = build_synthetic_initial_packet(&dcid, 1, 0, &handshake[..split_at]);
        let pkt2 = build_synthetic_initial_packet(&dcid, 2, split_at, &handshake[split_at..]);

        let mut reassembler = QuicInitialReassembler::new();
        assert_eq!(reassembler.ingest(&pkt1), QuicReassemblyOutcome::NeedMore);
        match reassembler.ingest(&pkt2) {
            QuicReassemblyOutcome::Complete {
                sni,
                alpns,
                buffered_datagrams,
                ..
            } => {
                assert_eq!(sni.as_deref(), Some("pq.example.test"));
                assert_eq!(alpns, vec!["h3".to_owned()]);
                assert_eq!(buffered_datagrams.len(), 2);
            }
            other => panic!("expected Complete PQ ClientHello, got {other:?}"),
        }
    }
}
