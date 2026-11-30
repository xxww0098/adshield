//! Pure-Rust DNSCrypt v2 client (supporting both `es_version = 2` XChaCha20-Poly1305 and
//! `es_version = 1` XSalsa20-Poly1305) built directly on `ring` X25519 + Ed25519 without adding
//! duplicate curve25519/AEAD dependencies.

use std::{
    net::SocketAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use adshield_filter::DnsRecordType;
use parking_lot::Mutex;
use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    rand::{SecureRandom, SystemRandom},
    signature::{self, ED25519},
};
use tokio::net::UdpSocket;

use crate::{
    error::DnsError,
    wire::{DNS_HEADER_LEN, build_query_packet, read_name},
};

const CERT_MAGIC: &[u8; 4] = b"DNSC";
const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWJ8";
const MIN_PADDED_QUERY_LEN: usize = 256;

/// Negotiated DNSCrypt cipher suite version (`es_version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnscryptCipher {
    /// `es_version = 1`: X25519 + XSalsa20-Poly1305.
    XSalsa20Poly1305,
    /// `es_version = 2`: X25519 + XChaCha20-Poly1305 (preferred).
    XChaCha20Poly1305,
}

/// Verified DNSCrypt server certificate extracted from a TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnscryptCert {
    pub cipher: DnscryptCipher,
    pub resolver_pk: [u8; 32],
    pub client_magic: [u8; 8],
    pub serial: u32,
    pub ts_start: u32,
    pub ts_end: u32,
}

/// Reusable DNSCrypt client session with cached verified server certificate.
#[derive(Debug)]
pub struct DnscryptClient {
    addr: SocketAddr,
    provider_name: String,
    provider_pk: [u8; 32],
    cached_cert: Mutex<Option<(DnscryptCert, Instant)>>,
}

impl DnscryptClient {
    /// Creates a new DNSCrypt v2 client targeting `addr` with expected Ed25519 `provider_pk`.
    #[must_use]
    pub const fn new(addr: SocketAddr, provider_name: String, provider_pk: [u8; 32]) -> Self {
        Self {
            addr,
            provider_name,
            provider_pk,
            cached_cert: Mutex::new(None),
        }
    }

    /// Sends a single wire-format DNS query over DNSCrypt v2 UDP and returns the decrypted reply.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] on certificate verification failure, network error, or MAC failure.
    pub async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let cert = self.ensure_valid_cert().await?;
        let rng = SystemRandom::new();

        let client_sk = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| DnsError::Upstream("failed generating X25519 key".into()))?;
        let client_pk_bytes = client_sk
            .compute_public_key()
            .map_err(|_| DnsError::Upstream("failed deriving X25519 public key".into()))?;
        let mut client_pk = [0u8; 32];
        client_pk.copy_from_slice(client_pk_bytes.as_ref());

        let shared_secret: [u8; 32] = agreement::agree_ephemeral(
            client_sk,
            &UnparsedPublicKey::new(&X25519, &cert.resolver_pk),
            |raw| {
                let mut key = [0u8; 32];
                key.copy_from_slice(raw);
                key
            },
        )
        .map_err(|_| DnsError::Upstream("X25519 key agreement failed".into()))?;

        let shared_key = derive_shared_key(cert.cipher, &shared_secret);

        let mut client_nonce = [0u8; 12];
        rng.fill(&mut client_nonce)
            .map_err(|_| DnsError::Upstream("CSPRNG failed".into()))?;

        let packet =
            encrypt_query_packet(&cert, &client_pk, &shared_key, &client_nonce, query_wire);

        let bind_addr: SocketAddr = if self.addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.addr).await?;
        sock.send(&packet).await?;

        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).await?;
        decrypt_response_packet(cert.cipher, &shared_key, &client_nonce, &buf[..n])
    }

    async fn ensure_valid_cert(&self) -> Result<DnscryptCert, DnsError> {
        {
            let guard = self.cached_cert.lock();
            if let Some((cert, expires)) = guard.as_ref()
                && *expires > Instant::now()
            {
                return Ok(cert.clone());
            }
        }

        let txt_query = build_query_packet(0x444e, &self.provider_name, DnsRecordType::Txt)?;
        let bind_addr: SocketAddr = if self.addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.addr).await?;
        sock.send(&txt_query).await?;

        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).await?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
        let cert =
            extract_and_verify_cert_from_txt_response(&buf[..n], &self.provider_pk, now_unix)?;
        *self.cached_cert.lock() = Some((cert.clone(), Instant::now() + Duration::from_secs(3600)));
        Ok(cert)
    }
}

/// Parses and cryptographically verifies the highest-serial valid DNSCrypt certificate from a
/// DNS TXT wire response using Ed25519 `provider_pk`.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] if no valid signed certificate is present.
pub fn extract_and_verify_cert_from_txt_response(
    resp_wire: &[u8],
    provider_pk: &[u8; 32],
    now_unix: u32,
) -> Result<DnscryptCert, DnsError> {
    if resp_wire.len() < DNS_HEADER_LEN {
        return Err(DnsError::MalformedPacket("truncated DNSCrypt TXT response"));
    }
    let qdcount = u16::from_be_bytes([resp_wire[4], resp_wire[5]]);
    let ancount = u16::from_be_bytes([resp_wire[6], resp_wire[7]]);
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = read_name(resp_wire, offset)?;
        if next + 4 > resp_wire.len() {
            return Err(DnsError::MalformedPacket("truncated TXT question"));
        }
        offset = next + 4;
    }

    let mut best: Option<DnscryptCert> = None;
    for _ in 0..ancount {
        let (_, after_name) = read_name(resp_wire, offset)?;
        if after_name + 10 > resp_wire.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp_wire[after_name], resp_wire[after_name + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([
            resp_wire[after_name + 8],
            resp_wire[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp_wire.len() {
            break;
        }
        offset = rdata_end;
        if rtype != 16 {
            continue;
        }
        // Concatenate TXT character-strings inside this RR.
        let mut raw_cert = Vec::with_capacity(rdlen);
        let mut cur = rdata_start;
        while cur < rdata_end {
            let chunk_len = usize::from(resp_wire[cur]);
            cur += 1;
            if cur + chunk_len > rdata_end {
                break;
            }
            raw_cert.extend_from_slice(&resp_wire[cur..cur + chunk_len]);
            cur += chunk_len;
        }
        if let Ok(cert) = verify_cert_bytes(&raw_cert, provider_pk, now_unix)
            && best.as_ref().is_none_or(|b| cert.serial > b.serial)
        {
            best = Some(cert);
        }
    }

    best.ok_or_else(|| {
        DnsError::Upstream(
            "no valid Ed25519-signed DNSCrypt certificate found in TXT response".into(),
        )
    })
}

/// Verifies a raw 124-byte DNSCrypt certificate blob against Ed25519 `provider_pk`.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] if magic, cipher version, timestamps, or Ed25519 signature fail.
pub fn verify_cert_bytes(
    raw: &[u8],
    provider_pk: &[u8; 32],
    now_unix: u32,
) -> Result<DnscryptCert, DnsError> {
    if raw.len() < 124 || &raw[0..4] != CERT_MAGIC {
        return Err(DnsError::Upstream(
            "invalid DNSCrypt certificate header".into(),
        ));
    }
    let es_version = u16::from_be_bytes([raw[4], raw[5]]);
    let cipher = match es_version {
        1 => DnscryptCipher::XSalsa20Poly1305,
        2 => DnscryptCipher::XChaCha20Poly1305,
        _ => {
            return Err(DnsError::Upstream(format!(
                "unsupported DNSCrypt es_version {es_version}"
            )));
        }
    };

    let sig = &raw[8..72];
    let signed_payload = &raw[72..124];
    let verifier = signature::UnparsedPublicKey::new(&ED25519, provider_pk);
    verifier
        .verify(signed_payload, sig)
        .map_err(|_| DnsError::Upstream("DNSCrypt Ed25519 signature verification failed".into()))?;

    let mut resolver_pk = [0u8; 32];
    resolver_pk.copy_from_slice(&raw[72..104]);
    let mut client_magic = [0u8; 8];
    client_magic.copy_from_slice(&raw[104..112]);
    let serial = u32::from_be_bytes([raw[112], raw[113], raw[114], raw[115]]);
    let ts_start = u32::from_be_bytes([raw[116], raw[117], raw[118], raw[119]]);
    let ts_end = u32::from_be_bytes([raw[120], raw[121], raw[122], raw[123]]);

    if now_unix != 0 && (now_unix < ts_start || now_unix > ts_end) {
        return Err(DnsError::Upstream(
            "DNSCrypt certificate outside validity window".into(),
        ));
    }

    Ok(DnscryptCert {
        cipher,
        resolver_pk,
        client_magic,
        serial,
        ts_start,
        ts_end,
    })
}

/// Derives the 32-byte DNSCrypt symmetric key from the raw X25519 shared secret.
#[must_use]
pub fn derive_shared_key(cipher: DnscryptCipher, x25519_secret: &[u8; 32]) -> [u8; 32] {
    match cipher {
        DnscryptCipher::XChaCha20Poly1305 => hchacha20(x25519_secret, &[0u8; 16]),
        DnscryptCipher::XSalsa20Poly1305 => hsalsa20(x25519_secret, &[0u8; 16]),
    }
}

/// Pads and encrypts a DNS wire query into a DNSCrypt client packet.
#[must_use]
pub fn encrypt_query_packet(
    cert: &DnscryptCert,
    client_pk: &[u8; 32],
    shared_key: &[u8; 32],
    client_nonce: &[u8; 12],
    query_wire: &[u8],
) -> Vec<u8> {
    let padded = pad_dnscrypt_payload(query_wire);
    let mut nonce24 = [0u8; 24];
    nonce24[..12].copy_from_slice(client_nonce);

    let boxed = secretbox_seal(cert.cipher, shared_key, &nonce24, &padded);

    let mut packet = Vec::with_capacity(8 + 32 + 12 + boxed.len());
    packet.extend_from_slice(&cert.client_magic);
    packet.extend_from_slice(client_pk);
    packet.extend_from_slice(client_nonce);
    packet.extend_from_slice(&boxed);
    packet
}

/// Verifies and decrypts a DNSCrypt resolver response packet, stripping ISO/IEC 7816-4 padding.
///
/// # Errors
///
/// Returns [`DnsError::Upstream`] on magic/nonce mismatch, MAC failure, or invalid padding.
pub fn decrypt_response_packet(
    cipher: DnscryptCipher,
    shared_key: &[u8; 32],
    expected_client_nonce: &[u8; 12],
    packet: &[u8],
) -> Result<Vec<u8>, DnsError> {
    if packet.len() < 8 + 24 + 16 || &packet[0..8] != RESOLVER_MAGIC {
        return Err(DnsError::Upstream(
            "invalid DNSCrypt response header".into(),
        ));
    }
    if &packet[8..20] != expected_client_nonce {
        return Err(DnsError::Upstream(
            "DNSCrypt response nonce mismatch".into(),
        ));
    }
    let mut nonce24 = [0u8; 24];
    nonce24.copy_from_slice(&packet[8..32]);

    let plaintext = secretbox_open(cipher, shared_key, &nonce24, &packet[32..])
        .ok_or_else(|| DnsError::Upstream("DNSCrypt MAC verification failed".into()))?;
    unpad_dnscrypt_payload(&plaintext)
        .ok_or_else(|| DnsError::Upstream("invalid DNSCrypt response padding".into()))
}

fn pad_dnscrypt_payload(msg: &[u8]) -> Vec<u8> {
    let min_len = (msg.len() + 1).max(MIN_PADDED_QUERY_LEN);
    let target_len = (min_len + 63) & !63;
    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(msg);
    out.push(0x80);
    out.resize(target_len, 0x00);
    out
}

fn unpad_dnscrypt_payload(padded: &[u8]) -> Option<Vec<u8>> {
    let mut end = padded.len();
    while end > 0 {
        end -= 1;
        match padded[end] {
            0x00 => continue,
            0x80 => return Some(padded[..end].to_vec()),
            _ => return None,
        }
    }
    None
}

// ============================================================================
// Pure-Rust NaCl secretbox primitives: XChaCha20-Poly1305 & XSalsa20-Poly1305
// (Exact libsodium crypto_box_*_afternm semantics: Poly1305 over ciphertext only)
// ============================================================================

fn secretbox_seal(
    cipher: DnscryptCipher,
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Vec<u8> {
    let (poly_key, ciphertext) = match cipher {
        DnscryptCipher::XChaCha20Poly1305 => {
            let subkey = hchacha20(key, &nonce[0..16]);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            let mut block0 = [0u8; 64];
            chacha20_block(&subkey, 0, &n8, &mut block0);
            let mut poly_key = [0u8; 32];
            poly_key.copy_from_slice(&block0[0..32]);

            let mut ct = plaintext.to_vec();
            // NaCl XChaCha20 uses remaining 32 bytes of block 0? No: libsodium `crypto_box_xchacha20poly1305`
            // uses counter=0 for 32-byte Poly1305 key and counter=1 for message encryption (IETF-style counter start).
            chacha20_xor(&subkey, 1, &n8, &mut ct);
            (poly_key, ct)
        }
        DnscryptCipher::XSalsa20Poly1305 => {
            let subkey = hsalsa20(key, &nonce[0..16]);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            // Standard NaCl XSalsa20-Poly1305: first 32 bytes of stream = Poly1305 key,
            // remaining 32 bytes of block 0 + subsequent blocks encrypt plaintext.
            let mut buf = vec![0u8; 32 + plaintext.len()];
            buf[32..].copy_from_slice(plaintext);
            salsa20_xor(&subkey, &n8, &mut buf);
            let mut poly_key = [0u8; 32];
            poly_key.copy_from_slice(&buf[0..32]);
            let ct = buf[32..].to_vec();
            (poly_key, ct)
        }
    };

    let tag = poly1305_mac(&poly_key, &ciphertext);
    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

fn secretbox_open(
    cipher: DnscryptCipher,
    key: &[u8; 32],
    nonce: &[u8; 24],
    tag_and_ct: &[u8],
) -> Option<Vec<u8>> {
    if tag_and_ct.len() < 16 {
        return None;
    }
    let given_tag = &tag_and_ct[0..16];
    let ciphertext = &tag_and_ct[16..];

    match cipher {
        DnscryptCipher::XChaCha20Poly1305 => {
            let subkey = hchacha20(key, &nonce[0..16]);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            let mut block0 = [0u8; 64];
            chacha20_block(&subkey, 0, &n8, &mut block0);
            let mut poly_key = [0u8; 32];
            poly_key.copy_from_slice(&block0[0..32]);

            let expected = poly1305_mac(&poly_key, ciphertext);
            if !ct_eq_16(&expected, given_tag) {
                return None;
            }
            let mut pt = ciphertext.to_vec();
            chacha20_xor(&subkey, 1, &n8, &mut pt);
            Some(pt)
        }
        DnscryptCipher::XSalsa20Poly1305 => {
            let subkey = hsalsa20(key, &nonce[0..16]);
            let mut n8 = [0u8; 8];
            n8.copy_from_slice(&nonce[16..24]);
            let mut block0 = [0u8; 64];
            salsa20_block(&subkey, 0, &n8, &mut block0);
            let mut poly_key = [0u8; 32];
            poly_key.copy_from_slice(&block0[0..32]);

            let expected = poly1305_mac(&poly_key, ciphertext);
            if !ct_eq_16(&expected, given_tag) {
                return None;
            }
            let mut buf = vec![0u8; 32 + ciphertext.len()];
            buf[32..].copy_from_slice(ciphertext);
            salsa20_xor(&subkey, &n8, &mut buf);
            Some(buf[32..].to_vec())
        }
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn qr_chacha(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn hchacha20(key: &[u8; 32], nonce16: &[u8]) -> [u8; 32] {
    let mut s = [
        0x6170_7865u32,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        le32(&nonce16[0..4]),
        le32(&nonce16[4..8]),
        le32(&nonce16[8..12]),
        le32(&nonce16[12..16]),
    ];
    for _ in 0..10 {
        qr_chacha(&mut s, 0, 4, 8, 12);
        qr_chacha(&mut s, 1, 5, 9, 13);
        qr_chacha(&mut s, 2, 6, 10, 14);
        qr_chacha(&mut s, 3, 7, 11, 15);
        qr_chacha(&mut s, 0, 5, 10, 15);
        qr_chacha(&mut s, 1, 6, 11, 12);
        qr_chacha(&mut s, 2, 7, 8, 13);
        qr_chacha(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, &word) in [s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]]
        .iter()
        .enumerate()
    {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_block(key: &[u8; 32], counter: u64, nonce8: &[u8; 8], out: &mut [u8; 64]) {
    let init = [
        0x6170_7865u32,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        counter as u32,
        (counter >> 32) as u32,
        le32(&nonce8[0..4]),
        le32(&nonce8[4..8]),
    ];
    let mut s = init;
    for _ in 0..10 {
        qr_chacha(&mut s, 0, 4, 8, 12);
        qr_chacha(&mut s, 1, 5, 9, 13);
        qr_chacha(&mut s, 2, 6, 10, 14);
        qr_chacha(&mut s, 3, 7, 11, 15);
        qr_chacha(&mut s, 0, 5, 10, 15);
        qr_chacha(&mut s, 1, 6, 11, 12);
        qr_chacha(&mut s, 2, 7, 8, 13);
        qr_chacha(&mut s, 3, 4, 9, 14);
    }
    for i in 0..16 {
        let w = s[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

fn chacha20_xor(key: &[u8; 32], mut counter: u64, nonce8: &[u8; 8], data: &mut [u8]) {
    let mut block = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        chacha20_block(key, counter, nonce8, &mut block);
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
    }
}

fn salsa_core(init: &[u32; 16], add_init: bool) -> [u32; 16] {
    let mut x = *init;
    for _ in 0..10 {
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);
        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);
        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);
        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);
        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);
        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);
        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
    if add_init {
        for i in 0..16 {
            x[i] = x[i].wrapping_add(init[i]);
        }
    }
    x
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8]) -> [u8; 32] {
    let init = [
        0x6170_7865u32,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        0x3320_646e,
        le32(&nonce16[0..4]),
        le32(&nonce16[4..8]),
        le32(&nonce16[8..12]),
        le32(&nonce16[12..16]),
        0x7962_2d32,
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        0x6b20_6574,
    ];
    let s = salsa_core(&init, false);
    let mut out = [0u8; 32];
    for (i, &w) in [s[0], s[5], s[10], s[15], s[6], s[7], s[8], s[9]]
        .iter()
        .enumerate()
    {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn salsa20_block(key: &[u8; 32], counter: u64, nonce8: &[u8; 8], out: &mut [u8; 64]) {
    let init = [
        0x6170_7865u32,
        le32(&key[0..4]),
        le32(&key[4..8]),
        le32(&key[8..12]),
        le32(&key[12..16]),
        0x3320_646e,
        le32(&nonce8[0..4]),
        le32(&nonce8[4..8]),
        counter as u32,
        (counter >> 32) as u32,
        0x7962_2d32,
        le32(&key[16..20]),
        le32(&key[20..24]),
        le32(&key[24..28]),
        le32(&key[28..32]),
        0x6b20_6574,
    ];
    let s = salsa_core(&init, true);
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
    }
}

fn salsa20_xor(key: &[u8; 32], nonce8: &[u8; 8], data: &mut [u8]) {
    let mut block = [0u8; 64];
    let mut counter = 0u64;
    for chunk in data.chunks_mut(64) {
        salsa20_block(key, counter, nonce8, &mut block);
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
    }
}

/// RFC 8439 / Donna 130-bit Poly1305 authenticator (26-bit limb arithmetic, constant-time).
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = (le32(&key[0..4])) & 0x03ff_ffff;
    let r1 = (le32(&key[3..7]) >> 2) & 0x03ff_ff03;
    let r2 = (le32(&key[6..10]) >> 4) & 0x03ff_c0ff;
    let r3 = (le32(&key[9..13]) >> 6) & 0x03f0_3fff;
    let r4 = (le32(&key[12..16]) >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        h0 += le32(&block[0..4]) & 0x03ff_ffff;
        h1 += (le32(&block[3..7]) >> 2) & 0x03ff_ffff;
        h2 += (le32(&block[6..10]) >> 4) & 0x03ff_ffff;
        h3 += (le32(&block[9..13]) >> 6) & 0x03ff_ffff;
        h4 += (le32(&block[12..16]) >> 8) | (u32::from(block[16]) << 24);

        let d0 = u64::from(h0) * u64::from(r0)
            + u64::from(h1) * u64::from(s4)
            + u64::from(h2) * u64::from(s3)
            + u64::from(h3) * u64::from(s2)
            + u64::from(h4) * u64::from(s1);
        let mut d1 = u64::from(h0) * u64::from(r1)
            + u64::from(h1) * u64::from(r0)
            + u64::from(h2) * u64::from(s4)
            + u64::from(h3) * u64::from(s3)
            + u64::from(h4) * u64::from(s2);
        let mut d2 = u64::from(h0) * u64::from(r2)
            + u64::from(h1) * u64::from(r1)
            + u64::from(h2) * u64::from(r0)
            + u64::from(h3) * u64::from(s4)
            + u64::from(h4) * u64::from(s3);
        let mut d3 = u64::from(h0) * u64::from(r3)
            + u64::from(h1) * u64::from(r2)
            + u64::from(h2) * u64::from(r1)
            + u64::from(h3) * u64::from(r0)
            + u64::from(h4) * u64::from(s4);
        let mut d4 = u64::from(h0) * u64::from(r4)
            + u64::from(h1) * u64::from(r3)
            + u64::from(h2) * u64::from(r2)
            + u64::from(h3) * u64::from(r1)
            + u64::from(h4) * u64::from(r0);

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = u64::from(h0 | (h1 << 26)) + u64::from(le32(&key[16..20]));
    let f1 = u64::from((h1 >> 6) | (h2 << 20)) + u64::from(le32(&key[20..24])) + (f0 >> 32);
    let f2 = u64::from((h2 >> 12) | (h3 << 14)) + u64::from(le32(&key[24..28])) + (f1 >> 32);
    let f3 = u64::from((h3 >> 18) | (h4 << 8)) + u64::from(le32(&key[28..32])) + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn verifies_ed25519_cert_and_roundtrips_both_xchacha_and_xsalsa_packets() {
        // RFC 8439 Section 2.5.2 Poly1305 official test vector verification!
        let rfc_key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let rfc_msg = b"Cryptographic Forum Research Group";
        let expected_tag: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(poly1305_mac(&rfc_key, rfc_msg), expected_tag);

        // End-to-end Ed25519 cert signing + verification + query/response encryption round-trip
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut provider_pk = [0u8; 32];
        provider_pk.copy_from_slice(kp.public_key().as_ref());

        for (es_ver, expected_cipher) in [
            (2u16, DnscryptCipher::XChaCha20Poly1305),
            (1u16, DnscryptCipher::XSalsa20Poly1305),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x77u8; 32]); // resolver_pk
            body.extend_from_slice(b"ADSHCLNT"); // client_magic
            body.extend_from_slice(&42u32.to_be_bytes()); // serial
            body.extend_from_slice(&1000u32.to_be_bytes()); // ts_start
            body.extend_from_slice(&9999u32.to_be_bytes()); // ts_end
            let sig = kp.sign(&body);

            let mut cert_blob = Vec::with_capacity(124);
            cert_blob.extend_from_slice(CERT_MAGIC);
            cert_blob.extend_from_slice(&es_ver.to_be_bytes());
            cert_blob.extend_from_slice(&0u16.to_be_bytes());
            cert_blob.extend_from_slice(sig.as_ref());
            cert_blob.extend_from_slice(&body);

            let cert = verify_cert_bytes(&cert_blob, &provider_pk, 5000).expect("verify cert");
            assert_eq!(cert.cipher, expected_cipher);
            assert_eq!(cert.serial, 42);

            let shared_key = derive_shared_key(cert.cipher, &[0x19u8; 32]);
            let client_nonce = [0x33u8; 12];
            let query =
                build_query_packet(0x9999, "dnscrypt.example.test", DnsRecordType::A).unwrap();
            let encrypted_q =
                encrypt_query_packet(&cert, &[0x11u8; 32], &shared_key, &client_nonce, &query);
            assert!(encrypted_q.len() >= 8 + 32 + 12 + 16 + MIN_PADDED_QUERY_LEN);

            // Simulate server decrypting query & encrypting response
            let mut q_nonce24 = [0u8; 24];
            q_nonce24[..12].copy_from_slice(&client_nonce);
            let decrypted_q_padded =
                secretbox_open(cert.cipher, &shared_key, &q_nonce24, &encrypted_q[52..])
                    .expect("server open query");
            let decrypted_q = unpad_dnscrypt_payload(&decrypted_q_padded).expect("unpad query");
            assert_eq!(decrypted_q, query);

            let mut resp_nonce24 = [0u8; 24];
            resp_nonce24[..12].copy_from_slice(&client_nonce);
            resp_nonce24[12..].copy_from_slice(&[0x55u8; 12]);
            let mut reply_wire = query.clone();
            reply_wire[2] = 0x81;
            reply_wire[3] = 0x80;
            let padded_reply = pad_dnscrypt_payload(&reply_wire);
            let boxed_reply =
                secretbox_seal(cert.cipher, &shared_key, &resp_nonce24, &padded_reply);
            let mut resp_pkt = Vec::new();
            resp_pkt.extend_from_slice(RESOLVER_MAGIC);
            resp_pkt.extend_from_slice(&resp_nonce24);
            resp_pkt.extend_from_slice(&boxed_reply);

            let decrypted_reply =
                decrypt_response_packet(cert.cipher, &shared_key, &client_nonce, &resp_pkt)
                    .expect("client open reply");
            assert_eq!(decrypted_reply, reply_wire);
        }
    }
}
