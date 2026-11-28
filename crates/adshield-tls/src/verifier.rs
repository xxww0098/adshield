//! Two-stage async upstream certificate verification (resolving rustls synchronous callback constraint).
//!
//! - **Stage 1 (sync `ServerCertVerifier::verify_server_cert`)**: Performs WebPKI chain validation
//!   and fast O(1) local CRLite lookup without blocking Tokio worker threads, while extracting full
//!   X.509 evidence (AIA OCSP URLs, stapled OCSP, embedded CT SCT count, EV policy OIDs) into
//!   a per-connection [`PeerCertEvidence`] slot.
//! - **Stage 2 (async `verify_peer_async`)**: Runs immediately after `TlsConnector::connect()` and
//!   *before* issuing any local leaf certificate or sending any HTTP request: checks EV bypass
//!   policy, Certificate Transparency SCT count, local CRLite revocation, stapled OCSP, cached OCSP,
//!   and optional async RFC 6960 HTTP OCSP fetch.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

use parking_lot::{Mutex, RwLock};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    prelude::*,
};

use crate::{TlsError, ca::sha256_bytes};

/// X.509 Certificate Transparency SCT List extension OID (`1.3.6.1.4.1.11129.2.4.2`).
const OID_CT_SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";

/// CA/Browser Forum standard Extended Validation policy OID + widely deployed CA EV OIDs.
const EV_POLICY_OIDS: &[&str] = &[
    "2.23.140.1.1",           // CA/B Forum EV baseline
    "2.16.840.1.114412.2.1",  // DigiCert EV
    "2.16.840.1.114028.10.1.2", // Entrust EV
    "1.3.6.1.4.1.6449.1.2.1.5.1", // Sectigo/Comodo EV
    "1.3.6.1.4.1.4146.1.1",   // GlobalSign EV
    "2.16.840.1.114414.1.7.23.3", // Starfield EV
    "2.16.840.1.114413.1.7.23.3", // GoDaddy EV
    "2.16.756.1.89.1.2.1.1",  // SwissSign EV
    "1.3.6.1.4.1.34697.2.1",  // AffirmTrust EV
];

/// Local, 100% offline CRLite-style certificate revocation store (zero cloud lookups).
#[derive(Debug, Default)]
pub struct CrliteStore {
    revoked_leaf_sha256: RwLock<HashSet<[u8; 32]>>,
    revoked_issuer_serial: RwLock<HashSet<([u8; 32], Vec<u8>)>>,
}

impl CrliteStore {
    /// Creates an empty offline revocation store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks a leaf certificate SHA-256 fingerprint as revoked.
    pub fn revoke_leaf_sha256(&self, sha256: [u8; 32]) {
        self.revoked_leaf_sha256.write().insert(sha256);
    }

    /// Marks an `(issuer_cert_sha256, serial_bytes)` pair as revoked.
    pub fn revoke_issuer_serial(&self, issuer_sha256: [u8; 32], serial_bytes: Vec<u8>) {
        self.revoked_issuer_serial
            .write()
            .insert((issuer_sha256, serial_bytes));
    }

    /// Returns `true` if `leaf_sha256` or `(issuer_sha256, serial_bytes)` is locally revoked.
    #[must_use]
    pub fn is_revoked(
        &self,
        leaf_sha256: &[u8; 32],
        issuer_sha256: Option<&[u8; 32]>,
        serial_bytes: &[u8],
    ) -> bool {
        if self.revoked_leaf_sha256.read().contains(leaf_sha256) {
            return true;
        }
        if let Some(issuer) = issuer_sha256
            && self
                .revoked_issuer_serial
                .read()
                .contains(&(*issuer, serial_bytes.to_vec()))
        {
            return true;
        }
        false
    }
}

/// Decoded RFC 6960 OCSP certificate status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspStatus {
    Good,
    Revoked,
    Unknown,
}

/// Bounded TTL cache for OCSP verdicts keyed by leaf certificate SHA-256.
#[derive(Debug)]
pub struct OcspCache {
    inner: Mutex<OcspCacheInner>,
}

#[derive(Debug)]
struct OcspCacheInner {
    map: HashMap<[u8; 32], (OcspStatus, Instant)>,
    order: VecDeque<[u8; 32]>,
    capacity: usize,
}

impl Default for OcspCache {
    fn default() -> Self {
        Self::new(2048)
    }
}

impl OcspCache {
    /// Creates an OCSP cache holding up to `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(OcspCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                capacity: capacity.max(32),
            }),
        }
    }

    /// Looks up a fresh cached OCSP status.
    #[must_use]
    pub fn get(&self, leaf_sha256: &[u8; 32]) -> Option<OcspStatus> {
        let mut inner = self.inner.lock();
        let now = Instant::now();
        if let Some((status, exp)) = inner.map.get(leaf_sha256) {
            if *exp > now {
                return Some(*status);
            }
            inner.map.remove(leaf_sha256);
        }
        None
    }

    /// Inserts an OCSP status with TTL (clamped 60s..24h).
    pub fn insert(&self, leaf_sha256: [u8; 32], status: OcspStatus, ttl: Duration) {
        let mut inner = self.inner.lock();
        let clamped = ttl.clamp(Duration::from_secs(60), Duration::from_secs(24 * 3600));
        if !inner.map.contains_key(&leaf_sha256) {
            inner.order.push_back(leaf_sha256);
        }
        inner.map.insert(leaf_sha256, (status, Instant::now() + clamped));
        while inner.map.len() > inner.capacity {
            if let Some(oldest) = inner.order.pop_front() {
                inner.map.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

/// Complete X.509 evidence recorded synchronously during Stage 1 TLS verification.
#[derive(Debug, Clone)]
pub struct PeerCertEvidence {
    pub leaf_der: Vec<u8>,
    pub chain_der: Vec<Vec<u8>>,
    pub leaf_sha256: [u8; 32],
    pub issuer_sha256: Option<[u8; 32]>,
    pub serial_bytes: Vec<u8>,
    pub subject_cn: Option<String>,
    pub dns_sans: Vec<String>,
    pub ocsp_urls: Vec<String>,
    pub stapled_ocsp: Option<Vec<u8>>,
    pub embedded_sct_count: usize,
    pub is_ev_certificate: bool,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Stage 1 synchronous `rustls` verifier: runs WebPKI validation + fast local CRLite lookup
/// and records [`PeerCertEvidence`] for Stage 2 asynchronous checks.
#[derive(Debug)]
pub struct Stage1CertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    crlite: Arc<CrliteStore>,
    crlite_enabled: bool,
    evidence_slot: Arc<Mutex<Option<PeerCertEvidence>>>,
}

impl Stage1CertVerifier {
    /// Creates a new Stage 1 verifier backed by `roots` and `provider`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Verification`] if `WebPkiServerVerifier` construction fails.
    pub fn new(
        roots: Arc<rustls::RootCertStore>,
        provider: Arc<CryptoProvider>,
        crlite: Arc<CrliteStore>,
        crlite_enabled: bool,
        evidence_slot: Arc<Mutex<Option<PeerCertEvidence>>>,
    ) -> Result<Self, TlsError> {
        let inner = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| TlsError::Verification(e.to_string()))?;
        Ok(Self {
            inner,
            crlite,
            crlite_enabled,
            evidence_slot,
        })
    }
}

impl ServerCertVerifier for Stage1CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let evidence = extract_peer_evidence(end_entity, intermediates, ocsp_response)
            .map_err(|e| rustls::Error::General(e.to_string()))?;

        if self.crlite_enabled
            && self.crlite.is_revoked(
                &evidence.leaf_sha256,
                evidence.issuer_sha256.as_ref(),
                &evidence.serial_bytes,
            )
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }

        *self.evidence_slot.lock() = Some(evidence);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Extracts X.509 metadata (SANs, AIA OCSP URLs, embedded SCT count, EV policy OIDs) from DER.
///
/// # Errors
///
/// Returns [`TlsError::X509`] if the leaf certificate cannot be parsed.
pub fn extract_peer_evidence(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    stapled_ocsp: &[u8],
) -> Result<PeerCertEvidence, TlsError> {
    let (_, cert) = parse_x509_certificate(end_entity.as_ref())
        .map_err(|e| TlsError::X509(e.to_string()))?;

    let leaf_der = end_entity.as_ref().to_vec();
    let mut chain_der = Vec::with_capacity(1 + intermediates.len());
    chain_der.push(leaf_der.clone());
    for ic in intermediates {
        chain_der.push(ic.as_ref().to_vec());
    }
    let leaf_sha256 = sha256_bytes(&leaf_der);
    let issuer_sha256 = intermediates.first().map(|c| sha256_bytes(c.as_ref()));
    let serial_bytes = cert.raw_serial().to_vec();

    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_owned);

    let mut dns_sans = Vec::new();
    let mut ocsp_urls = Vec::new();
    let mut embedded_sct_count = 0usize;
    let mut is_ev_certificate = false;

    for ext in cert.extensions() {
        let oid_str = ext.oid.to_id_string();
        if oid_str == OID_CT_SCT_LIST {
            embedded_sct_count = count_embedded_scts(ext.value);
        }
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    if let GeneralName::DNSName(dns) = name {
                        dns_sans.push((*dns).to_owned());
                    }
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for desc in &aia.accessdescs {
                    // OCSP access method OID = 1.3.6.1.5.5.7.48.1
                    if desc.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1"
                        && let GeneralName::URI(uri) = desc.access_location
                    {
                        ocsp_urls.push(uri.to_owned());
                    }
                }
            }
            ParsedExtension::CertificatePolicies(policies) => {
                for policy in policies {
                    let pol_oid = policy.policy_id.to_id_string();
                    if EV_POLICY_OIDS.contains(&pol_oid.as_str()) {
                        is_ev_certificate = true;
                    }
                }
            }
            _ => {}
        }
    }

    Ok(PeerCertEvidence {
        leaf_der,
        chain_der,
        leaf_sha256,
        issuer_sha256,
        serial_bytes,
        subject_cn,
        dns_sans,
        ocsp_urls,
        stapled_ocsp: (!stapled_ocsp.is_empty()).then(|| stapled_ocsp.to_vec()),
        embedded_sct_count,
        is_ev_certificate,
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
    })
}

/// Counts SCT entries inside an RFC 6962 `SignedCertificateTimestampList` OCTET STRING extension.
fn count_embedded_scts(ext_value: &[u8]) -> usize {
    // Extension value is ASN.1 OCTET STRING wrapping the TLS-encoded SCT list (`u16 total_len`, then items).
    let raw = strip_asn1_octet_string(ext_value).unwrap_or(ext_value);
    if raw.len() < 2 {
        return 0;
    }
    let total_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
    if 2 + total_len > raw.len() {
        return 0;
    }
    let mut cursor = 2usize;
    let end = 2 + total_len;
    let mut count = 0usize;
    while cursor + 2 <= end {
        let item_len = usize::from(u16::from_be_bytes([raw[cursor], raw[cursor + 1]]));
        cursor += 2;
        if item_len == 0 || cursor + item_len > end {
            break;
        }
        cursor += item_len;
        count += 1;
    }
    count
}

fn strip_asn1_octet_string(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 2 || data[0] != 0x04 {
        return None;
    }
    let (len, offset) = parse_der_length(&data[1..])?;
    let start = 1 + offset;
    data.get(start..start + len)
}

fn parse_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 || input.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &input[1..=count] {
        len = (len << 8) | usize::from(b);
    }
    Some((len, 1 + count))
}

/// Policy knobs driving Stage 2 asynchronous certificate verification.
#[derive(Debug, Clone)]
pub struct Stage2PolicyConfig {
    pub ocsp_check_enabled: bool,
    pub allow_network_ocsp: bool,
    pub ocsp_timeout: Duration,
    pub enforce_certificate_transparency: bool,
    pub crlite_enabled: bool,
    pub filter_ev_certificates: bool,
    pub always_filter_ev_domains: Vec<String>,
}

impl Default for Stage2PolicyConfig {
    fn default() -> Self {
        Self {
            ocsp_check_enabled: true,
            allow_network_ocsp: true,
            ocsp_timeout: Duration::from_millis(2500),
            enforce_certificate_transparency: false,
            crlite_enabled: true,
            filter_ev_certificates: false,
            always_filter_ev_domains: Vec::new(),
        }
    }
}

/// Decision returned by Stage 2 asynchronous upstream certificate policy verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage2Verdict {
    /// Upstream certificate passed all enabled checks; proceed with MITM leaf minting.
    Approved,
    /// Upstream uses an EV certificate and user policy requests bypassing EV sites.
    BypassEv,
}

/// Executes Stage 2 asynchronous upstream certificate verification **after** `TlsConnector::connect`
/// and **before** minting a local leaf certificate or transmitting any HTTP data.
///
/// # Errors
///
/// Returns [`TlsError::CertificateRevoked`] or [`TlsError::MissingCertificateTransparency`] if a
/// hard security check fails.
pub async fn verify_peer_async(
    evidence: &PeerCertEvidence,
    host: &str,
    cfg: &Stage2PolicyConfig,
    crlite: &CrliteStore,
    ocsp_cache: &OcspCache,
) -> Result<Stage2Verdict, TlsError> {
    if cfg.crlite_enabled
        && crlite.is_revoked(
            &evidence.leaf_sha256,
            evidence.issuer_sha256.as_ref(),
            &evidence.serial_bytes,
        )
    {
        return Err(TlsError::CertificateRevoked("CRLite local match".into()));
    }

    if cfg.enforce_certificate_transparency && evidence.embedded_sct_count < 2 {
        return Err(TlsError::MissingCertificateTransparency);
    }

    if cfg.ocsp_check_enabled {
        // 1. Prefer stapled OCSP response if server provided one.
        if let Some(stapled) = evidence.stapled_ocsp.as_deref()
            && let Some(status) = parse_ocsp_response_status(stapled)
        {
            ocsp_cache.insert(evidence.leaf_sha256, status, Duration::from_secs(3600));
            if status == OcspStatus::Revoked {
                return Err(TlsError::CertificateRevoked("stapled OCSP revoked".into()));
            }
        } else if let Some(cached) = ocsp_cache.get(&evidence.leaf_sha256) {
            if cached == OcspStatus::Revoked {
                return Err(TlsError::CertificateRevoked("cached OCSP revoked".into()));
            }
        } else if cfg.allow_network_ocsp
            && let Some(ocsp_url) = evidence.ocsp_urls.first()
            && let Some(issuer_der) = evidence.chain_der.get(1)
            && let Ok(status) = fetch_ocsp_status_async(
                ocsp_url,
                &evidence.leaf_der,
                issuer_der,
                cfg.ocsp_timeout,
            )
            .await
        {
            ocsp_cache.insert(evidence.leaf_sha256, status, Duration::from_secs(3600));
            if status == OcspStatus::Revoked {
                return Err(TlsError::CertificateRevoked(format!(
                    "OCSP responder {ocsp_url} reported revoked"
                )));
            }
        }
    }

    if evidence.is_ev_certificate && !cfg.filter_ev_certificates {
        let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let force_ev = cfg
            .always_filter_ev_domains
            .iter()
            .any(|p| crate::ca::domain_pattern_matches(&p.to_ascii_lowercase(), &host_lower));
        if !force_ev {
            return Ok(Stage2Verdict::BypassEv);
        }
    }

    Ok(Stage2Verdict::Approved)
}

/// Parses an RFC 6960 DER-encoded `OCSPResponse` and extracts the first `CertStatus`
/// (`[0] IMPLICIT NULL` = Good, `[1] IMPLICIT RevokedInfo` = Revoked, `[2] IMPLICIT NULL` = Unknown).
#[must_use]
pub fn parse_ocsp_response_status(der: &[u8]) -> Option<OcspStatus> {
    // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT ... }
    let seq = unwrap_der_tag(der, 0x30)?;
    if seq.len() < 3 || seq[0] != 0x0A || seq[1] != 0x01 {
        return None;
    }
    let response_status = seq[2];
    if response_status != 0 {
        return Some(OcspStatus::Unknown);
    }
    // Walk inside responseBytes -> OCTET STRING -> BasicOCSPResponse -> tbsResponseData -> responses
    // Search for SingleResponse CertID SEQUENCE followed by CertStatus context tag 0x80 / 0xA1 / 0x82.
    let rest = &seq[3..];
    let resp_bytes_ctx = unwrap_der_tag(rest, 0xA0)?;
    let resp_bytes_seq = unwrap_der_tag(resp_bytes_ctx, 0x30)?;
    // Skip OID (0x06) inside ResponseBytes to reach OCTET STRING (0x04)
    let after_oid = skip_der_element(resp_bytes_seq, 0x06)?;
    let basic_octets = unwrap_der_tag(after_oid, 0x04)?;
    let basic_seq = unwrap_der_tag(basic_octets, 0x30)?;
    let tbs = unwrap_der_tag(basic_seq, 0x30)?;

    // Inside ResponseData: optional [0] version, responderID ([1] or [2]), producedAt (GeneralizedTime 0x18), responses (SEQUENCE OF SingleResponse)
    let mut cursor = tbs;
    if cursor.first() == Some(&0xA0) {
        cursor = skip_der_element(cursor, 0xA0)?;
    }
    // responderID is [1] (0xA1) or [2] (0xA2)
    if matches!(cursor.first(), Some(&0xA1 | &0xA2)) {
        cursor = skip_der_element(cursor, cursor[0])?;
    }
    // producedAt GeneralizedTime (0x18)
    cursor = skip_der_element(cursor, 0x18)?;
    // responses SEQUENCE OF SingleResponse
    let responses_seq = unwrap_der_tag(cursor, 0x30)?;
    let first_single = unwrap_der_tag(responses_seq, 0x30)?;
    // SingleResponse starts with certID SEQUENCE (0x30), immediately followed by certStatus tag!
    let after_cert_id = skip_der_element(first_single, 0x30)?;
    match *after_cert_id.first()? {
        0x80 => Some(OcspStatus::Good),
        0xA1 => Some(OcspStatus::Revoked),
        0x82 => Some(OcspStatus::Unknown),
        _ => None,
    }
}

fn unwrap_der_tag(data: &[u8], expected_tag: u8) -> Option<&[u8]> {
    if *data.first()? != expected_tag {
        return None;
    }
    let (len, hdr_len) = parse_der_length(&data[1..])?;
    let start = 1 + hdr_len;
    data.get(start..start + len)
}

fn skip_der_element(data: &[u8], expected_tag: u8) -> Option<&[u8]> {
    if *data.first()? != expected_tag {
        return None;
    }
    let (len, hdr_len) = parse_der_length(&data[1..])?;
    let next = 1 + hdr_len + len;
    data.get(next..)
}

/// Builds a minimal RFC 6960 DER `OCSPRequest` using SHA-1 CertID (universally supported by OCSP responders)
/// and performs an async HTTP/1.1 POST with strict timeout.
async fn fetch_ocsp_status_async(
    ocsp_url: &str,
    leaf_der: &[u8],
    issuer_der: &[u8],
    req_timeout: Duration,
) -> Result<OcspStatus, TlsError> {
    let stripped = ocsp_url
        .strip_prefix("http://")
        .ok_or_else(|| TlsError::Verification("OCSP URL must use http://".into()))?;
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/".to_owned()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80),
    };

    let ocsp_req_der = build_minimal_ocsp_request(leaf_der, issuer_der)?;
    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ocsp_req_der.len()
    );

    let fut = async {
        let mut stream = TcpStream::connect((host, port)).await?;
        stream.write_all(http_req.as_bytes()).await?;
        stream.write_all(&ocsp_req_der).await?;
        stream.flush().await?;

        let mut resp = Vec::with_capacity(2048);
        let mut buf = [0u8; 1024];
        while resp.len() < 16 * 1024 {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            resp.extend_from_slice(&buf[..n]);
        }
        let body_start = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .ok_or_else(|| TlsError::Verification("malformed OCSP HTTP response".into()))?;
        Ok::<OcspStatus, TlsError>(
            parse_ocsp_response_status(&resp[body_start..]).unwrap_or(OcspStatus::Unknown),
        )
    };

    timeout(req_timeout, fut)
        .await
        .map_err(|_| TlsError::Verification("OCSP request timed out".into()))?
}

fn build_minimal_ocsp_request(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let (_, leaf) =
        parse_x509_certificate(leaf_der).map_err(|e| TlsError::X509(e.to_string()))?;
    let (_, issuer) =
        parse_x509_certificate(issuer_der).map_err(|e| TlsError::X509(e.to_string()))?;

    let issuer_name_hash =
        ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, issuer.subject().as_raw());
    let issuer_key_hash = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        issuer.public_key().subject_public_key.data.as_ref(),
    );

    // SHA-1 AlgorithmIdentifier: SEQUENCE { OID 1.3.14.3.2.26, NULL }
    let sha1_alg = [
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
    ];
    let mut cert_id_body = Vec::with_capacity(64);
    cert_id_body.extend_from_slice(&sha1_alg);
    cert_id_body.extend_from_slice(&der_tlv(0x04, issuer_name_hash.as_ref()));
    cert_id_body.extend_from_slice(&der_tlv(0x04, issuer_key_hash.as_ref()));
    cert_id_body.extend_from_slice(&der_integer(leaf.raw_serial()));

    let cert_id = der_tlv(0x30, &cert_id_body);
    let single_req = der_tlv(0x30, &cert_id);
    let req_list = der_tlv(0x30, &single_req);
    let tbs_req = der_tlv(0x30, &req_list);
    Ok(der_tlv(0x30, &tbs_req))
}

fn der_integer(raw_positive: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(raw_positive.len() + 1);
    if raw_positive.first().is_some_and(|b| b & 0x80 != 0) {
        val.push(0x00);
    }
    val.extend_from_slice(raw_positive);
    der_tlv(0x02, &val)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}
