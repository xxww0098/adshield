//! Three-layer CA key isolation (`RootCaMaterial` -> ephemeral 24h `IntermediateCaMaterial`
//! -> LRU-cached `MintedLeafCert`) and user-editable SSL compatibility exclusion policy.
//!
//! Security model (resolving Ch 17.1 & 17.2):
//! - Layer 1 (default): Zero CA generated or installed.
//! - Layer 2 (explicit user consent): Root CA private key resides only in `0700`/`0600 root:wheel`
//!   storage owned by `adshield-helper` (never `.enckey`, never readable by unprivileged processes).
//! - Data-plane SysExt / proxy holds only an in-memory 24-hour `IntermediateCaMaterial`
//!   (`CA:TRUE, pathlen:0`) whose private key is wrapped in [`Zeroizing`] and wiped on drop.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use ring::digest;
use rustls::{
    crypto::ring::sign::any_ecdsa_type,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::TlsError;

/// Default lifetime of an ephemeral in-memory Intermediate CA (24 hours).
pub const DEFAULT_INTERMEDIATE_CA_TTL: Duration = Duration::from_secs(24 * 3600);

/// Maximum leaf certificate validity allowed by modern Apple/Chromium trust stores (397 days).
pub const MAX_LEAF_VALIDITY_DAYS: u32 = 397;

/// Transparent, user-editable default SSL compatibility exclusions (pinned OS/OCSP endpoints).
///
/// This is NOT an ad/tracker blocklist; users can view, edit, or clear every entry.
pub const DEFAULT_COMPATIBILITY_SSL_EXCLUSIONS: &[&str] = &[
    "*.apple.com",
    "*.icloud.com",
    "*.mzstatic.com",
    "ocsp.digicert.com",
    "ocsp.sectigo.com",
    "ocsp.pki.goog",
    "r3.o.lencr.org",
    "e5.o.lencr.org",
];

/// Root Certificate Authority material (`AdShield Local Personal CA`).
///
/// In macOS Tier 1, this lives strictly inside `adshield-helper` (`0600 root:wheel`).
pub struct RootCaMaterial {
    cert_der: Vec<u8>,
    cert_pem: String,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
    cert_handle: Certificate,
    key_pair: KeyPair,
    fingerprint_sha256: [u8; 32],
}

impl std::fmt::Debug for RootCaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootCaMaterial")
            .field("fingerprint_sha256", &hex_encode(&self.fingerprint_sha256))
            .field("cert_der_len", &self.cert_der.len())
            .finish()
    }
}

impl RootCaMaterial {
    /// Generates a unique, machine-local ECDSA P-256 Root CA (`BasicConstraints::Constrained(1)`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::CertGen`] if certificate generation fails.
    pub fn generate_local_personal_ca() -> Result<Self, TlsError> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "AdShield Local Personal CA");
        dn.push(DnType::OrganizationName, "AdShield Local Privacy");
        params.distinguished_name = dn;

        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::days(3650);

        let cert_handle = params
            .self_signed(&key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let cert_der = cert_handle.der().to_vec();
        let cert_pem = cert_handle.pem();
        let key_pkcs8_der = Zeroizing::new(key_pair.serialize_der());
        let fingerprint_sha256 = sha256_bytes(&cert_der);

        Ok(Self {
            cert_der,
            cert_pem,
            key_pkcs8_der,
            cert_handle,
            key_pair,
            fingerprint_sha256,
        })
    }

    /// Loads an existing persisted Root CA from PEM strings (used by `adshield-helper` reading `0600` files).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::CertGen`] if PEM decoding or key parsing fails.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, TlsError> {
        let key_pair = KeyPair::from_pem(key_pem).map_err(|e| TlsError::CertGen(e.to_string()))?;
        let params = CertificateParams::from_ca_cert_pem(cert_pem)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let cert_handle = params
            .self_signed(&key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let cert_der = cert_handle.der().to_vec();
        let key_pkcs8_der = Zeroizing::new(key_pair.serialize_der());
        let fingerprint_sha256 = sha256_bytes(&cert_der);

        Ok(Self {
            cert_der,
            cert_pem: cert_pem.to_owned(),
            key_pkcs8_der,
            cert_handle,
            key_pair,
            fingerprint_sha256,
        })
    }

    /// Returns the Root CA certificate in DER encoding (safe to serve over `/cert.cer`).
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the Root CA certificate in PEM encoding.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Returns the Root CA private key PEM wrapped in [`Zeroizing`].
    #[must_use]
    pub fn key_pem_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(self.key_pair.serialize_pem())
    }

    /// Returns the Root CA PKCS#8 private key DER bytes wrapped in [`Zeroizing`].
    #[must_use]
    pub fn key_pkcs8_der(&self) -> &[u8] {
        &self.key_pkcs8_der
    }

    /// Returns the SHA-256 fingerprint of the Root CA certificate.
    #[must_use]
    pub const fn fingerprint_sha256(&self) -> [u8; 32] {
        self.fingerprint_sha256
    }

    /// Returns a `rustls::RootCertStore` trusting only this local personal Root CA (useful for tests).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Rustls`] if adding the DER certificate fails.
    pub fn to_root_cert_store(&self) -> Result<rustls::RootCertStore, TlsError> {
        let mut store = rustls::RootCertStore::empty();
        store.add(CertificateDer::from(self.cert_der.clone()))?;
        Ok(store)
    }

    /// Mints an ephemeral, short-lived `IntermediateCaMaterial` (`pathlen:0`) signed by this Root CA.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::CertGen`] if signing fails.
    pub fn mint_intermediate_ca(
        &self,
        ttl: Duration,
    ) -> Result<IntermediateCaMaterial, TlsError> {
        let clamped_ttl = ttl.clamp(Duration::from_secs(300), Duration::from_secs(7 * 24 * 3600));
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "AdShield Ephemeral Intermediate CA");
        dn.push(DnType::OrganizationName, "AdShield Local Privacy");
        params.distinguished_name = dn;

        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        let ttl_secs = i64::try_from(clamped_ttl.as_secs()).unwrap_or(24 * 3600);
        params.not_after = now + time::Duration::seconds(ttl_secs);

        let cert_handle = params
            .signed_by(&key_pair, &self.cert_handle, &self.key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let cert_der = cert_handle.der().to_vec();
        let key_pkcs8_der = Zeroizing::new(key_pair.serialize_der());
        let issued_at = Instant::now();

        Ok(IntermediateCaMaterial {
            cert_der,
            key_pkcs8_der,
            cert_handle,
            key_pair,
            root_cert_der: self.cert_der.clone(),
            issued_at,
            ttl: clamped_ttl,
            generation: current_unix_millis(),
        })
    }
}

/// Ephemeral in-memory Intermediate CA (`CA:TRUE, pathlen:0`) held by the data plane.
///
/// Private key bytes are wrapped in [`Zeroizing`] and wiped when rotated or dropped.
pub struct IntermediateCaMaterial {
    cert_der: Vec<u8>,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
    cert_handle: Certificate,
    key_pair: KeyPair,
    root_cert_der: Vec<u8>,
    issued_at: Instant,
    ttl: Duration,
    generation: u64,
}

impl std::fmt::Debug for IntermediateCaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntermediateCaMaterial")
            .field("generation", &self.generation)
            .field("ttl_secs", &self.ttl.as_secs())
            .field("cert_der_len", &self.cert_der.len())
            .finish()
    }
}

/// Newly minted leaf certificate plus `[leaf, intermediate]` chain and `rustls` signing handle.
#[derive(Clone)]
pub struct MintedLeafCert {
    pub certified_key: Arc<CertifiedKey>,
    pub leaf_der: Vec<u8>,
    pub chain_der: Vec<Vec<u8>>,
    pub expires_at: Instant,
}

impl std::fmt::Debug for MintedLeafCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedLeafCert")
            .field("leaf_der_len", &self.leaf_der.len())
            .field("chain_len", &self.chain_der.len())
            .finish()
    }
}

impl IntermediateCaMaterial {
    /// Returns the DER bytes of the Intermediate CA certificate.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the public DER bytes of the issuing Root CA certificate (for `/cert.cer`).
    #[must_use]
    pub fn root_cert_der(&self) -> &[u8] {
        &self.root_cert_der
    }

    /// Returns the generation identifier of this intermediate CA instance.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns `true` when this Intermediate CA has exceeded half its TTL (seamless 12h rotation).
    #[must_use]
    pub fn needs_rotation(&self) -> bool {
        self.issued_at.elapsed() >= self.ttl / 2
    }

    /// Returns `true` when this Intermediate CA has fully expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.issued_at.elapsed() >= self.ttl
    }

    /// Reconstructs an in-memory [`IntermediateCaMaterial`] from DER bytes received over
    /// root-to-root XPC from `adshield-helper` (never touches disk inside the SysExt sandbox).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::CertGen`] if the DER certificate or PKCS#8 private key is invalid.
    pub fn from_der(
        cert_der: Vec<u8>,
        key_pkcs8_der: Zeroizing<Vec<u8>>,
        root_cert_der: Vec<u8>,
        ttl: Duration,
    ) -> Result<Self, TlsError> {
        let clamped_ttl = ttl.clamp(Duration::from_secs(60), Duration::from_secs(7 * 24 * 3600));
        let key_pair = KeyPair::try_from(key_pkcs8_der.as_slice())
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(cert_der.clone()))
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        let cert_handle = params
            .self_signed(&key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;
        Ok(Self {
            cert_der,
            key_pkcs8_der,
            cert_handle,
            key_pair,
            root_cert_der,
            issued_at: Instant::now(),
            ttl: clamped_ttl,
            generation: current_unix_millis(),
        })
    }

    /// Returns a [`Zeroizing`] clone of the ephemeral PKCS#8 private key DER for XPC transfer
    /// from root `adshield-helper` to verified root SysExt (never written to disk).
    #[must_use]
    pub fn key_pkcs8_der_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        self.key_pkcs8_der.clone()
    }

    /// Returns the raw PKCS#8 private key length (key bytes remain private and zeroized on drop).
    #[must_use]
    pub fn key_der_len(&self) -> usize {
        self.key_pkcs8_der.len()
    }

    /// Dynamically signs an ECDSA P-256 leaf certificate for `host` (DNS name or IP address)
    /// and optional mirrored `extra_sans`, returning a `rustls::sign::CertifiedKey` carrying the
    /// full `[leaf, intermediate]` certificate chain.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::InvalidHost`] or [`TlsError::CertGen`] on invalid inputs or signing failure.
    pub fn mint_leaf(
        &self,
        host: &str,
        extra_sans: &[String],
        valid_days: u32,
    ) -> Result<MintedLeafCert, TlsError> {
        let trimmed = host.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(TlsError::InvalidHost(host.to_owned()));
        }

        let leaf_key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, trimmed);
        params.distinguished_name = dn;

        let mut sans = Vec::new();
        push_san(&mut sans, trimmed)?;
        for extra in extra_sans.iter().take(16) {
            let e = extra.trim().trim_end_matches('.');
            if !e.is_empty() && !e.eq_ignore_ascii_case(trimmed) {
                let _ = push_san(&mut sans, e);
            }
        }
        params.subject_alt_names = sans;

        let clamped_days = valid_days.clamp(1, MAX_LEAF_VALIDITY_DAYS);
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(i64::from(clamped_days));

        let leaf_cert = params
            .signed_by(&leaf_key_pair, &self.cert_handle, &self.key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let leaf_der = leaf_cert.der().to_vec();
        let chain_der = vec![leaf_der.clone(), self.cert_der.clone()];
        let rustls_chain = vec![
            CertificateDer::from(leaf_der.clone()),
            CertificateDer::from(self.cert_der.clone()),
        ];

        let leaf_pkcs8 = Zeroizing::new(leaf_key_pair.serialize_der());
        let signing_key = any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            leaf_pkcs8.as_slice(),
        )))
        .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let certified_key = Arc::new(CertifiedKey::new(rustls_chain, signing_key));
        let cache_ttl = self
            .ttl
            .saturating_sub(self.issued_at.elapsed())
            .min(Duration::from_secs(u64::from(clamped_days) * 86_400));

        Ok(MintedLeafCert {
            certified_key,
            leaf_der,
            chain_der,
            expires_at: Instant::now() + cache_ttl,
        })
    }
}

fn push_san(out: &mut Vec<SanType>, value: &str) -> Result<(), TlsError> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        out.push(SanType::IpAddress(ip));
        return Ok(());
    }
    let ia5 = rcgen::Ia5String::try_from(value.to_ascii_lowercase())
        .map_err(|e| TlsError::InvalidHost(format!("{value}: {e}")))?;
    out.push(SanType::DnsName(ia5));
    Ok(())
}

/// Bounded LRU cache of dynamically minted leaf certificates keyed by `(host, ca_generation)`.
#[derive(Debug)]
pub struct LeafCertCache {
    inner: Mutex<LeafCacheInner>,
}

#[derive(Debug)]
struct LeafCacheInner {
    map: HashMap<String, MintedLeafCert>,
    order: VecDeque<String>,
    capacity: usize,
    ca_generation: u64,
}

impl Default for LeafCertCache {
    fn default() -> Self {
        Self::new(2048)
    }
}

impl LeafCertCache {
    /// Creates a bounded [`LeafCertCache`] storing at most `capacity` active leaf certificates.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(LeafCacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                capacity: capacity.max(32),
                ca_generation: 0,
            }),
        }
    }

    /// Returns a cached leaf certificate if it matches `ca_generation` and is not expired.
    #[must_use]
    pub fn get(&self, host_key: &str, ca_generation: u64) -> Option<MintedLeafCert> {
        let mut inner = self.inner.lock();
        if inner.ca_generation != ca_generation {
            inner.map.clear();
            inner.order.clear();
            inner.ca_generation = ca_generation;
            return None;
        }
        let now = Instant::now();
        if let Some(entry) = inner.map.get(host_key) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
            inner.map.remove(host_key);
        }
        None
    }

    /// Inserts a freshly minted leaf certificate, evicting the oldest entry when full.
    pub fn insert(&self, host_key: String, ca_generation: u64, leaf: MintedLeafCert) {
        let mut inner = self.inner.lock();
        if inner.ca_generation != ca_generation {
            inner.map.clear();
            inner.order.clear();
            inner.ca_generation = ca_generation;
        }
        if !inner.map.contains_key(&host_key) {
            inner.order.push_back(host_key.clone());
        }
        inner.map.insert(host_key, leaf);
        while inner.map.len() > inner.capacity {
            if let Some(oldest) = inner.order.pop_front() {
                inner.map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Clears all cached leaf certificates immediately.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.map.clear();
        inner.order.clear();
    }

    /// Returns the current number of cached leaf certificates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map.len()
    }

    /// Returns `true` when no leaf certificates are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// User-visible, editable SSL compatibility exclusion matcher.
#[derive(Debug, Clone, Default)]
pub struct SslExclusionPolicy {
    domain_patterns: Vec<String>,
    excluded_apps: Vec<String>,
    always_filter_ev_domains: Vec<String>,
}

impl SslExclusionPolicy {
    /// Builds a policy seeded with [`DEFAULT_COMPATIBILITY_SSL_EXCLUSIONS`].
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::from_rules(
            DEFAULT_COMPATIBILITY_SSL_EXCLUSIONS
                .iter()
                .map(|s| (*s).to_owned()),
            std::iter::empty(),
        )
    }

    /// Builds a policy from explicit user-editable exclusion strings (domains, `*.suffix`, `$app=id`).
    pub fn from_rules<I, J>(exclusions: I, always_filter_ev: J) -> Self
    where
        I: IntoIterator<Item = String>,
        J: IntoIterator<Item = String>,
    {
        let mut domain_patterns = Vec::new();
        let mut excluded_apps = Vec::new();
        for raw in exclusions {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('#') {
                continue;
            }
            if let Some(app_spec) = trimmed.strip_prefix("$app=") {
                for app in app_spec.split('|') {
                    let a = app.trim();
                    if !a.is_empty() {
                        excluded_apps.push(a.to_owned());
                    }
                }
            } else {
                domain_patterns.push(trimmed.trim_end_matches('.').to_owned());
            }
        }
        let always_filter_ev_domains = always_filter_ev
            .into_iter()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            domain_patterns,
            excluded_apps,
            always_filter_ev_domains,
        }
    }

    /// Returns `true` if `host` (or optional `app_name`) should bypass TLS MITM untouched.
    #[must_use]
    pub fn is_excluded(&self, host: &str, app_name: Option<&str>) -> bool {
        if let Some(app) = app_name {
            let app_lower = app.to_ascii_lowercase();
            if self
                .excluded_apps
                .iter()
                .any(|ex| app_lower == *ex || app_lower.contains(ex))
            {
                return true;
            }
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        self.domain_patterns
            .iter()
            .any(|pat| domain_pattern_matches(pat, &h))
    }

    /// Returns `true` if `host` is explicitly configured to remain MITM-filtered even on EV certs.
    #[must_use]
    pub fn always_filter_ev(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.always_filter_ev_domains
            .iter()
            .any(|pat| domain_pattern_matches(pat, &h))
    }
}

pub(crate) fn domain_pattern_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else if pattern.contains('*') {
        wildcard_match(pattern, host)
    } else {
        host == pattern || host.ends_with(&format!(".{pattern}"))
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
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

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn current_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
