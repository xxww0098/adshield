//! Two-leg TLS MITM orchestration using [`tokio_rustls::LazyConfigAcceptor`], zero-copy
//! ClientHello SNI/ALPN previewing, and optional upstream ECH (`ech-aws-lc`).

use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use rustls::{ClientConfig, RootCertStore, ServerConfig, server::Acceptor};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{LazyConfigAcceptor, server::StartHandshake};

use crate::{
    TlsError,
    ca::{IntermediateCaMaterial, LeafCertCache, SslExclusionPolicy},
    verifier::{CrliteStore, OcspCache, PeerCertEvidence, Stage1CertVerifier},
};

/// Zero-copy preview parsed directly from an incoming TLS ClientHello record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloPreview {
    pub sni: Option<String>,
    pub alpns: Vec<String>,
    pub record_version: (u8, u8),
    /// Byte range `(start, end)` of the SNI hostname inside the raw TLS record (used by AntiDPI).
    pub sni_hostname_range: Option<(usize, usize)>,
    /// Byte offset of the SNI extension header (`0x00, 0x00`) inside the raw TLS record.
    pub sni_extension_offset: Option<usize>,
}

/// Summary extracted from `tokio_rustls::LazyConfigAcceptor` before picking a leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloSummary {
    pub sni: Option<String>,
    pub alpns: Vec<String>,
}

/// Inspects a raw TLS Handshake record (`0x16 0x03 ...`) and extracts SNI, ALPNs, and exact
/// SNI byte offsets without consuming or decrypting the stream.
#[must_use]
pub fn parse_client_hello_preview(record: &[u8]) -> Option<ClientHelloPreview> {
    if record.len() < 9 || record[0] != 0x16 || record[1] != 0x03 {
        return None;
    }
    let record_version = (record[1], record[2]);
    let record_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    let payload_end = (5 + record_len).min(record.len());
    let mut parsed = parse_raw_client_hello_handshake(&record[5..payload_end], 5)?;
    parsed.record_version = record_version;
    Some(parsed)
}

/// Parses a bare TLS ClientHello handshake message (`0x01` + 3-byte length + body), also used
/// by the QUIC Initial `CRYPTO` frame reassembler where no 5-byte TLS record header is present.
#[must_use]
pub fn parse_raw_client_hello_handshake(
    handshake: &[u8],
    base_offset: usize,
) -> Option<ClientHelloPreview> {
    if handshake.len() < 42 || handshake[0] != 0x01 {
        return None;
    }
    let msg_len = ((usize::from(handshake[1])) << 16)
        | ((usize::from(handshake[2])) << 8)
        | usize::from(handshake[3]);
    let body_end = (4 + msg_len).min(handshake.len());
    let mut cursor = 4 + 2 + 32; // client_version(2) + random(32)
    if cursor >= body_end {
        return None;
    }

    // Session ID
    let sid_len = usize::from(handshake[cursor]);
    cursor += 1 + sid_len;
    if cursor + 2 > body_end {
        return None;
    }

    // Cipher suites
    let cs_len = usize::from(u16::from_be_bytes([
        handshake[cursor],
        handshake[cursor + 1],
    ]));
    cursor += 2 + cs_len;
    if cursor + 1 > body_end {
        return None;
    }

    // Compression methods
    let comp_len = usize::from(handshake[cursor]);
    cursor += 1 + comp_len;
    if cursor + 2 > body_end {
        return Some(ClientHelloPreview {
            sni: None,
            alpns: Vec::new(),
            record_version: (0x03, 0x03),
            sni_hostname_range: None,
            sni_extension_offset: None,
        });
    }

    // Extensions
    let ext_total = usize::from(u16::from_be_bytes([
        handshake[cursor],
        handshake[cursor + 1],
    ]));
    cursor += 2;
    let ext_end = (cursor + ext_total).min(body_end);

    let mut sni = None;
    let mut sni_hostname_range = None;
    let mut sni_extension_offset = None;
    let mut alpns = Vec::new();

    while cursor + 4 <= ext_end {
        let ext_start = cursor;
        let ext_type = u16::from_be_bytes([handshake[cursor], handshake[cursor + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([
            handshake[cursor + 2],
            handshake[cursor + 3],
        ]));
        cursor += 4;
        if cursor + ext_len > ext_end {
            break;
        }
        let ext_data = &handshake[cursor..cursor + ext_len];

        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI extension: list_len(2) | name_type(1, 0x00=host_name) | name_len(2) | name
            let name_type = ext_data[2];
            let name_len = usize::from(u16::from_be_bytes([ext_data[3], ext_data[4]]));
            if name_type == 0x00
                && 5 + name_len <= ext_len
                && let Ok(name_str) = std::str::from_utf8(&ext_data[5..5 + name_len])
            {
                sni = Some(name_str.to_ascii_lowercase());
                sni_extension_offset = Some(base_offset + ext_start);
                sni_hostname_range = Some((
                    base_offset + cursor + 5,
                    base_offset + cursor + 5 + name_len,
                ));
            }
        } else if ext_type == 0x0010 && ext_len >= 2 {
            // ALPN extension: list_len(2) | (proto_len(1) | proto)...
            let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            let mut p = 2usize;
            let list_end = (2 + list_len).min(ext_len);
            while p < list_end {
                let plen = usize::from(ext_data[p]);
                p += 1;
                if plen == 0 || p + plen > list_end {
                    break;
                }
                if let Ok(proto) = std::str::from_utf8(&ext_data[p..p + plen]) {
                    alpns.push(proto.to_owned());
                }
                p += plen;
            }
        }

        cursor += ext_len;
    }

    Some(ClientHelloPreview {
        sni,
        alpns,
        record_version: (0x03, 0x03),
        sni_hostname_range,
        sni_extension_offset,
    })
}

/// Core TLS MITM engine shared by Tier 3 desktop proxy and Phase 4 macOS SysExt.
///
/// Boots safely in **Layer 1 zero-CA mode** (`intermediate_ca == None`). HTTPS MITM leaf minting
/// only activates after explicit Layer 2 user consent installs an ephemeral `IntermediateCaMaterial`.
#[derive(Debug)]
pub struct TlsMitmEngine {
    intermediate_ca: RwLock<Option<IntermediateCaMaterial>>,
    leaf_cache: LeafCertCache,
    upstream_roots: RwLock<Arc<RootCertStore>>,
    crlite: Arc<CrliteStore>,
    ocsp_cache: Arc<OcspCache>,
    exclusions: RwLock<SslExclusionPolicy>,
}

impl Default for TlsMitmEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Configured upstream `rustls::ClientConfig`, Stage 1 evidence slot, and active ECH indicator.
#[derive(Debug)]
pub struct UpstreamClientTlsSetup {
    pub client_config: Arc<ClientConfig>,
    pub evidence_slot: Arc<Mutex<Option<PeerCertEvidence>>>,
    pub ech_active: bool,
}

impl TlsMitmEngine {
    /// Creates a new [`TlsMitmEngine`] in Layer 1 zero-CA mode using `webpki-roots`.
    #[must_use]
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self {
            intermediate_ca: RwLock::new(None),
            leaf_cache: LeafCertCache::default(),
            upstream_roots: RwLock::new(Arc::new(roots)),
            crlite: Arc::new(CrliteStore::new()),
            ocsp_cache: Arc::new(OcspCache::default()),
            exclusions: RwLock::new(SslExclusionPolicy::with_defaults()),
        }
    }

    /// Overrides the upstream trust root store (useful for offline loopback TLS MITM tests).
    pub fn set_upstream_root_store(&self, roots: RootCertStore) {
        *self.upstream_roots.write() = Arc::new(roots);
    }

    /// Installs or rotates the ephemeral in-memory 24-hour Intermediate CA (clearing cached leaves).
    pub fn install_intermediate_ca(&self, ca: IntermediateCaMaterial) {
        *self.intermediate_ca.write() = Some(ca);
        self.leaf_cache.clear();
    }

    /// Clears the in-memory Intermediate CA and cached leaf certificates (returning to Layer 1 zero-CA mode).
    pub fn clear_intermediate_ca(&self) {
        *self.intermediate_ca.write() = None;
        self.leaf_cache.clear();
    }

    /// Returns `true` when an unexpired ephemeral Intermediate CA is installed and ready to sign leaves.
    #[must_use]
    pub fn is_mitm_ready(&self) -> bool {
        self.intermediate_ca
            .read()
            .as_ref()
            .is_some_and(|ca| !ca.is_expired())
    }

    /// Returns the public Root CA DER bytes (if an Intermediate CA is currently installed) for `/cert.cer`.
    #[must_use]
    pub fn root_ca_cert_der(&self) -> Option<Vec<u8>> {
        self.intermediate_ca
            .read()
            .as_ref()
            .map(|ca| ca.root_cert_der().to_vec())
    }

    /// Replaces the user-editable SSL compatibility exclusion policy live.
    pub fn set_exclusion_policy(&self, policy: SslExclusionPolicy) {
        *self.exclusions.write() = policy;
    }

    /// Checks whether `host` / `app_name` should bypass TLS MITM untouched.
    #[must_use]
    pub fn is_excluded(&self, host: &str, app_name: Option<&str>) -> bool {
        self.exclusions.read().is_excluded(host, app_name)
    }

    /// Returns the shared offline CRLite revocation store.
    #[must_use]
    pub fn crlite(&self) -> Arc<CrliteStore> {
        Arc::clone(&self.crlite)
    }

    /// Returns the shared OCSP verdict cache.
    #[must_use]
    pub fn ocsp_cache(&self) -> Arc<OcspCache> {
        Arc::clone(&self.ocsp_cache)
    }

    /// Pauses an incoming client TLS handshake at `ClientHello` via [`LazyConfigAcceptor`],
    /// returning the paused [`StartHandshake`] plus extracted SNI and client ALPN list.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Io`] if the client disconnects or sends malformed TLS records.
    pub async fn accept_lazy<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
    ) -> Result<(StartHandshake<S>, ClientHelloSummary), TlsError> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let ch = start.client_hello();
        let sni = ch.server_name().map(str::to_ascii_lowercase);
        let alpns = ch
            .alpn()
            .map(|iter| {
                iter.filter_map(|p| std::str::from_utf8(p).ok().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok((start, ClientHelloSummary { sni, alpns }))
    }

    /// Builds an upstream `rustls::ClientConfig` equipped with [`Stage1CertVerifier`] and
    /// optional real ECH (`EchMode::Enable` when compiled with `ech-aws-lc` and `ech_config` is valid).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::Verification`] or [`TlsError::Rustls`] on provider or verifier error.
    pub fn build_upstream_client_config(
        &self,
        alpns: Vec<Vec<u8>>,
        ech_config: Option<&[u8]>,
        tls13_enabled: bool,
        crlite_enabled: bool,
    ) -> Result<UpstreamClientTlsSetup, TlsError> {
        let roots = Arc::clone(&self.upstream_roots.read());
        let evidence_slot = Arc::new(Mutex::new(None));

        #[cfg(feature = "ech-aws-lc")]
        if let Some(ech_bytes) = ech_config
            && !ech_bytes.is_empty()
            && tls13_enabled
        {
            use rustls::{
                client::{EchConfig, EchMode},
                crypto::aws_lc_rs,
                pki_types::EchConfigListBytes,
            };
            if let Ok(parsed_ech) = EchConfig::new(
                EchConfigListBytes::from(ech_bytes.to_vec()),
                aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
            ) {
                let provider = Arc::new(aws_lc_rs::default_provider());
                let verifier = Arc::new(Stage1CertVerifier::new(
                    Arc::clone(&roots),
                    Arc::clone(&provider),
                    Arc::clone(&self.crlite),
                    crlite_enabled,
                    Arc::clone(&evidence_slot),
                )?);
                let mut cfg = ClientConfig::builder_with_provider(provider)
                    .with_ech(EchMode::Enable(parsed_ech))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
                cfg.alpn_protocols = alpns;
                return Ok(UpstreamClientTlsSetup {
                    client_config: Arc::new(cfg),
                    evidence_slot,
                    ech_active: true,
                });
            }
        }

        #[cfg(not(feature = "ech-aws-lc"))]
        let _ = ech_config;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(Stage1CertVerifier::new(
            roots,
            Arc::clone(&provider),
            Arc::clone(&self.crlite),
            crlite_enabled,
            Arc::clone(&evidence_slot),
        )?);
        let versions: &[&rustls::SupportedProtocolVersion] = if tls13_enabled {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS12]
        };
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        Ok(UpstreamClientTlsSetup {
            client_config: Arc::new(cfg),
            evidence_slot,
            ech_active: false,
        })
    }

    /// Mints (or fetches from LRU cache) a leaf certificate for `host` and constructs the
    /// client-facing `rustls::ServerConfig` matching `negotiated_alpn`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::CaNotInitialized`] when running in Layer 1 zero-CA mode.
    pub fn build_client_server_config(
        &self,
        host: &str,
        evidence: Option<&PeerCertEvidence>,
        negotiated_alpn: Option<&[u8]>,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let ca_guard = self.intermediate_ca.read();
        let Some(ca) = ca_guard.as_ref() else {
            return Err(TlsError::CaNotInitialized);
        };
        if ca.is_expired() {
            return Err(TlsError::CaNotInitialized);
        }

        let host_key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let leaf = if let Some(cached) = self.leaf_cache.get(&host_key, ca.generation()) {
            cached
        } else {
            let extra_sans = evidence.map_or(&[][..], |ev| ev.dns_sans.as_slice());
            let minted = ca.mint_leaf(&host_key, extra_sans, 30)?;
            self.leaf_cache
                .insert(host_key, ca.generation(), minted.clone());
            minted
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(leaf.certified_key)));

        if let Some(alpn) = negotiated_alpn {
            server_cfg.alpn_protocols = vec![alpn.to_vec()];
        } else {
            server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        }

        Ok(Arc::new(server_cfg))
    }
}

#[derive(Debug)]
struct SingleCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}
