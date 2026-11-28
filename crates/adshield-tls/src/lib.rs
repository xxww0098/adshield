//! `adshield-tls`: Localized TLS 1.3 MITM engine, two-stage async upstream verification,
//! 3-layer CA key isolation, optional upstream ECH (`ech-aws-lc`), and bounded RFC 9001
//! post-quantum QUIC Initial pre-reassembler.

pub mod acceptor;
pub mod ca;
pub mod quic_initial;
pub mod verifier;

use thiserror::Error;

pub use crate::{
    acceptor::{
        ClientHelloPreview, ClientHelloSummary, TlsMitmEngine, UpstreamClientTlsSetup,
        parse_client_hello_preview, parse_raw_client_hello_handshake,
    },
    ca::{
        DEFAULT_COMPATIBILITY_SSL_EXCLUSIONS, IntermediateCaMaterial, LeafCertCache,
        MintedLeafCert, RootCaMaterial, SslExclusionPolicy,
    },
    quic_initial::{
        DecryptedQuicInitial, MAX_QUIC_INITIAL_BYTES, MAX_QUIC_INITIAL_DATAGRAMS,
        QuicInitialReassembler, QuicReassemblyOutcome, is_gquic_packet,
    },
    verifier::{
        CrliteStore, OcspCache, OcspStatus, PeerCertEvidence, Stage1CertVerifier,
        Stage2PolicyConfig, Stage2Verdict, parse_ocsp_response_status, verify_peer_async,
    },
};

/// Errors produced by TLS MITM key minting, handshake inspection, or certificate verification.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("HTTPS MITM certificate authority is not initialized (Layer 1 zero-CA mode)")]
    CaNotInitialized,
    #[error("certificate generation error: {0}")]
    CertGen(String),
    #[error("TLS protocol error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("X.509 certificate parse error: {0}")]
    X509(String),
    #[error("upstream certificate revoked ({0})")]
    CertificateRevoked(String),
    #[error("upstream certificate lacks required Certificate Transparency SCTs")]
    MissingCertificateTransparency,
    #[error("upstream certificate verification failed: {0}")]
    Verification(String),
    #[error("invalid hostname or SNI: {0}")]
    InvalidHost(String),
    #[error("QUIC Initial packet error: {0}")]
    Quic(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
