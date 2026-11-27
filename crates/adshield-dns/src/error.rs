//! Error types for DNS wire parsing, TUN packet processing, and upstream resolution.

use thiserror::Error;

/// Errors returned by DNS parsing, TUN packet processing, or upstream resolution.
#[derive(Debug, Error)]
pub enum DnsError {
    /// Wire-format DNS packet was truncated or structurally invalid.
    #[error("malformed DNS packet: {0}")]
    MalformedPacket(&'static str),

    /// DNS name compression pointer formed a cycle or exceeded maximum jump depth.
    #[error("DNS name compression pointer loop detected")]
    CompressionLoop,

    /// Domain name could not be encoded in RFC 1035 wire format.
    #[error("invalid DNS domain name `{0}`")]
    InvalidDomain(String),

    /// Raw TUN IP/UDP packet was malformed or exceeded IP/UDP length bounds.
    #[error("malformed TUN packet: {0}")]
    MalformedTunPacket(&'static str),

    /// Upstream transport timed out before delivering a DNS response.
    #[error("upstream DNS query timed out")]
    Timeout,

    /// Upstream TLS, HTTP, or socket exchange failed.
    #[error("upstream DNS error: {0}")]
    Upstream(String),

    /// Local socket I/O error.
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
}
