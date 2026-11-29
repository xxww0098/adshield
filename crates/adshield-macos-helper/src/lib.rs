//! `adshield-macos-helper`: Minimal-privilege `SMAppService.daemon` root helper for macOS.
//!
//! Security & privacy guarantees:
//! - **Zero setuid binaries**: Registered solely via `SMAppService.daemon` (`BundleProgram`).
//! - **Zero `.enckey`**: Root CA private key stays locked at `0700`/`0600 root:wheel` and is
//!   never readable by user-space apps or the sandboxed SysExt.
//! - **Zero telemetry / zero uninstall phone-home**: Uninstall detection performs strictly
//!   local cleanup (`System.keychain` certificate removal + `ca/` directory wipe) with zero
//!   outbound network requests (resolving Ch 17.12).

pub mod ca_store;
pub mod conn_reset;
pub mod ipc_server;
pub mod proc_resolver;

use thiserror::Error;

pub use crate::{
    ca_store::{
        DEFAULT_HELPER_CA_DIR, EphemeralIntermediateBundle, RootCaStatus, RootCaStore,
    },
    conn_reset::{ResetRequest, build_ipv4_tcp_rst_packet, reset_existing_connection},
    ipc_server::{
        AuditIdentity, AuditTokenPolicy, CS_RUNTIME_FLAG, DEFAULT_HELPER_SOCKET_PATH,
        HelperRequest, HelperResponse, HelperService, LocalUninstallOutcome, MAX_IPC_FRAME_BYTES,
        perform_local_uninstall_cleanup, read_framed_request, send_framed_request,
        write_framed_response,
    },
    proc_resolver::{ResolvedSocketOwner, SocketTransport, resolve_socket_owner},
};
#[cfg(unix)]
pub use crate::ipc_server::{
    KernelPeerIdentityResolver, PeerIdentityResolver, run_unix_ipc_server, serve_unix_listener,
};

/// Errors produced by privileged helper operations.
#[derive(Debug, Error)]
pub enum HelperError {
    #[error("caller failed audit_token code-signing verification: {0}")]
    Unauthorized(String),
    #[error("incompatible IPC protocol version (caller={caller}, server={server})")]
    IncompatibleProtocol { caller: u16, server: u16 },
    #[error("Root CA is not installed (Layer 1 zero-CA mode)")]
    RootCaNotInstalled,
    #[error("TLS/CA error: {0}")]
    Tls(#[from] adshield_tls::TlsError),
    #[error("OS command failed: {0}")]
    OsCommand(String),
    #[error("unsupported on this operating system: {0}")]
    Unsupported(&'static str),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
