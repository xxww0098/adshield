//! Audited IPC protocol (`Team ID + allowlisted Signing ID + CS_RUNTIME` + semantic handshake
//! version negotiation — resolving Ch 17.8 & 17.9) and pure local uninstall cleanup (Ch 17.12).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use adshield_proto::{IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR, XpcHandshake};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Default privileged Unix IPC socket path when running as root (`SMAppService.daemon`).
pub const DEFAULT_HELPER_SOCKET_PATH: &str = "/var/run/com.adshield.app.helper.sock";

/// Hard 1 MiB ceiling on any single length-prefixed JSON IPC frame to prevent memory DoS.
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum concurrent IPC client connections served simultaneously.
pub const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 64;

const IPC_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

use crate::{
    HelperError,
    ca_store::{RootCaStatus, RootCaStore},
    conn_reset::{ResetRequest, reset_existing_connection},
    proc_resolver::{ResolvedSocketOwner, SocketTransport, resolve_socket_owner},
};

/// Apple `CS_RUNTIME` code-signing flag (`0x10000`, Hardened Runtime required for XPC callers).
pub const CS_RUNTIME_FLAG: u32 = 0x0001_0000;

/// Verified caller identity extracted from an XPC `audit_token_t` via `SecCodeCopyGuestWithAttributes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditIdentity {
    pub team_id: String,
    pub signing_id: String,
    pub code_signing_flags: u32,
    pub uid: u32,
}

/// Allowlist policy validating incoming privileged XPC callers without locking `CFBundleVersion`.
#[derive(Debug, Clone)]
pub struct AuditTokenPolicy {
    pub expected_team_id: String,
    pub allowed_signing_ids: Vec<String>,
    pub require_hardened_runtime: bool,
}

impl AuditTokenPolicy {
    /// Standard AdShield production policy accepting Main App and NetworkExtension SysExt.
    #[must_use]
    pub fn adshield_default(team_id: impl Into<String>) -> Self {
        Self {
            expected_team_id: team_id.into(),
            allowed_signing_ids: vec![
                "com.adshield.app".to_owned(),
                "com.adshield.app.network-extension".to_owned(),
            ],
            require_hardened_runtime: true,
        }
    }

    /// Verifies `caller` against Team ID, exact Signing ID allowlist, and `CS_RUNTIME`.
    ///
    /// # Errors
    ///
    /// Returns [`HelperError::Unauthorized`] if any check fails.
    pub fn verify(&self, caller: &AuditIdentity) -> Result<(), HelperError> {
        if self.expected_team_id.is_empty() || caller.team_id != self.expected_team_id {
            return Err(HelperError::Unauthorized(format!(
                "Team ID mismatch (`{}`)",
                caller.team_id
            )));
        }
        if !self
            .allowed_signing_ids
            .iter()
            .any(|id| id == &caller.signing_id)
        {
            return Err(HelperError::Unauthorized(format!(
                "Signing ID `{}` not in allowlist",
                caller.signing_id
            )));
        }
        if self.require_hardened_runtime && (caller.code_signing_flags & CS_RUNTIME_FLAG) == 0 {
            return Err(HelperError::Unauthorized(
                "caller lacks Hardened Runtime (CS_RUNTIME)".into(),
            ));
        }
        Ok(())
    }

    /// Additional root-only check for sensitive SysExt-to-Helper requests (`MintIntermediateCa`).
    ///
    /// # Errors
    ///
    /// Returns [`HelperError::Unauthorized`] if caller is not the root SysExt.
    pub fn verify_sysext_only(&self, caller: &AuditIdentity) -> Result<(), HelperError> {
        self.verify(caller)?;
        if caller.signing_id != "com.adshield.app.network-extension" || caller.uid != 0 {
            return Err(HelperError::Unauthorized(
                "MintIntermediateCa is restricted strictly to root com.adshield.app.network-extension".into(),
            ));
        }
        Ok(())
    }
}

/// Request sent to `adshield-helper` over privileged XPC / Unix socket framing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Handshake {
        handshake: XpcHandshake,
    },
    GetCaStatus,
    InstallRootCa {
        install_in_keychain: bool,
    },
    RemoveRootCa {
        remove_from_keychain: bool,
    },
    MintIntermediateCa {
        ttl_secs: u64,
    },
    ResolveSocketOwner {
        transport: SocketTransport,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    },
    ResetExistingConnection {
        request: ResetRequest,
    },
    LocalUninstallCleanup {
        app_bundle_path: String,
        remove_from_keychain: bool,
    },
}

/// Response returned by `adshield-helper`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelperResponse {
    HandshakeOk {
        protocol_major: u16,
        protocol_minor: u16,
        helper_version: String,
    },
    CaStatus {
        status: RootCaStatus,
    },
    CaRemoved {
        removed_any: bool,
    },
    IntermediateCaIssued {
        intermediate_cert_b64: String,
        root_cert_b64: String,
        key_pkcs8_b64: String,
        ttl_secs: u64,
    },
    SocketOwner {
        owner: Option<ResolvedSocketOwner>,
    },
    ConnectionResetOk,
    UninstallCompleted {
        outcome: LocalUninstallOutcome,
    },
    Error {
        message: String,
    },
}

/// Outcome of pure local uninstall cleanup (100% offline, zero telemetry/phone-home).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUninstallOutcome {
    pub app_still_present: bool,
    pub ca_removed: bool,
    pub helper_dir_cleaned: bool,
    /// Always `false`: permanently guarantees AdShield NEVER sends uninstall telemetry.
    pub network_telemetry_sent: bool,
}

/// Performs pure local cleanup when `/Applications/AdShield.app` has been removed by the user.
///
/// Never performs any HTTP/DNS/network request (permanently resolving Ch 17.12).
///
/// # Errors
///
/// Returns [`HelperError`] on filesystem error.
pub fn perform_local_uninstall_cleanup(
    app_bundle_path: &Path,
    ca_store: &RootCaStore,
    remove_from_keychain: bool,
) -> Result<LocalUninstallOutcome, HelperError> {
    if app_bundle_path.exists() {
        return Ok(LocalUninstallOutcome {
            app_still_present: true,
            ca_removed: false,
            helper_dir_cleaned: false,
            network_telemetry_sent: false,
        });
    }

    let ca_removed = ca_store.remove_all(remove_from_keychain)?;
    let mut helper_dir_cleaned = false;
    if ca_store.ca_dir().exists() {
        let _ = std::fs::remove_dir_all(ca_store.ca_dir());
        helper_dir_cleaned = !ca_store.ca_dir().exists();
    }

    Ok(LocalUninstallOutcome {
        app_still_present: false,
        ca_removed,
        helper_dir_cleaned,
        network_telemetry_sent: false,
    })
}

/// Stateful helper service handling audited requests from Main App and SysExt.
#[derive(Debug)]
pub struct HelperService {
    policy: AuditTokenPolicy,
    ca_store: RootCaStore,
}

impl HelperService {
    /// Creates a new [`HelperService`] enforcing `policy` over `ca_store`.
    #[must_use]
    pub const fn new(policy: AuditTokenPolicy, ca_store: RootCaStore) -> Self {
        Self { policy, ca_store }
    }

    /// Authenticates `caller` and dispatches `req`.
    pub fn handle_request(&self, caller: &AuditIdentity, req: HelperRequest) -> HelperResponse {
        match self.dispatch(caller, req) {
            Ok(resp) => resp,
            Err(err) => HelperResponse::Error {
                message: err.to_string(),
            },
        }
    }

    fn dispatch(
        &self,
        caller: &AuditIdentity,
        req: HelperRequest,
    ) -> Result<HelperResponse, HelperError> {
        match req {
            HelperRequest::Handshake { handshake } => {
                self.policy.verify(caller)?;
                let server_hs = XpcHandshake::current("com.adshield.app.helper");
                if !server_hs.is_compatible_with(&handshake) {
                    return Err(HelperError::IncompatibleProtocol {
                        caller: handshake.protocol_major,
                        server: IPC_PROTOCOL_MAJOR,
                    });
                }
                Ok(HelperResponse::HandshakeOk {
                    protocol_major: IPC_PROTOCOL_MAJOR,
                    protocol_minor: IPC_PROTOCOL_MINOR,
                    helper_version: env!("CARGO_PKG_VERSION").to_owned(),
                })
            }
            HelperRequest::GetCaStatus => {
                self.policy.verify(caller)?;
                Ok(HelperResponse::CaStatus {
                    status: self.ca_store.status(),
                })
            }
            HelperRequest::InstallRootCa {
                install_in_keychain,
            } => {
                self.policy.verify(caller)?;
                let status = self.ca_store.ensure_installed(install_in_keychain)?;
                Ok(HelperResponse::CaStatus { status })
            }
            HelperRequest::RemoveRootCa {
                remove_from_keychain,
            } => {
                self.policy.verify(caller)?;
                let removed_any = self.ca_store.remove_all(remove_from_keychain)?;
                Ok(HelperResponse::CaRemoved { removed_any })
            }
            HelperRequest::MintIntermediateCa { ttl_secs } => {
                // Strictly restricted to root SysExt! Main App cannot pull intermediate private keys.
                self.policy.verify_sysext_only(caller)?;
                let bundle = self.ca_store.mint_ephemeral_intermediate(ttl_secs)?;
                let b64 = base64::engine::general_purpose::STANDARD;
                Ok(HelperResponse::IntermediateCaIssued {
                    intermediate_cert_b64: b64.encode(&bundle.intermediate_cert_der),
                    root_cert_b64: b64.encode(&bundle.root_cert_der),
                    key_pkcs8_b64: b64.encode(bundle.key_pkcs8_der.as_slice()),
                    ttl_secs: bundle.ttl_secs,
                })
            }
            HelperRequest::ResolveSocketOwner {
                transport,
                local,
                remote,
            } => {
                self.policy.verify(caller)?;
                Ok(HelperResponse::SocketOwner {
                    owner: resolve_socket_owner(transport, local, remote),
                })
            }
            HelperRequest::ResetExistingConnection { request } => {
                self.policy.verify_sysext_only(caller)?;
                reset_existing_connection(&request)?;
                Ok(HelperResponse::ConnectionResetOk)
            }
            HelperRequest::LocalUninstallCleanup {
                app_bundle_path,
                remove_from_keychain,
            } => {
                self.policy.verify(caller)?;
                let outcome = perform_local_uninstall_cleanup(
                    &PathBuf::from(app_bundle_path),
                    &self.ca_store,
                    remove_from_keychain,
                )?;
                Ok(HelperResponse::UninstallCompleted { outcome })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Length-Prefixed Audited IPC Transport Loop (Unix Domain Socket / Launchd)
// ---------------------------------------------------------------------------

/// Reads one 4-byte big-endian length-prefixed JSON [`HelperRequest`] frame.
/// Returns `Ok(None)` on clean EOF.
///
/// # Errors
///
/// Returns [`HelperError::Io`] on truncated frames, oversize frames, or invalid JSON.
pub async fn read_framed_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<HelperRequest>, HelperError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(HelperError::Io(err)),
    }
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_IPC_FRAME_BYTES {
        return Err(HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid IPC frame size: {frame_len}"),
        )));
    }
    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;
    serde_json::from_slice::<HelperRequest>(&payload)
        .map(Some)
        .map_err(|err| {
            HelperError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("malformed HelperRequest JSON: {err}"),
            ))
        })
}

/// Writes one 4-byte big-endian length-prefixed JSON [`HelperResponse`] frame.
///
/// # Errors
///
/// Returns [`HelperError::Io`] on serialization or write failure.
pub async fn write_framed_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &HelperResponse,
) -> Result<(), HelperError> {
    let payload = serde_json::to_vec(resp).map_err(|err| {
        HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            err.to_string(),
        ))
    })?;
    let len = u32::try_from(payload.len()).map_err(|_| {
        HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "response frame exceeds u32 length",
        ))
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Sends one framed [`HelperRequest`] and reads back the framed [`HelperResponse`].
///
/// # Errors
///
/// Returns [`HelperError::Io`] on transport or framing failure.
pub async fn send_framed_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &HelperRequest,
) -> Result<HelperResponse, HelperError> {
    let payload = serde_json::to_vec(req).map_err(|err| {
        HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            err.to_string(),
        ))
    })?;
    let len = u32::try_from(payload.len()).map_err(|_| {
        HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request frame exceeds u32 length",
        ))
    })?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let mut resp_len_buf = [0u8; 4];
    stream.read_exact(&mut resp_len_buf).await?;
    let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_IPC_FRAME_BYTES {
        return Err(HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid IPC response size: {resp_len}"),
        )));
    }
    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).await?;
    serde_json::from_slice::<HelperResponse>(&resp_buf).map_err(|err| {
        HelperError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed HelperResponse JSON: {err}"),
        ))
    })
}

/// Resolves the verified [`AuditIdentity`] of an incoming Unix domain socket peer.
#[cfg(unix)]
pub trait PeerIdentityResolver: Send + Sync {
    /// Extracts verified peer identity from `stream`.
    ///
    /// # Errors
    ///
    /// Returns [`HelperError::Unauthorized`] if kernel/code-signing peer identity cannot be verified.
    fn resolve_peer(&self, stream: &tokio::net::UnixStream) -> Result<AuditIdentity, HelperError>;
}

/// Production macOS kernel peer authenticator extracting `getpeereid` + `LOCAL_PEERTOKEN`
/// (`audit_token_t`) and validating via `Security.framework` `SecCodeCopyGuestWithAttributes`.
#[cfg(unix)]
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelPeerIdentityResolver;

#[cfg(unix)]
impl PeerIdentityResolver for KernelPeerIdentityResolver {
    fn resolve_peer(&self, stream: &tokio::net::UnixStream) -> Result<AuditIdentity, HelperError> {
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            macos_peer_audit::resolve_unix_peer_audit_identity(stream.as_raw_fd())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = stream;
            Err(HelperError::Unauthorized(
                "macOS audit_token code-signing verification is unavailable on this OS".into(),
            ))
        }
    }
}

/// Serves an already-bound Unix domain socket listener, authenticating every accepted peer via
/// `resolver` and dispatching framed [`HelperRequest`]s through `service` until `shutdown` fires.
///
/// # Errors
///
/// Returns [`HelperError::Io`] on fatal listener errors.
#[cfg(unix)]
pub async fn serve_unix_listener(
    listener: tokio::net::UnixListener,
    service: Arc<HelperService>,
    resolver: Arc<dyn PeerIdentityResolver>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), HelperError> {
    let concurrency = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS));

    loop {
        let permit = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            acquired = Arc::clone(&concurrency).acquire_owned() => {
                match acquired {
                    Ok(p) => p,
                    Err(_) => break,
                }
            }
        };

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut stream, _addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(HelperError::Io(err));
                    }
                };
                let svc = Arc::clone(&service);
                let res = Arc::clone(&resolver);
                tokio::spawn(async move {
                    let _permit = permit;
                    let caller = match res.resolve_peer(&stream) {
                        Ok(id) => id,
                        Err(err) => {
                            let _ = write_framed_response(
                                &mut stream,
                                &HelperResponse::Error {
                                    message: err.to_string(),
                                },
                            )
                            .await;
                            return;
                        }
                    };
                    loop {
                        let req_res = tokio::time::timeout(
                            IPC_READ_IDLE_TIMEOUT,
                            read_framed_request(&mut stream),
                        )
                        .await;
                        let req = match req_res {
                            Ok(Ok(Some(req))) => req,
                            Ok(Ok(None)) | Err(_) => break,
                            Ok(Err(err)) => {
                                let _ = write_framed_response(
                                    &mut stream,
                                    &HelperResponse::Error {
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                break;
                            }
                        };
                        let resp = svc.handle_request(&caller, req);
                        if write_framed_response(&mut stream, &resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    }

    Ok(())
}

/// Binds a Unix domain socket at `socket_path` (with `0660` permissions, removing any stale
/// socket file first), serves audited requests until `shutdown` triggers, and cleans up on exit.
///
/// # Errors
///
/// Returns [`HelperError::Io`] if directory creation, binding, or listener serving fails.
#[cfg(unix)]
pub async fn run_unix_ipc_server(
    socket_path: &Path,
    service: Arc<HelperService>,
    resolver: Arc<dyn PeerIdentityResolver>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), HelperError> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = tokio::net::UnixListener::bind(socket_path)?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));

    let res = serve_unix_listener(listener, service, resolver, shutdown).await;
    let _ = std::fs::remove_file(socket_path);
    res
}

#[cfg(target_os = "macos")]
mod macos_peer_audit {
    use std::{
        ffi::{CStr, c_char, c_int, c_void},
        os::fd::RawFd,
    };

    use crate::{HelperError, ipc_server::AuditIdentity};

    const SOL_LOCAL: c_int = 0;
    const LOCAL_PEERPID: c_int = 0x002;
    const LOCAL_PEERTOKEN: c_int = 0x006;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type SecCodeRef = *const c_void;
    type SecStaticCodeRef = *const c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFNumberCreate(
            allocator: CFAllocatorRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> bool;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> bool;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: CFStringRef;
        static kSecGuestAttributePid: CFStringRef;
        static kSecCodeInfoTeamIdentifier: CFStringRef;
        static kSecCodeInfoIdentifier: CFStringRef;
        static kSecCodeInfoFlags: CFStringRef;

        fn SecCodeCopyGuestWithAttributes(
            host: SecCodeRef,
            attributes: CFDictionaryRef,
            flags: u32,
            guest: *mut SecCodeRef,
        ) -> i32;
        fn SecCodeCopyStaticCode(
            code: SecCodeRef,
            flags: u32,
            static_code: *mut SecStaticCodeRef,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: SecStaticCodeRef,
            flags: u32,
            information: *mut CFDictionaryRef,
        ) -> i32;
    }

    struct CfGuard(CFTypeRef);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation object created/copied by us.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string_to_rust(cf_str: CFStringRef) -> Option<String> {
        if cf_str.is_null() {
            return None;
        }
        let mut buf = [0u8; 512];
        // SAFETY: `cf_str` is non-null and `buf` is a writable 512-byte C-string buffer.
        let ok = unsafe {
            CFStringGetCString(
                cf_str,
                buf.as_mut_ptr().cast(),
                isize::try_from(buf.len()).unwrap_or(512),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if !ok {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if nul >= buf.len() {
            return None;
        }
        CStr::from_bytes_with_nul(&buf[..=nul])
            .ok()
            .and_then(|c| c.to_str().ok())
            .map(str::to_owned)
    }

    pub(crate) fn resolve_unix_peer_audit_identity(
        fd: RawFd,
    ) -> Result<AuditIdentity, HelperError> {
        let mut uid: libc::uid_t = u32::MAX;
        let mut gid: libc::gid_t = u32::MAX;
        // SAFETY: `fd` is a valid open Unix socket descriptor; `uid`/`gid` are writable out-params.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(HelperError::Unauthorized(
                "getpeereid failed on incoming Unix IPC socket".into(),
            ));
        }

        // Prefer kernel `audit_token_t` (32 bytes via `LOCAL_PEERTOKEN`, immune to PID reuse),
        // falling back to `LOCAL_PEERPID` if the OS declines token retrieval.
        let mut token = [0u32; 8];
        let mut token_len = libc::socklen_t::try_from(std::mem::size_of_val(&token)).unwrap_or(32);
        // SAFETY: Valid socket `fd` and writable 32-byte `token` buffer.
        let got_token = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERTOKEN,
                (&mut token as *mut [u32; 8]).cast(),
                &mut token_len,
            )
        } == 0
            && token_len as usize == std::mem::size_of_val(&token);

        let guest_attrs: CfGuard = if got_token {
            // SAFETY: Valid CoreFoundation constructors for audit-token dictionary.
            unsafe {
                let data = CFDataCreate(
                    std::ptr::null(),
                    token.as_ptr().cast(),
                    isize::try_from(std::mem::size_of_val(&token)).unwrap_or(32),
                );
                let _data_guard = CfGuard(data);
                let key = kSecGuestAttributeAudit;
                let dict = CFDictionaryCreate(
                    std::ptr::null(),
                    &key,
                    &data,
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CfGuard(dict)
            }
        } else {
            let mut pid: libc::pid_t = 0;
            let mut pid_len = libc::socklen_t::try_from(std::mem::size_of_val(&pid)).unwrap_or(4);
            // SAFETY: Valid socket `fd` and writable `pid` buffer.
            if unsafe {
                libc::getsockopt(
                    fd,
                    SOL_LOCAL,
                    LOCAL_PEERPID,
                    (&mut pid as *mut libc::pid_t).cast(),
                    &mut pid_len,
                )
            } != 0
                || pid <= 0
            {
                return Err(HelperError::Unauthorized(
                    "unable to obtain kernel peer audit token or PID".into(),
                ));
            }
            // SAFETY: Valid CoreFoundation constructors for PID dictionary.
            unsafe {
                let num = CFNumberCreate(
                    std::ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&pid as *const libc::pid_t).cast(),
                );
                let _num_guard = CfGuard(num);
                let key = kSecGuestAttributePid;
                let dict = CFDictionaryCreate(
                    std::ptr::null(),
                    &key,
                    &num,
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CfGuard(dict)
            }
        };

        if guest_attrs.0.is_null() {
            return Err(HelperError::Unauthorized(
                "failed to allocate SecCode guest attributes dictionary".into(),
            ));
        }

        let mut guest_code: SecCodeRef = std::ptr::null();
        // SAFETY: `guest_attrs.0` is a valid CFDictionary; `guest_code` receives retained SecCodeRef.
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(std::ptr::null(), guest_attrs.0, 0, &mut guest_code)
        };
        let _guest_guard = CfGuard(guest_code);
        if status != 0 || guest_code.is_null() {
            return Err(HelperError::Unauthorized(format!(
                "SecCodeCopyGuestWithAttributes failed (OSStatus {status})"
            )));
        }

        let mut static_code: SecStaticCodeRef = std::ptr::null();
        // SAFETY: `guest_code` is a valid SecCodeRef.
        let s_status = unsafe { SecCodeCopyStaticCode(guest_code, 0, &mut static_code) };
        let _static_guard = CfGuard(static_code);
        if s_status != 0 || static_code.is_null() {
            return Err(HelperError::Unauthorized(format!(
                "SecCodeCopyStaticCode failed (OSStatus {s_status})"
            )));
        }

        let mut info_dict: CFDictionaryRef = std::ptr::null();
        // SAFETY: `static_code` is a valid `SecStaticCodeRef`; `kSecCSSigningInformation` (1 << 1)
        // retrieves Team ID, Signing ID, and CS flags without expensive bundle content hashing.
        let info_status = unsafe {
            SecCodeCopySigningInformation(static_code, K_SEC_CS_SIGNING_INFORMATION, &mut info_dict)
        };
        let _info_guard = CfGuard(info_dict);
        if info_status != 0 || info_dict.is_null() {
            return Err(HelperError::Unauthorized(format!(
                "SecCodeCopySigningInformation failed (OSStatus {info_status})"
            )));
        }

        // SAFETY: `info_dict` is a valid CFDictionaryRef returned by `SecCodeCopySigningInformation`.
        let (team_id, signing_id, cs_flags) = unsafe {
            let team_val = CFDictionaryGetValue(info_dict, kSecCodeInfoTeamIdentifier);
            let id_val = CFDictionaryGetValue(info_dict, kSecCodeInfoIdentifier);
            let flags_val = CFDictionaryGetValue(info_dict, kSecCodeInfoFlags);
            let mut flags_i64: i64 = 0;
            let got_flags = !flags_val.is_null()
                && CFNumberGetValue(
                    flags_val,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut flags_i64 as *mut i64).cast(),
                );
            let flags_u32 = if got_flags {
                u32::try_from(flags_i64).unwrap_or(0)
            } else {
                0
            };
            (
                cf_string_to_rust(team_val).unwrap_or_default(),
                cf_string_to_rust(id_val).unwrap_or_default(),
                flags_u32,
            )
        };

        Ok(AuditIdentity {
            team_id,
            signing_id,
            code_signing_flags: cs_flags,
            uid,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::conn_reset::build_ipv4_tcp_rst_packet;
    use crate::proc_resolver::parse_xinpgen_header_len;

    #[test]
    fn helper_enforces_audit_policy_0600_ca_isolation_sysext_only_intermediate_and_local_uninstall()
    {
        let tmp = std::env::temp_dir().join(format!("adshield-helper-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ca_dir = tmp.join("ca");
        let fake_app = tmp.join("AdShield.app");
        std::fs::create_dir_all(&fake_app).unwrap();

        let policy = AuditTokenPolicy::adshield_default("TEAM123456");
        let service = HelperService::new(policy, RootCaStore::new(&ca_dir));

        let main_app = AuditIdentity {
            team_id: "TEAM123456".to_owned(),
            signing_id: "com.adshield.app".to_owned(),
            code_signing_flags: CS_RUNTIME_FLAG,
            uid: 501,
        };
        let sysext = AuditIdentity {
            team_id: "TEAM123456".to_owned(),
            signing_id: "com.adshield.app.network-extension".to_owned(),
            code_signing_flags: CS_RUNTIME_FLAG,
            uid: 0,
        };
        let rogue = AuditIdentity {
            team_id: "EVIL999999".to_owned(),
            signing_id: "com.adshield.app".to_owned(),
            code_signing_flags: CS_RUNTIME_FLAG,
            uid: 501,
        };

        // 1. Rogue caller rejected immediately.
        assert!(matches!(
            service.handle_request(&rogue, HelperRequest::GetCaStatus),
            HelperResponse::Error { .. }
        ));

        // 2. Handshake uses semantic protocol major version (NOT CFBundleVersion!).
        let hs = service.handle_request(
            &main_app,
            HelperRequest::Handshake {
                handshake: XpcHandshake::current("com.adshield.app"),
            },
        );
        assert!(matches!(hs, HelperResponse::HandshakeOk { .. }));

        // 3. Install Root CA on disk (without touching host System.keychain in unit tests)
        let installed = service.handle_request(
            &main_app,
            HelperRequest::InstallRootCa {
                install_in_keychain: false,
            },
        );
        assert!(matches!(
            installed,
            HelperResponse::CaStatus {
                status: RootCaStatus {
                    installed_on_disk: true,
                    ..
                }
            }
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&ca_dir).unwrap().permissions().mode() & 0o777;
            let key_mode = std::fs::metadata(ca_dir.join("root_ca.key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "CA dir must be 0700");
            assert_eq!(key_mode, 0o600, "Root CA private key must be 0600");
        }

        // 4. Main App (non-root) MUST NOT be allowed to pull ephemeral Intermediate CA private keys!
        assert!(matches!(
            service.handle_request(
                &main_app,
                HelperRequest::MintIntermediateCa { ttl_secs: 86400 }
            ),
            HelperResponse::Error { .. }
        ));

        // 5. Root SysExt succeeds and receives valid 24h Intermediate CA DER + PKCS#8 key.
        let minted = service.handle_request(
            &sysext,
            HelperRequest::MintIntermediateCa { ttl_secs: 86400 },
        );
        assert!(matches!(
            minted,
            HelperResponse::IntermediateCaIssued {
                ttl_secs: 86400,
                ..
            }
        ));

        // 6. Local uninstall cleanup does nothing while app exists; wipes CA locally with ZERO telemetry once removed!
        let still_there =
            perform_local_uninstall_cleanup(&fake_app, &RootCaStore::new(&ca_dir), false).unwrap();
        assert!(still_there.app_still_present);
        assert!(!still_there.network_telemetry_sent);

        std::fs::remove_dir_all(&fake_app).unwrap();
        let cleaned =
            perform_local_uninstall_cleanup(&fake_app, &RootCaStore::new(&ca_dir), false).unwrap();
        assert!(!cleaned.app_still_present);
        assert!(cleaned.ca_removed);
        assert!(!cleaned.network_telemetry_sent);

        // 7. Verify TCP RST packet checksum + pcblist_n header validation.
        let rst = build_ipv4_tcp_rst_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            54321,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
            0x1234_5678,
        );
        assert_eq!(rst[0], 0x45);
        assert_eq!(rst[9], 6);
        assert_eq!(rst[33], 0x04); // RST flag
        assert_eq!(crate::conn_reset::internet_checksum(&rst[0..20]), 0);
        assert!(
            reset_existing_connection(&ResetRequest {
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
                remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                seq_num: 1,
                ack_num: 1,
                explicitly_authorized: false,
            })
            .is_err()
        );

        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&(24u32).to_ne_bytes());
        assert_eq!(parse_xinpgen_header_len(&hdr), Some(24));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_ipc_server_loop_authenticates_and_serves_framed_requests_until_shutdown() {
        struct FixedPeerResolver(parking_lot::Mutex<AuditIdentity>);
        impl PeerIdentityResolver for FixedPeerResolver {
            fn resolve_peer(
                &self,
                _stream: &tokio::net::UnixStream,
            ) -> Result<AuditIdentity, HelperError> {
                Ok(self.0.lock().clone())
            }
        }

        let tmp = std::env::temp_dir().join(format!("adshield-helper-ipc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ca_dir = tmp.join("ca");
        let sock_path = tmp.join("helper.sock");

        let service = Arc::new(HelperService::new(
            AuditTokenPolicy::adshield_default("TEAM987654"),
            RootCaStore::new(&ca_dir),
        ));
        let main_app = AuditIdentity {
            team_id: "TEAM987654".to_owned(),
            signing_id: "com.adshield.app".to_owned(),
            code_signing_flags: CS_RUNTIME_FLAG,
            uid: 501,
        };
        let sysext = AuditIdentity {
            team_id: "TEAM987654".to_owned(),
            signing_id: "com.adshield.app.network-extension".to_owned(),
            code_signing_flags: CS_RUNTIME_FLAG,
            uid: 0,
        };
        let resolver = Arc::new(FixedPeerResolver(parking_lot::Mutex::new(main_app)));

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_sock = sock_path.clone();
        let srv_res: Arc<dyn PeerIdentityResolver> = resolver.clone();
        let server_task = tokio::spawn(async move {
            run_unix_ipc_server(&srv_sock, service, srv_res, shutdown_rx).await
        });

        // Wait briefly for socket creation.
        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock_path.exists(), "helper IPC socket must be bound");

        // 1. Main app connects: Handshake + InstallRootCa succeed, MintIntermediateCa denied!
        let mut client1 = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let hs = send_framed_request(
            &mut client1,
            &HelperRequest::Handshake {
                handshake: XpcHandshake::current("com.adshield.app"),
            },
        )
        .await
        .unwrap();
        assert!(matches!(hs, HelperResponse::HandshakeOk { .. }));

        let installed = send_framed_request(
            &mut client1,
            &HelperRequest::InstallRootCa {
                install_in_keychain: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            installed,
            HelperResponse::CaStatus {
                status: RootCaStatus {
                    installed_on_disk: true,
                    ..
                }
            }
        ));

        let denied = send_framed_request(
            &mut client1,
            &HelperRequest::MintIntermediateCa { ttl_secs: 3600 },
        )
        .await
        .unwrap();
        assert!(matches!(denied, HelperResponse::Error { .. }));
        drop(client1);

        // 2. Root SysExt connects: MintIntermediateCa succeeds!
        *resolver.0.lock() = sysext;
        let mut client2 = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let minted = send_framed_request(
            &mut client2,
            &HelperRequest::MintIntermediateCa { ttl_secs: 7200 },
        )
        .await
        .unwrap();
        assert!(matches!(
            minted,
            HelperResponse::IntermediateCaIssued { ttl_secs: 7200, .. }
        ));
        drop(client2);

        // 3. Shutdown cleanly removes socket file.
        shutdown_tx.send(true).unwrap();
        server_task.await.unwrap().unwrap();
        assert!(
            !sock_path.exists(),
            "socket must be removed on clean shutdown"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
