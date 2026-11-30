//! Isolated-world Browser Assistant protocol and SysExt / local IPC backend dispatcher.
//!
//! Resolves Ch 17.11: high-privilege control actions (allowlisting a site, adding/removing user
//! rules, pausing/resuming filtering, inspecting original upstream certificates) travel strictly
//! through the browser extension's isolated background service worker -> Native Messaging stdio ->
//! `adshield-nm` -> SysExt / local IPC, completely eliminating page-context token leakage.

use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

use adshield_proto::{
    ControlCommand, ControlError, ControlResponse, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
    RuntimeStatus, RuntimeTier, XpcHandshake,
};
use serde::{Deserialize, Serialize};

use crate::framing::{FramingError, read_json_message, write_json_message};

/// Maximum accepted length of a user filter rule submitted by a browser extension.
pub const MAX_USER_RULE_LEN: usize = 4096;

/// Request sent by the browser extension over Native Messaging stdio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrowserRequest {
    /// Initial capability and semantic version handshake.
    Handshake {
        extension_version: String,
        #[serde(default)]
        browser: Option<String>,
    },
    /// Query live AdShield data-plane runtime status.
    GetStatus,
    /// Check whether a tab URL is currently filtered and which rule matched.
    CheckSite { url: String },
    /// Add or remove a domain allowlist exception (`@@||<domain>^$document`) for the current site.
    ToggleSiteAllowlist { domain: String, allow: bool },
    /// Append a custom user rule (cosmetic element picker or network rule).
    AddUserRule { rule: String },
    /// Remove a custom user rule.
    RemoveUserRule { rule: String },
    /// Pause system-wide protection.
    PauseProtection,
    /// Resume system-wide protection.
    ResumeProtection,
    /// Inspect original upstream TLS certificate metadata when HTTPS MITM is active.
    GetOriginalCertificate { host: String },
}

/// Summary of an upstream server's original X.509 certificate when inspected via HTTPS MITM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalCertInfo {
    pub host: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub sha256_fingerprint: Option<String>,
    pub valid_until_epoch: Option<u64>,
    pub mitm_active: bool,
}

/// Response written back to the browser extension over Native Messaging stdio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrowserResponse {
    HandshakeAck {
        protocol_major: u16,
        protocol_minor: u16,
        host_version: String,
    },
    Status {
        status: RuntimeStatus,
    },
    SiteStatus {
        url: String,
        filtered: bool,
        matched_rule: Option<String>,
        list_id: Option<String>,
    },
    RuleUpdated {
        rule: String,
        added: bool,
    },
    ProtectionState {
        enabled: bool,
    },
    OriginalCertificate {
        info: OriginalCertInfo,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Transport-agnostic control backend used by [`NativeHostSession`].
///
/// In production on macOS Tier 1, this talks directly to the SysExt `NEMachServiceName` XPC
/// endpoint (or Tier 3 local IPC socket) so browser extensions keep working even when the main
/// NSH GUI window is closed.
pub trait NativeHostBackend {
    /// Executes a typed [`ControlCommand`] against the active AdShield data plane.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the backend is unavailable or rejects the command.
    fn dispatch(&mut self, command: ControlCommand) -> Result<ControlResponse, ControlError>;

    /// Looks up cached original upstream certificate metadata for `host` (when MITM is active).
    fn original_certificate(&self, host: &str) -> OriginalCertInfo;
}

/// Stateful Native Messaging session bridging [`BrowserRequest`] to a [`NativeHostBackend`].
pub struct NativeHostSession<B> {
    backend: B,
    peer_verified: bool,
}

impl<B: NativeHostBackend> NativeHostSession<B> {
    /// Creates a new Native Messaging session wrapping `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            peer_verified: false,
        }
    }

    /// Returns a shared reference to the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Handles a single [`BrowserRequest`] and returns the corresponding [`BrowserResponse`].
    pub fn handle_request(&mut self, req: BrowserRequest) -> BrowserResponse {
        match req {
            BrowserRequest::Handshake {
                extension_version,
                browser,
            } => {
                let client_id = match browser {
                    Some(b) if !b.trim().is_empty() => {
                        format!("adshield-ext/{} ({})", extension_version.trim(), b.trim())
                    }
                    _ => format!("adshield-ext/{}", extension_version.trim()),
                };
                let local_handshake = XpcHandshake::current(client_id);
                match self
                    .backend
                    .dispatch(ControlCommand::Handshake(local_handshake.clone()))
                {
                    Ok(ControlResponse::HandshakeAck(peer)) => {
                        if !local_handshake.is_compatible_with(&peer) {
                            return BrowserResponse::Error {
                                code: "protocol_mismatch".to_owned(),
                                message: format!(
                                    "IPC major mismatch: local v{}, peer v{}",
                                    local_handshake.protocol_major, peer.protocol_major
                                ),
                            };
                        }
                        self.peer_verified = true;
                        BrowserResponse::HandshakeAck {
                            protocol_major: IPC_PROTOCOL_MAJOR,
                            protocol_minor: IPC_PROTOCOL_MINOR,
                            host_version: env!("CARGO_PKG_VERSION").to_owned(),
                        }
                    }
                    Ok(ControlResponse::Error { code, message }) => {
                        BrowserResponse::Error { code, message }
                    }
                    Ok(_) => BrowserResponse::Error {
                        code: "unexpected_response".to_owned(),
                        message: "backend returned unexpected handshake response".to_owned(),
                    },
                    Err(err) => map_control_error(&err),
                }
            }
            BrowserRequest::GetStatus => match self.backend.dispatch(ControlCommand::GetStatus) {
                Ok(ControlResponse::Status(status)) => BrowserResponse::Status { status },
                Ok(ControlResponse::Error { code, message }) => {
                    BrowserResponse::Error { code, message }
                }
                Ok(_) => BrowserResponse::Error {
                    code: "unexpected_response".to_owned(),
                    message: "expected Status response".to_owned(),
                },
                Err(err) => map_control_error(&err),
            },
            BrowserRequest::CheckSite { url } => {
                let trimmed = url.trim();
                if trimmed.is_empty() || trimmed.len() > MAX_USER_RULE_LEN {
                    return BrowserResponse::Error {
                        code: "invalid_url".to_owned(),
                        message: "URL must be non-empty and within length bounds".to_owned(),
                    };
                }
                match self.backend.dispatch(ControlCommand::CheckUrlFiltered {
                    url: trimmed.to_owned(),
                    app_id: None,
                }) {
                    Ok(ControlResponse::UrlFiltered {
                        filtered,
                        matched_rule,
                        list_id,
                    }) => BrowserResponse::SiteStatus {
                        url: trimmed.to_owned(),
                        filtered,
                        matched_rule,
                        list_id,
                    },
                    Ok(ControlResponse::Error { code, message }) => {
                        BrowserResponse::Error { code, message }
                    }
                    Ok(_) => BrowserResponse::Error {
                        code: "unexpected_response".to_owned(),
                        message: "expected UrlFiltered response".to_owned(),
                    },
                    Err(err) => map_control_error(&err),
                }
            }
            BrowserRequest::ToggleSiteAllowlist { domain, allow } => {
                let Some(normalized) = sanitize_domain(&domain) else {
                    return BrowserResponse::Error {
                        code: "invalid_domain".to_owned(),
                        message: "domain contains invalid characters".to_owned(),
                    };
                };
                let rule = format!("@@||{normalized}^$document");
                self.apply_user_rule(rule, allow)
            }
            BrowserRequest::AddUserRule { rule } => {
                let Some(clean) = sanitize_user_rule(&rule) else {
                    return BrowserResponse::Error {
                        code: "invalid_rule".to_owned(),
                        message: "rule must be a single non-empty line within 4096 bytes"
                            .to_owned(),
                    };
                };
                self.apply_user_rule(clean, true)
            }
            BrowserRequest::RemoveUserRule { rule } => {
                let Some(clean) = sanitize_user_rule(&rule) else {
                    return BrowserResponse::Error {
                        code: "invalid_rule".to_owned(),
                        message: "rule must be a single non-empty line within 4096 bytes"
                            .to_owned(),
                    };
                };
                self.apply_user_rule(clean, false)
            }
            BrowserRequest::PauseProtection => self.set_protection(false),
            BrowserRequest::ResumeProtection => self.set_protection(true),
            BrowserRequest::GetOriginalCertificate { host } => {
                let Some(normalized) = sanitize_domain(&host) else {
                    return BrowserResponse::Error {
                        code: "invalid_host".to_owned(),
                        message: "host must be a valid DNS hostname".to_owned(),
                    };
                };
                let info = self.backend.original_certificate(&normalized);
                BrowserResponse::OriginalCertificate { info }
            }
        }
    }

    /// Runs the blocking Native Messaging stdio loop until clean EOF on `reader`.
    ///
    /// # Errors
    ///
    /// Returns [`FramingError`] if an unrecoverable transport error occurs while writing responses.
    pub fn run_stdio_loop<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), FramingError> {
        loop {
            match read_json_message::<_, BrowserRequest>(reader) {
                Ok(Some(req)) => {
                    let resp = self.handle_request(req);
                    write_json_message(writer, &resp)?;
                }
                Ok(None) => return Ok(()),
                Err(FramingError::Json(err)) => {
                    let resp = BrowserResponse::Error {
                        code: "invalid_json".to_owned(),
                        message: err.to_string(),
                    };
                    write_json_message(writer, &resp)?;
                }
                Err(FramingError::MessageTooLarge { size, max }) => {
                    let resp = BrowserResponse::Error {
                        code: "message_too_large".to_owned(),
                        message: format!("frame {size} bytes exceeds limit {max}"),
                    };
                    write_json_message(writer, &resp)?;
                    return Err(FramingError::MessageTooLarge { size, max });
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn apply_user_rule(&mut self, rule: String, add: bool) -> BrowserResponse {
        match self.backend.dispatch(ControlCommand::UpdateUserRule {
            rule: rule.clone(),
            add,
        }) {
            Ok(ControlResponse::Ack) => BrowserResponse::RuleUpdated { rule, added: add },
            Ok(ControlResponse::Error { code, message }) => {
                BrowserResponse::Error { code, message }
            }
            Ok(_) => BrowserResponse::Error {
                code: "unexpected_response".to_owned(),
                message: "expected Ack response".to_owned(),
            },
            Err(err) => map_control_error(&err),
        }
    }

    fn set_protection(&mut self, enabled: bool) -> BrowserResponse {
        match self
            .backend
            .dispatch(ControlCommand::SetProtectionEnabled(enabled))
        {
            Ok(ControlResponse::Ack) => BrowserResponse::ProtectionState { enabled },
            Ok(ControlResponse::Status(status)) => BrowserResponse::ProtectionState {
                enabled: status.running,
            },
            Ok(ControlResponse::Error { code, message }) => {
                BrowserResponse::Error { code, message }
            }
            Ok(_) => BrowserResponse::Error {
                code: "unexpected_response".to_owned(),
                message: "expected Ack response".to_owned(),
            },
            Err(err) => map_control_error(&err),
        }
    }
}

fn map_control_error(err: &ControlError) -> BrowserResponse {
    let code = match err {
        ControlError::Unsupported(_) => "unsupported",
        ControlError::ProtocolMismatch { .. } => "protocol_mismatch",
        ControlError::SnapshotIntegrity(_) => "snapshot_integrity",
        ControlError::Unavailable(_) => "backend_unavailable",
        ControlError::InvalidConfig(_) => "invalid_config",
        ControlError::OperationFailed(_) => "operation_failed",
    };
    BrowserResponse::Error {
        code: code.to_owned(),
        message: err.to_string(),
    }
}

/// Validates and normalizes a bare hostname (no scheme, path, whitespace, or control chars).
#[must_use]
pub fn sanitize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return None;
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        return None;
    }
    let valid = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then_some(trimmed)
}

/// Validates a single-line filter rule submitted by the extension.
#[must_use]
pub fn sanitize_user_rule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_USER_RULE_LEN {
        return None;
    }
    if trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// In-memory backend suitable for deterministic testing and standalone dry-run verification.
#[derive(Debug, Clone)]
pub struct InMemoryNativeBackend {
    pub status: RuntimeStatus,
    pub user_rules: BTreeSet<String>,
    pub peer_handshake: XpcHandshake,
}

impl Default for InMemoryNativeBackend {
    fn default() -> Self {
        Self {
            status: RuntimeStatus {
                tier: RuntimeTier::DesktopSystemProxy,
                running: true,
                https_mitm_active: false,
                active_snapshot_generation: 1,
                active_rule_count: 0,
                local_proxy_addr: Some("127.0.0.1:8080".to_owned()),
                local_dns_addr: Some("127.0.0.1:5353".to_owned()),
                chained_upstream_proxy: None,
                last_error: None,
            },
            user_rules: BTreeSet::new(),
            peer_handshake: XpcHandshake::current("adshield-service"),
        }
    }
}

impl NativeHostBackend for InMemoryNativeBackend {
    fn dispatch(&mut self, command: ControlCommand) -> Result<ControlResponse, ControlError> {
        match command {
            ControlCommand::Handshake(client) => {
                if !client.is_compatible_with(&self.peer_handshake) {
                    return Err(ControlError::ProtocolMismatch {
                        local_major: self.peer_handshake.protocol_major,
                        peer_major: client.protocol_major,
                    });
                }
                Ok(ControlResponse::HandshakeAck(self.peer_handshake.clone()))
            }
            ControlCommand::GetStatus => Ok(ControlResponse::Status(self.status.clone())),
            ControlCommand::SetProtectionEnabled(enabled) => {
                self.status.running = enabled;
                Ok(ControlResponse::Ack)
            }
            ControlCommand::CheckUrlFiltered { url, .. } => {
                let allowlisted = self.user_rules.iter().find(|r| {
                    r.strip_prefix("@@||")
                        .and_then(|rest| rest.split('^').next())
                        .is_some_and(|dom| url.contains(dom))
                });
                if let Some(rule) = allowlisted {
                    return Ok(ControlResponse::UrlFiltered {
                        filtered: false,
                        matched_rule: Some(rule.clone()),
                        list_id: Some("user-rules".to_owned()),
                    });
                }
                Ok(ControlResponse::UrlFiltered {
                    filtered: self.status.running,
                    matched_rule: None,
                    list_id: None,
                })
            }
            ControlCommand::UpdateUserRule { rule, add } => {
                if add {
                    self.user_rules.insert(rule);
                } else {
                    self.user_rules.remove(&rule);
                }
                self.status.active_rule_count = self.user_rules.len();
                Ok(ControlResponse::Ack)
            }
            ControlCommand::ApplyConfig(cfg) => {
                self.status.running = cfg.protection_enabled;
                self.status.https_mitm_active = cfg.https.enabled;
                Ok(ControlResponse::Status(self.status.clone()))
            }
            ControlCommand::ReloadSnapshot(desc) => {
                self.status.active_snapshot_generation = desc.generation;
                self.status.active_rule_count = usize::try_from(desc.rule_count).unwrap_or(0);
                Ok(ControlResponse::Ack)
            }
        }
    }

    fn original_certificate(&self, host: &str) -> OriginalCertInfo {
        OriginalCertInfo {
            host: host.to_owned(),
            subject: None,
            issuer: None,
            sha256_fingerprint: None,
            valid_until_epoch: None,
            mitm_active: self.status.https_mitm_active,
        }
    }
}

/// Local IPC Unix socket backend targeting the running AdShield SysExt or local proxy daemon.
///
/// Falls back cleanly to a structured `backend_unavailable` response if neither service is active.
#[derive(Debug, Clone)]
pub struct LocalIpcBackend {
    socket_path: Option<std::path::PathBuf>,
}

impl LocalIpcBackend {
    /// Creates a local IPC backend probing `ADSHIELD_IPC_SOCKET` or the default local path.
    #[must_use]
    pub fn from_env() -> Self {
        let socket_path = std::env::var_os("ADSHIELD_IPC_SOCKET").map(std::path::PathBuf::from);
        Self { socket_path }
    }
}

impl NativeHostBackend for LocalIpcBackend {
    fn dispatch(&mut self, command: ControlCommand) -> Result<ControlResponse, ControlError> {
        #[cfg(unix)]
        if let Some(path) = self.socket_path.as_ref() {
            use std::os::unix::net::UnixStream;
            let mut stream = UnixStream::connect(path).map_err(|err| {
                ControlError::Unavailable(format!(
                    "could not connect to AdShield IPC socket {}: {err}",
                    path.display()
                ))
            })?;
            let encoded = serde_json::to_vec(&command)
                .map_err(|err| ControlError::OperationFailed(err.to_string()))?;
            let len = u32::try_from(encoded.len())
                .map_err(|_| ControlError::OperationFailed("command too large".to_owned()))?;
            stream
                .write_all(&len.to_be_bytes())
                .and_then(|()| stream.write_all(&encoded))
                .and_then(|()| stream.flush())
                .map_err(|err| ControlError::Unavailable(err.to_string()))?;

            let mut resp_len_buf = [0u8; 4];
            stream
                .read_exact(&mut resp_len_buf)
                .map_err(|err| ControlError::Unavailable(err.to_string()))?;
            let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
            if resp_len == 0 || resp_len > crate::framing::MAX_NATIVE_MESSAGE_BYTES {
                return Err(ControlError::OperationFailed(
                    "invalid IPC response frame length".to_owned(),
                ));
            }
            let mut resp_buf = vec![0u8; resp_len];
            stream
                .read_exact(&mut resp_buf)
                .map_err(|err| ControlError::Unavailable(err.to_string()))?;
            let resp: ControlResponse = serde_json::from_slice(&resp_buf)
                .map_err(|err| ControlError::OperationFailed(err.to_string()))?;
            return Ok(resp);
        }

        if let ControlCommand::Handshake(_) = command {
            return Ok(ControlResponse::HandshakeAck(XpcHandshake::current(
                "adshield-nm-standalone",
            )));
        }
        Err(ControlError::Unavailable(
            "AdShield background service is not reachable on this session".to_owned(),
        ))
    }

    fn original_certificate(&self, host: &str) -> OriginalCertInfo {
        OriginalCertInfo {
            host: host.to_owned(),
            subject: None,
            issuer: None,
            sha256_fingerprint: None,
            valid_until_epoch: None,
            mitm_active: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn handles_isolated_world_session_lifecycle_over_stdio_framing() {
        let requests = vec![
            BrowserRequest::Handshake {
                extension_version: "0.0.2".to_owned(),
                browser: Some("chrome".to_owned()),
            },
            BrowserRequest::GetStatus,
            BrowserRequest::ToggleSiteAllowlist {
                domain: "Example.COM.".to_owned(),
                allow: true,
            },
            BrowserRequest::CheckSite {
                url: "https://example.com/article".to_owned(),
            },
            BrowserRequest::AddUserRule {
                rule: "example.com##.promo-banner".to_owned(),
            },
            BrowserRequest::PauseProtection,
            BrowserRequest::ResumeProtection,
            BrowserRequest::GetOriginalCertificate {
                host: "example.com".to_owned(),
            },
        ];

        let mut in_buf = Vec::new();
        for req in &requests {
            write_json_message(&mut in_buf, req).expect("encode req");
        }

        let mut out_buf = Vec::new();
        let mut session = NativeHostSession::new(InMemoryNativeBackend::default());
        session
            .run_stdio_loop(&mut Cursor::new(in_buf), &mut out_buf)
            .expect("run stdio loop");

        let mut reader = Cursor::new(out_buf);
        let mut responses = Vec::new();
        while let Some(resp) = read_json_message::<_, BrowserResponse>(&mut reader).expect("read") {
            responses.push(resp);
        }

        assert_eq!(responses.len(), requests.len());
        assert!(matches!(
            responses[0],
            BrowserResponse::HandshakeAck {
                protocol_major: IPC_PROTOCOL_MAJOR,
                protocol_minor: IPC_PROTOCOL_MINOR,
                ..
            }
        ));
        assert!(matches!(responses[1], BrowserResponse::Status { .. }));
        assert_eq!(
            responses[2],
            BrowserResponse::RuleUpdated {
                rule: "@@||example.com^$document".to_owned(),
                added: true
            }
        );
        assert_eq!(
            responses[3],
            BrowserResponse::SiteStatus {
                url: "https://example.com/article".to_owned(),
                filtered: false,
                matched_rule: Some("@@||example.com^$document".to_owned()),
                list_id: Some("user-rules".to_owned()),
            }
        );
        assert_eq!(
            responses[4],
            BrowserResponse::RuleUpdated {
                rule: "example.com##.promo-banner".to_owned(),
                added: true
            }
        );
        assert_eq!(
            responses[5],
            BrowserResponse::ProtectionState { enabled: false }
        );
        assert_eq!(
            responses[6],
            BrowserResponse::ProtectionState { enabled: true }
        );
        assert!(matches!(
            responses[7],
            BrowserResponse::OriginalCertificate { .. }
        ));
    }

    #[test]
    fn rejects_invalid_domains_and_multiline_rule_injections() {
        let mut session = NativeHostSession::new(InMemoryNativeBackend::default());
        let bad_domain = session.handle_request(BrowserRequest::ToggleSiteAllowlist {
            domain: "evil.com\n@@||*".to_owned(),
            allow: true,
        });
        assert!(
            matches!(bad_domain, BrowserResponse::Error { code, .. } if code == "invalid_domain")
        );

        let bad_rule = session.handle_request(BrowserRequest::AddUserRule {
            rule: "a.test##.ad\nb.test##.injected".to_owned(),
        });
        assert!(matches!(bad_rule, BrowserResponse::Error { code, .. } if code == "invalid_rule"));
    }
}
