//! Audited IPC protocol (`Team ID + allowlisted Signing ID + CS_RUNTIME` + semantic handshake
//! version negotiation — resolving Ch 17.8 & 17.9) and pure local uninstall cleanup (Ch 17.12).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use adshield_proto::{IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR, XpcHandshake};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::conn_reset::build_ipv4_tcp_rst_packet;
    use crate::proc_resolver::parse_xinpgen_header_len;

    #[test]
    fn helper_enforces_audit_policy_0600_ca_isolation_sysext_only_intermediate_and_local_uninstall() {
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
            service.handle_request(&main_app, HelperRequest::MintIntermediateCa { ttl_secs: 86400 }),
            HelperResponse::Error { .. }
        ));

        // 5. Root SysExt succeeds and receives valid 24h Intermediate CA DER + PKCS#8 key.
        let minted =
            service.handle_request(&sysext, HelperRequest::MintIntermediateCa { ttl_secs: 86400 });
        assert!(matches!(
            minted,
            HelperResponse::IntermediateCaIssued { ttl_secs: 86400, .. }
        ));

        // 6. Local uninstall cleanup does nothing while app exists; wipes CA locally with ZERO telemetry once removed!
        let still_there = perform_local_uninstall_cleanup(&fake_app, &RootCaStore::new(&ca_dir), false).unwrap();
        assert!(still_there.app_still_present);
        assert!(!still_there.network_telemetry_sent);

        std::fs::remove_dir_all(&fake_app).unwrap();
        let cleaned = perform_local_uninstall_cleanup(&fake_app, &RootCaStore::new(&ca_dir), false).unwrap();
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
        assert!(reset_existing_connection(&ResetRequest {
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            seq_num: 1,
            ack_num: 1,
            explicitly_authorized: false,
        })
        .is_err());

        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&(24u32).to_ne_bytes());
        assert_eq!(parse_xinpgen_header_len(&hdr), Some(24));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
