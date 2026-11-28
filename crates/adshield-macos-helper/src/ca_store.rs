//! Strict `0700`/`0600` Root CA storage, macOS `System.keychain` trust management, and
//! ephemeral 24-hour Intermediate CA minting (resolving Ch 17.1 & 17.2).

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use adshield_tls::RootCaMaterial;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::HelperError;

/// Production root-owned Root CA directory (`0700 root:wheel`, unreachable from SysExt sandbox).
pub const DEFAULT_HELPER_CA_DIR: &str = "/Library/Application Support/com.adshield.app/ca";

const ROOT_CERT_FILENAME: &str = "root_ca.pem";
const ROOT_KEY_FILENAME: &str = "root_ca.key.pem";

/// Public status of the local personal Root CA (never contains private key bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCaStatus {
    pub installed_on_disk: bool,
    pub trusted_in_system_keychain: bool,
    pub sha256_fingerprint_hex: Option<String>,
    pub cert_der: Option<Vec<u8>>,
}

/// Ephemeral 24-hour Intermediate CA payload transferred in-memory over verified root-to-root XPC.
pub struct EphemeralIntermediateBundle {
    pub intermediate_cert_der: Vec<u8>,
    pub root_cert_der: Vec<u8>,
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub ttl_secs: u64,
}

impl std::fmt::Debug for EphemeralIntermediateBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralIntermediateBundle")
            .field("intermediate_cert_len", &self.intermediate_cert_der.len())
            .field("root_cert_len", &self.root_cert_der.len())
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Manages Root CA lifecycle under a strict `0700` directory with `0600` key file permissions.
#[derive(Debug)]
pub struct RootCaStore {
    ca_dir: PathBuf,
    loaded_root: Mutex<Option<RootCaMaterial>>,
}

impl RootCaStore {
    /// Opens a [`RootCaStore`] rooted at `ca_dir`.
    #[must_use]
    pub fn new(ca_dir: impl Into<PathBuf>) -> Self {
        Self {
            ca_dir: ca_dir.into(),
            loaded_root: Mutex::new(None),
        }
    }

    /// Returns the configured Root CA storage directory path.
    #[must_use]
    pub fn ca_dir(&self) -> &Path {
        &self.ca_dir
    }

    /// Inspects current Root CA status without modifying disk or Keychain.
    #[must_use]
    pub fn status(&self) -> RootCaStatus {
        let mut guard = self.loaded_root.lock();
        if guard.is_none()
            && let Ok(Some(loaded)) = self.load_from_disk()
        {
            *guard = Some(loaded);
        }
        match guard.as_ref() {
            Some(root) => {
                let fp = hex_upper(&root.fingerprint_sha256());
                RootCaStatus {
                    installed_on_disk: true,
                    trusted_in_system_keychain: check_keychain_trust(&fp),
                    sha256_fingerprint_hex: Some(fp),
                    cert_der: Some(root.cert_der().to_vec()),
                }
            }
            None => RootCaStatus {
                installed_on_disk: false,
                trusted_in_system_keychain: false,
                sha256_fingerprint_hex: None,
                cert_der: None,
            },
        }
    }

    /// Generates (or loads existing) unique machine-local Root CA, enforces `0700`/`0600`
    /// filesystem permissions, and optionally installs it into macOS `System.keychain`.
    ///
    /// # Errors
    ///
    /// Returns [`HelperError`] on key generation, permission hardening, or Keychain failure.
    pub fn ensure_installed(&self, install_in_keychain: bool) -> Result<RootCaStatus, HelperError> {
        let mut guard = self.loaded_root.lock();
        if guard.is_none() {
            if let Some(existing) = self.load_from_disk()? {
                *guard = Some(existing);
            } else {
                let fresh = RootCaMaterial::generate_local_personal_ca()?;
                self.persist_root_hardened(&fresh)?;
                *guard = Some(fresh);
            }
        }
        let root = guard.as_ref().expect("root CA initialized");
        let fp = hex_upper(&root.fingerprint_sha256());
        let cert_path = self.ca_dir.join(ROOT_CERT_FILENAME);

        let trusted = if install_in_keychain {
            install_cert_into_system_keychain(&cert_path)?;
            true
        } else {
            check_keychain_trust(&fp)
        };

        Ok(RootCaStatus {
            installed_on_disk: true,
            trusted_in_system_keychain: trusted,
            sha256_fingerprint_hex: Some(fp),
            cert_der: Some(root.cert_der().to_vec()),
        })
    }

    /// Mints an ephemeral, memory-only `IntermediateCaMaterial` (`pathlen:0`, default 24h TTL)
    /// signed by the root CA. Never writes the intermediate private key to disk!
    ///
    /// # Errors
    ///
    /// Returns [`HelperError::RootCaNotInstalled`] when Layer 1 zero-CA mode is active.
    pub fn mint_ephemeral_intermediate(
        &self,
        ttl_secs: u64,
    ) -> Result<EphemeralIntermediateBundle, HelperError> {
        let mut guard = self.loaded_root.lock();
        if guard.is_none()
            && let Some(existing) = self.load_from_disk()?
        {
            *guard = Some(existing);
        }
        let Some(root) = guard.as_ref() else {
            return Err(HelperError::RootCaNotInstalled);
        };
        let clamped_secs = ttl_secs.clamp(300, 7 * 24 * 3600);
        let inter = root.mint_intermediate_ca(Duration::from_secs(clamped_secs))?;
        Ok(EphemeralIntermediateBundle {
            intermediate_cert_der: inter.cert_der().to_vec(),
            root_cert_der: root.cert_der().to_vec(),
            key_pkcs8_der: inter.key_pkcs8_der_zeroizing(),
            ttl_secs: clamped_secs,
        })
    }

    /// Removes the Root CA from macOS `System.keychain` (if requested) and securely removes
    /// persisted Root CA files from disk, returning cleanly to Layer 1 zero-CA mode.
    ///
    /// # Errors
    ///
    /// Returns [`HelperError::Io`] or [`HelperError::OsCommand`] if cleanup fails.
    pub fn remove_all(&self, remove_from_keychain: bool) -> Result<bool, HelperError> {
        let mut guard = self.loaded_root.lock();
        if guard.is_none()
            && let Ok(Some(existing)) = self.load_from_disk()
        {
            *guard = Some(existing);
        }
        let mut removed_any = false;
        if let Some(root) = guard.take() {
            let fp = hex_upper(&root.fingerprint_sha256());
            if remove_from_keychain {
                let _ = remove_cert_from_system_keychain(&fp);
            }
            removed_any = true;
        }
        let key_path = self.ca_dir.join(ROOT_KEY_FILENAME);
        let cert_path = self.ca_dir.join(ROOT_CERT_FILENAME);
        if key_path.exists() {
            // Overwrite private key file with zeros before unlinking.
            if let Ok(meta) = fs::metadata(&key_path)
                && let Ok(mut f) = OpenOptions::new().write(true).open(&key_path)
            {
                let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024)];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
            fs::remove_file(&key_path)?;
            removed_any = true;
        }
        if cert_path.exists() {
            fs::remove_file(&cert_path)?;
            removed_any = true;
        }
        Ok(removed_any)
    }

    fn load_from_disk(&self) -> Result<Option<RootCaMaterial>, HelperError> {
        let cert_path = self.ca_dir.join(ROOT_CERT_FILENAME);
        let key_path = self.ca_dir.join(ROOT_KEY_FILENAME);
        if !cert_path.exists() || !key_path.exists() {
            return Ok(None);
        }
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = Zeroizing::new(fs::read_to_string(&key_path)?);
        let root = RootCaMaterial::from_pem(&cert_pem, &key_pem)?;
        Ok(Some(root))
    }

    fn persist_root_hardened(&self, root: &RootCaMaterial) -> Result<(), HelperError> {
        fs::create_dir_all(&self.ca_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.ca_dir, fs::Permissions::from_mode(0o700))?;
        }

        let cert_path = self.ca_dir.join(ROOT_CERT_FILENAME);
        let key_path = self.ca_dir.join(ROOT_KEY_FILENAME);

        let key_pem = root.key_pem_zeroizing();
        write_file_mode(&key_path, key_pem.as_bytes(), 0o600)?;
        write_file_mode(&cert_path, root.cert_pem().as_bytes(), 0o644)?;
        Ok(())
    }
}

fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

#[cfg(target_os = "macos")]
fn install_cert_into_system_keychain(cert_path: &Path) -> Result<(), HelperError> {
    let output = std::process::Command::new("/usr/bin/security")
        .args([
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
            "/Library/Keychains/System.keychain",
        ])
        .arg(cert_path)
        .output()?;
    if !output.status.success() {
        return Err(HelperError::OsCommand(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn install_cert_into_system_keychain(_cert_path: &Path) -> Result<(), HelperError> {
    Err(HelperError::Unsupported(
        "System.keychain installation is macOS-only",
    ))
}

#[cfg(target_os = "macos")]
fn remove_cert_from_system_keychain(sha256_hex: &str) -> Result<(), HelperError> {
    let output = std::process::Command::new("/usr/bin/security")
        .args([
            "delete-certificate",
            "-Z",
            sha256_hex,
            "/Library/Keychains/System.keychain",
        ])
        .output()?;
    if !output.status.success() {
        return Err(HelperError::OsCommand(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn remove_cert_from_system_keychain(_sha256_hex: &str) -> Result<(), HelperError> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_keychain_trust(sha256_hex: &str) -> bool {
    let Ok(output) = std::process::Command::new("/usr/bin/security")
        .args([
            "find-certificate",
            "-a",
            "-Z",
            "-c",
            "AdShield Local Personal CA",
            "/Library/Keychains/System.keychain",
        ])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_uppercase();
    stdout.contains(&sha256_hex.to_ascii_uppercase())
}

#[cfg(not(target_os = "macos"))]
fn check_keychain_trust(_sha256_hex: &str) -> bool {
    false
}
