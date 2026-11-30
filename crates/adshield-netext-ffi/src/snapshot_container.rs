//! Container-safe immutable `mmap` snapshot persistence and last-known-good boot loader
//! (eliminating user-space truncation `SIGBUS` / TOCTOU and Ch 17.10 UI boot dependency).
//!
//! Protocol:
//! 1. Main app compiles `rules.stage.bin` and passes a read-only path / FD over XPC.
//! 2. SysExt reads the staged file, verifies `ADSHSNAP` magic, version, and full **BLAKE3**
//!    payload digest, writes an immutable root-owned `rules.<gen>.bin` (`0444` + `fsync`),
//!    updates `current_snapshot.json` atomically via temp+rename, and only THEN `mmap`s
//!    `rules.<gen>.bin` via [`OwnedSnapshot::stage_immutable_and_mmap`].
//! 3. On system boot (with zero main UI running!), SysExt reads `current_snapshot.json` +
//!    `config.json` directly from its own root container and starts filtering immediately.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use adshield_filter::{OwnedSnapshot, RuleSnapshotView, SnapshotError};
use adshield_proto::{ServiceConfig, SnapshotDescriptor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const CONFIG_FILENAME: &str = "config.json";
const CURRENT_META_FILENAME: &str = "current_snapshot.json";

/// Errors raised while staging, verifying, or loading SysExt container artifacts.
#[derive(Debug, Error)]
pub enum ContainerError {
    #[error("snapshot validation or mmap error: {0}")]
    Snapshot(#[from] SnapshotError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSnapshotPointer {
    generation: u64,
    filename: String,
    blake3_hex: String,
    rule_count: u64,
}

/// Manages immutable `rules.<gen>.bin` snapshots and `config.json` inside the SysExt's
/// root-owned container directory.
#[derive(Debug, Clone)]
pub struct SnapshotContainer {
    root_dir: PathBuf,
}

impl SnapshotContainer {
    /// Opens or creates the SysExt container directory (enforcing `0700` permissions on Unix).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError::Io`] if directory creation or permission hardening fails.
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, ContainerError> {
        let dir = root_dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root_dir: dir })
    }

    /// Returns the container root directory path.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Loads last-known-good [`ServiceConfig`] from `<container>/config.json`, falling back
    /// cleanly to Layer 1 zero-CA [`ServiceConfig::default`] on first boot.
    #[must_use]
    pub fn load_last_known_config(&self) -> ServiceConfig {
        let path = self.root_dir.join(CONFIG_FILENAME);
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    /// Atomically persists [`ServiceConfig`] to `<container>/config.json` (`0600` + `fsync` + rename).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError`] on serialization or I/O error.
    pub fn save_config(&self, cfg: &ServiceConfig) -> Result<(), ContainerError> {
        let bytes = serde_json::to_vec_pretty(cfg)?;
        atomic_write_file(&self.root_dir.join(CONFIG_FILENAME), &bytes, 0o600)?;
        Ok(())
    }

    /// Loads and BLAKE3-verifies the last-known-good immutable `mmap` snapshot on boot so
    /// the SysExt protects traffic even when the user-space UI app is not running (Ch 17.10).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError`] if the stored snapshot is corrupt or tampered with.
    pub fn load_last_known_snapshot(&self) -> Result<Option<Arc<OwnedSnapshot>>, ContainerError> {
        let meta_path = self.root_dir.join(CURRENT_META_FILENAME);
        if !meta_path.exists() {
            return Ok(None);
        }
        let raw_meta = fs::read_to_string(&meta_path)?;
        let ptr: PersistedSnapshotPointer = serde_json::from_str(&raw_meta)?;
        let snap_path = self.root_dir.join(&ptr.filename);
        if !snap_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&snap_path)?;
        // Verify full BLAKE3 payload integrity before mapping!
        let view = RuleSnapshotView::open(&bytes)?;
        if view.header().blake3_hex() != ptr.blake3_hex {
            return Err(ContainerError::Snapshot(SnapshotError::IntegrityMismatch));
        }
        let (mapped, _) = OwnedSnapshot::stage_immutable_and_mmap(&bytes, &self.root_dir)?;
        Ok(Some(Arc::new(mapped)))
    }

    /// Copies a user-staged snapshot (`staged_path`), validates its `ADSHSNAP` header & full
    /// BLAKE3 digest, writes an immutable `0444` file `rules.<gen>.bin` inside the SysExt's own
    /// root container, `mmap`s it safely, atomically updates `current_snapshot.json`, and prunes
    /// stale generations (retaining the 2 newest generations).
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError`] if the staged snapshot fails magic/version/BLAKE3 verification.
    pub fn ingest_staged_snapshot_file(
        &self,
        staged_path: &Path,
    ) -> Result<(Arc<OwnedSnapshot>, SnapshotDescriptor), ContainerError> {
        let bytes = fs::read(staged_path)?;
        self.ingest_snapshot_bytes(&bytes)
    }

    /// Validates raw `ADSHSNAP` bytes, stages them immutably (`0444` + `fsync`), and `mmap`s them.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError`] if validation or staging fails.
    pub fn ingest_snapshot_bytes(
        &self,
        bytes: &[u8],
    ) -> Result<(Arc<OwnedSnapshot>, SnapshotDescriptor), ContainerError> {
        // Pre-verify magic, format version, section bounds, and full BLAKE3 digest!
        let view = RuleSnapshotView::open(bytes)?;
        let hdr = view.header();
        let filename = format!("rules.{}.bin", hdr.generation);

        let (mapped, _dest_path) = OwnedSnapshot::stage_immutable_and_mmap(bytes, &self.root_dir)?;
        let pointer = PersistedSnapshotPointer {
            generation: hdr.generation,
            filename,
            blake3_hex: hdr.blake3_hex(),
            rule_count: hdr.total_rule_count,
        };
        let meta_bytes = serde_json::to_vec_pretty(&pointer)?;
        atomic_write_file(
            &self.root_dir.join(CURRENT_META_FILENAME),
            &meta_bytes,
            0o600,
        )?;

        self.gc_old_snapshots(hdr.generation);

        let desc = SnapshotDescriptor {
            generation: hdr.generation,
            rule_count: hdr.total_rule_count,
            byte_len: bytes.len() as u64,
            blake3_hex: hdr.blake3_hex(),
        };
        Ok((Arc::new(mapped), desc))
    }

    fn gc_old_snapshots(&self, keep_gen: u64) {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return;
        };
        let mut gens: Vec<(u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(num_str) = s
                .strip_prefix("rules.")
                .and_then(|r| r.strip_suffix(".bin"))
                && let Ok(g) = num_str.parse::<u64>()
                && g != keep_gen
            {
                gens.push((g, entry.path()));
            }
        }
        gens.sort_unstable_by_key(|(g, _)| std::cmp::Reverse(*g));
        // Keep current generation + 1 previous generation; delete older files cleanly.
        for (_, old_path) in gens.into_iter().skip(1) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&old_path, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::remove_file(old_path);
        }
    }
}

fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp_path = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}
