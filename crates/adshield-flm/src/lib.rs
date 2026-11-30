//! `adshield-flm`: Pure-BYOL SQLite WAL Filter List Manager for AdShield desktop targets.
//!
//! Resolves the restart-loses-fetched-rules limitation of key-value UI storage, supports
//! ETag / `Expires` / RCS diff updates / BLAKE3 integrity verification, and compiles
//! deterministic flat immutable binary snapshots (`rules.stage.bin`) for zero-copy `mmap`
//! loading by the macOS NetworkExtension SysExt or desktop proxy.

pub mod diff;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use adshield_filter::{RuleSnapshotView, SnapshotBuilder, SnapshotError};
use adshield_proto::SnapshotDescriptor;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::diff::{
    DiffPatchError, FilterListDirectives, apply_rcs_patch, parse_list_directives,
};

const SCHEMA_VERSION: i64 = 1;

/// Origin kind for a user-added BYOL filter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    Https,
    LocalFile,
}

impl SourceKind {
    #[must_use]
    const fn as_db_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::LocalFile => "local_file",
        }
    }

    fn from_db_str(raw: &str) -> Self {
        match raw {
            "local_file" => Self::LocalFile,
            _ => Self::Https,
        }
    }
}

/// Current metadata for one configured list. Supply a body only after a download or import.
#[derive(Debug)]
pub struct SubscriptionSource<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub kind: SourceKind,
    pub url: &'a str,
    pub enabled: bool,
    pub update: Option<SubscriptionBody<'a>>,
}

/// Cached contents and download metadata belonging to the same subscription revision.
#[derive(Debug)]
pub struct SubscriptionBody<'a> {
    pub text: &'a str,
    pub channel: Option<&'a str>,
    pub rule_count: usize,
}

/// Persisted metadata for a single user-managed filter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFilterList {
    pub id: String,
    pub name: String,
    pub source_kind: SourceKind,
    pub url: String,
    pub enabled: bool,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub expires_secs: Option<u64>,
    pub checksum: Option<String>,
    pub body_blake3: Option<String>,
    pub diff_path: Option<String>,
    pub rule_count: usize,
    pub synced_channel: Option<String>,
    pub last_download_time: Option<u64>,
    pub last_update_time: Option<u64>,
}

/// Persisted userscript entry stored locally in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredUserscript {
    pub id: String,
    pub name: String,
    pub source_url: Option<String>,
    pub enabled: bool,
    pub version: Option<String>,
    pub script_body: String,
    pub updated_at: u64,
}

/// Persisted metadata about the most recently compiled flat snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub generation: u64,
    pub blake3_hex: String,
    pub rule_count: u64,
    pub byte_len: u64,
    pub snapshot_path: Option<String>,
    pub compiled_at: u64,
}

/// Errors returned by [`FilterListManager`].
#[derive(Debug, Error)]
pub enum FlmError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot error: {0}")]
    Snapshot(#[from] SnapshotError),
    #[error("diff patch error: {0}")]
    DiffPatch(#[from] DiffPatchError),
    #[error("filter list not found: {0}")]
    NotFound(String),
}

/// Thread-safe SQLite WAL manager for BYOL filter lists, user rules, userscripts, and snapshots.
pub struct FilterListManager {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for FilterListManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterListManager").finish_non_exhaustive()
    }
}

impl FilterListManager {
    /// Opens (or creates) a persistent SQLite WAL filter database at `db_path`.
    ///
    /// Pure BYOL: a freshly created database always begins with 0 filter lists and 0 rules.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError`] if directory creation, SQLite opening, or schema initialization fails.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, FlmError> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        init_connection(&conn, true)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an isolated in-memory SQLite database (ideal for tests and headless E2E runs).
    ///
    /// # Errors
    ///
    /// Returns [`FlmError`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, FlmError> {
        let conn = Connection::open_in_memory()?;
        init_connection(&conn, false)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Inserts or updates metadata for a user subscription without erasing its cached rule body.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if the SQL statement fails.
    pub fn upsert_subscription(
        &self,
        id: &str,
        name: &str,
        source_kind: SourceKind,
        url: &str,
        enabled: bool,
    ) -> Result<(), FlmError> {
        write_subscription_metadata(&self.lock_conn(), id, name, source_kind, url, enabled)
    }

    /// Stores a downloaded or locally imported rule payload, extracting header directives and
    /// computing a BLAKE3 content digest.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if persisting fails.
    #[allow(clippy::too_many_arguments)]
    pub fn store_subscription_body(
        &self,
        id: &str,
        name: &str,
        source_kind: SourceKind,
        url: &str,
        enabled: bool,
        raw_body: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
        synced_channel: Option<&str>,
        rule_count: usize,
    ) -> Result<FilterListDirectives, FlmError> {
        let source = SubscriptionSource {
            id,
            name,
            kind: source_kind,
            url,
            enabled,
            update: None,
        };
        let body = SubscriptionBody {
            text: raw_body,
            channel: synced_channel,
            rule_count,
        };
        write_subscription_body(&self.lock_conn(), &source, &body, etag, last_modified)
    }

    /// Applies an RCS differential patch onto an already stored subscription body.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::NotFound`] if the list has no base body, or [`FlmError::DiffPatch`]
    /// if the patch cannot be applied cleanly.
    pub fn apply_diff_update(
        &self,
        id: &str,
        patch_text: &str,
        etag: Option<&str>,
        synced_channel: Option<&str>,
    ) -> Result<String, FlmError> {
        let conn = self.lock_conn();
        let base_body: Option<String> = conn
            .query_row(
                "SELECT raw_body FROM filter_lists WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(base_body) = base_body else {
            return Err(FlmError::NotFound(id.to_owned()));
        };

        let updated = apply_rcs_patch(&base_body, patch_text)?;
        let directives = parse_list_directives(&updated);
        let digest = blake3::hash(updated.as_bytes()).to_hex().to_string();
        let now = unix_now_secs();

        conn.execute(
            r#"
            UPDATE filter_lists SET
                raw_body = ?2,
                etag = COALESCE(?3, etag),
                expires_secs = COALESCE(?4, expires_secs),
                checksum = ?5,
                body_blake3 = ?6,
                diff_path = ?7,
                synced_channel = COALESCE(?8, synced_channel),
                last_download_time = ?9,
                last_update_time = ?9
            WHERE id = ?1
            "#,
            params![
                id,
                &updated,
                etag,
                directives.expires_secs.map(|v| v as i64),
                directives.checksum.as_deref(),
                digest,
                directives.diff_path.as_deref(),
                synced_channel,
                now as i64,
            ],
        )?;

        Ok(updated)
    }

    /// Updates the enabled toggle for an existing subscription.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if updating fails.
    pub fn set_subscription_enabled(&self, id: &str, enabled: bool) -> Result<(), FlmError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE filter_lists SET enabled = ?2, last_update_time = ?3 WHERE id = ?1",
            params![id, i64::from(enabled), unix_now_secs() as i64],
        )?;
        Ok(())
    }

    /// Removes a subscription and its cached raw rule body.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if deletion fails.
    pub fn remove_subscription(&self, id: &str) -> Result<(), FlmError> {
        let conn = self.lock_conn();
        conn.execute("DELETE FROM filter_lists WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Lists all stored subscription metadata records (excluding raw bodies).
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn list_subscriptions(&self) -> Result<Vec<StoredFilterList>, FlmError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, name, source_kind, url, enabled, etag, last_modified,
                   expires_secs, checksum, body_blake3, diff_path, rule_count,
                   synced_channel, last_download_time, last_update_time
            FROM filter_lists
            ORDER BY id ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            let source_raw: String = row.get(2)?;
            let enabled_int: i64 = row.get(4)?;
            let expires: Option<i64> = row.get(7)?;
            let rule_count: i64 = row.get(11)?;
            let last_dl: Option<i64> = row.get(13)?;
            let last_upd: Option<i64> = row.get(14)?;
            Ok(StoredFilterList {
                id: row.get(0)?,
                name: row.get(1)?,
                source_kind: SourceKind::from_db_str(&source_raw),
                url: row.get(3)?,
                enabled: enabled_int != 0,
                etag: row.get(5)?,
                last_modified: row.get(6)?,
                expires_secs: expires.and_then(|v| u64::try_from(v).ok()),
                checksum: row.get(8)?,
                body_blake3: row.get(9)?,
                diff_path: row.get(10)?,
                rule_count: usize::try_from(rule_count).unwrap_or(0),
                synced_channel: row.get(12)?,
                last_download_time: last_dl.and_then(|v| u64::try_from(v).ok()),
                last_update_time: last_upd.and_then(|v| u64::try_from(v).ok()),
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Restores a cached body and its mirror label only for the configured source URL.
    ///
    /// # Errors
    ///
    /// Returns a database error if the lookup fails.
    pub fn cached_subscription(
        &self,
        id: &str,
        url: &str,
    ) -> Result<Option<(String, Option<String>)>, FlmError> {
        Ok(self.lock_conn().query_row(
            "SELECT raw_body, NULLIF(synced_channel, '') FROM filter_lists WHERE id = ?1 AND url = ?2 AND length(raw_body) > 0",
            params![id, url], |row| Ok((row.get(0)?, row.get(1)?))
        ).optional()?)
    }

    /// Loads all persisted non-empty rule bodies (`id -> raw_body`) so the desktop UI never loses
    /// fetched HTTPS lists or imported local files across app restarts.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn load_all_fetched_bodies(&self) -> Result<BTreeMap<String, String>, FlmError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, raw_body FROM filter_lists WHERE raw_body IS NOT NULL AND length(raw_body) > 0",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (id, body) = row?;
            map.insert(id, body);
        }
        Ok(map)
    }

    /// Loads the last successful Smart GitHub mirror channel labels (`id -> channel`).
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn load_synced_channels(&self) -> Result<BTreeMap<String, String>, FlmError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, synced_channel FROM filter_lists WHERE synced_channel IS NOT NULL AND length(synced_channel) > 0",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (id, ch) = row?;
            map.insert(id, ch);
        }
        Ok(map)
    }

    /// Atomically replaces the persisted user custom rule list.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if the transaction fails.
    pub fn replace_user_rules(&self, rules: &[String]) -> Result<(), FlmError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        write_user_rules(&tx, rules)?;
        tx.commit()?;
        Ok(())
    }

    /// Commits the current list membership, downloaded bodies and user rules as one revision.
    /// A metadata-only edit retains the cached body and refresh time for the same URL.
    ///
    /// # Errors
    ///
    /// Returns a database error and rolls back all edits if any write fails.
    pub fn replace_rule_sources(
        &self,
        lists: &[SubscriptionSource<'_>],
        user_rules: &[String],
        pending_preferences: &str,
    ) -> Result<i64, FlmError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        let urls: BTreeMap<_, _> = lists.iter().map(|list| (list.id, list.url)).collect();
        {
            let mut existing = tx.prepare("SELECT id, url FROM filter_lists")?;
            let rows = existing.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut obsolete = Vec::new();
            for row in rows {
                let (id, url) = row?;
                if urls.get(id.as_str()).copied() != Some(url.as_str()) {
                    obsolete.push(id);
                }
            }
            for id in obsolete {
                tx.execute("DELETE FROM filter_lists WHERE id = ?1", [id])?;
            }
        }
        for list in lists {
            if let Some(body) = &list.update {
                write_subscription_body(&tx, list, body, None, None)?;
            } else {
                write_subscription_metadata(
                    &tx,
                    list.id,
                    list.name,
                    list.kind,
                    list.url,
                    list.enabled,
                )?;
            }
        }
        write_user_rules(&tx, user_rules)?;
        let revision = record_pending_preferences(&tx, pending_preferences)?;
        tx.commit()?;
        Ok(revision)
    }

    /// Returns the app preference projection still awaiting acknowledgment by its host store.
    pub fn pending_rule_preferences(&self) -> Result<Option<(i64, String)>, FlmError> {
        Ok(self.lock_conn().query_row(
            "SELECT CAST(revision.value AS INTEGER), pending.value FROM flm_meta AS revision, flm_meta AS pending
             WHERE revision.key = 'app_rule_revision' AND pending.key = 'pending_rule_preferences'",
            [], |row| Ok((row.get(0)?, row.get(1)?))).optional()?)
    }

    /// Acknowledges only the revision actually saved by the caller.
    pub fn acknowledge_rule_preferences(&self, revision: i64) -> Result<(), FlmError> {
        self.lock_conn().execute(
            "DELETE FROM flm_meta WHERE key = 'pending_rule_preferences' AND
             (SELECT CAST(value AS INTEGER) FROM flm_meta WHERE key = 'app_rule_revision') = ?1",
            [revision],
        )?;
        Ok(())
    }

    /// Lists all enabled user custom rules in display order.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn list_user_rules(&self) -> Result<Vec<String>, FlmError> {
        read_user_rules(&self.lock_conn())
    }

    /// Inserts or updates a locally stored userscript.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if persisting fails.
    pub fn upsert_userscript(&self, script: &StoredUserscript) -> Result<(), FlmError> {
        let conn = self.lock_conn();
        conn.execute(
            r#"
            INSERT INTO userscripts (id, name, source_url, enabled, version, script_body, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                source_url = excluded.source_url,
                enabled = excluded.enabled,
                version = excluded.version,
                script_body = excluded.script_body,
                updated_at = excluded.updated_at
            "#,
            params![
                script.id,
                script.name,
                script.source_url.as_deref(),
                i64::from(script.enabled),
                script.version.as_deref(),
                script.script_body,
                script.updated_at as i64,
            ],
        )?;
        Ok(())
    }

    /// Lists all locally stored userscripts.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn list_userscripts(&self) -> Result<Vec<StoredUserscript>, FlmError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, source_url, enabled, version, script_body, updated_at FROM userscripts ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let enabled: i64 = row.get(3)?;
            let updated: i64 = row.get(6)?;
            Ok(StoredUserscript {
                id: row.get(0)?,
                name: row.get(1)?,
                source_url: row.get(2)?,
                enabled: enabled != 0,
                version: row.get(4)?,
                script_body: row.get(5)?,
                updated_at: u64::try_from(updated).unwrap_or(0),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Compiles all enabled subscriptions and user rules into a verified flat binary snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError`] if database querying or snapshot verification fails.
    pub fn compile_snapshot_bytes(&self) -> Result<(Vec<u8>, SnapshotDescriptor), FlmError> {
        self.compile_snapshot(None)
    }

    /// Compiles and atomically writes the verified snapshot to `out_path`.
    /// Connections sharing a database serialize generation allocation and staged-file replacement.
    /// SQLite owns source data and committed history. A crash or failed commit after rename may
    /// leave a newer staged file; callers publish only a returned descriptor and can rebuild on retry.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, verifying, writing or recording the snapshot fails.
    pub fn compile_snapshot_to_file(
        &self,
        out_path: impl AsRef<Path>,
    ) -> Result<SnapshotDescriptor, FlmError> {
        self.compile_snapshot(Some(out_path.as_ref()))
            .map(|(_, descriptor)| descriptor)
    }

    fn compile_snapshot(
        &self,
        out_path: Option<&Path>,
    ) -> Result<(Vec<u8>, SnapshotDescriptor), FlmError> {
        let mut conn = self.lock_conn();
        // Serialize generation allocation and rename across independent FLM connections.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let generation: i64 = tx.query_row(
            "SELECT MAX(COALESCE(MAX(generation), 0), 0) + 1 FROM snapshot_meta",
            [],
            |row| row.get(0),
        )?;
        let mut builder = SnapshotBuilder::new(generation as u64);
        {
            let mut lists = tx.prepare("SELECT raw_body FROM filter_lists WHERE enabled != 0 AND raw_body IS NOT NULL ORDER BY id ASC")?;
            for body in lists.query_map([], |row| row.get::<_, String>(0))? {
                builder.add_rules_text(&body?, false);
            }
        }
        let user_rules = read_user_rules(&tx)?;
        if !user_rules.is_empty() {
            builder.add_rules_text(&user_rules.join("\n"), true);
        }
        let bytes = builder.build_bytes();
        let header = RuleSnapshotView::open(&bytes)?.header();
        let descriptor = SnapshotDescriptor {
            generation: header.generation,
            blake3_hex: header.blake3_hex(),
            byte_len: bytes.len() as u64,
            rule_count: header.total_rule_count,
        };
        tx.execute(
            "INSERT INTO snapshot_meta (generation, blake3_hex, rule_count, byte_len, snapshot_path, compiled_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                generation,
                &descriptor.blake3_hex,
                descriptor.rule_count as i64,
                descriptor.byte_len as i64,
                out_path.map(Path::to_string_lossy),
                unix_now_secs() as i64,
            ],
        )?;
        if let Some(path) = out_path {
            use std::io::Write;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let mut attempt = 0u64;
            let (tmp, mut file) = loop {
                let tmp = path.with_extension(format!(
                    "gen{generation}.{}.{attempt}.tmp",
                    std::process::id()
                ));
                match std::fs::File::create_new(&tmp) {
                    Ok(file) => break (tmp, file),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
                    Err(err) => return Err(err.into()),
                }
            };
            let write = (|| -> std::io::Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&tmp, path)
            })();
            if let Err(err) = write {
                let _ = std::fs::remove_file(tmp);
                return Err(err.into());
            }
        }
        tx.commit()?;
        Ok((bytes, descriptor))
    }

    /// Returns metadata for the most recently compiled snapshot, if any.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if querying fails.
    pub fn latest_snapshot_meta(&self) -> Result<Option<SnapshotRecord>, FlmError> {
        let conn = self.lock_conn();
        let rec = conn
            .query_row(
                r#"
                SELECT generation, blake3_hex, rule_count, byte_len, snapshot_path, compiled_at
                FROM snapshot_meta
                ORDER BY generation DESC
                LIMIT 1
                "#,
                [],
                |row| {
                    let generation: i64 = row.get(0)?;
                    let rule_count: i64 = row.get(2)?;
                    let byte_len: i64 = row.get(3)?;
                    let compiled_at: i64 = row.get(5)?;
                    Ok(SnapshotRecord {
                        generation: u64::try_from(generation).unwrap_or(0),
                        blake3_hex: row.get(1)?,
                        rule_count: u64::try_from(rule_count).unwrap_or(0),
                        byte_len: u64::try_from(byte_len).unwrap_or(0),
                        snapshot_path: row.get(4)?,
                        compiled_at: u64::try_from(compiled_at).unwrap_or(0),
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    /// Wipes all stored filter lists, user rules, userscripts, and snapshot records atomically.
    ///
    /// # Errors
    ///
    /// Returns [`FlmError::Sqlite`] if clearing fails.
    pub fn clear_all_data(&self) -> Result<(), FlmError> {
        self.clear_data(None).map(|_| ())
    }

    /// Wipes the rule database and records the app reset in the same transaction.
    pub fn reset_rule_sources(&self, pending_preferences: &str) -> Result<i64, FlmError> {
        self.clear_data(Some(pending_preferences))
    }

    fn clear_data(&self, pending_preferences: Option<&str>) -> Result<i64, FlmError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM filter_lists", [])?;
        tx.execute("DELETE FROM user_rules", [])?;
        tx.execute("DELETE FROM userscripts", [])?;
        tx.execute("DELETE FROM snapshot_meta", [])?;
        tx.execute(
            "DELETE FROM flm_meta WHERE key = 'pending_rule_preferences'",
            [],
        )?;
        let revision = pending_preferences
            .map(|value| record_pending_preferences(&tx, value))
            .transpose()?;
        tx.commit()?;
        Ok(revision.unwrap_or_default())
    }

    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        match self.conn.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn write_subscription_metadata(
    conn: &Connection,
    id: &str,
    name: &str,
    source_kind: SourceKind,
    url: &str,
    enabled: bool,
) -> Result<(), FlmError> {
    let now = unix_now_secs();
    conn.execute(
        r#"
        INSERT INTO filter_lists (
            id, name, source_kind, url, enabled, last_update_time
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            source_kind = excluded.source_kind,
            url = excluded.url,
            enabled = excluded.enabled,
            last_update_time = excluded.last_update_time
        "#,
        params![
            id,
            name,
            source_kind.as_db_str(),
            url,
            i64::from(enabled),
            now as i64
        ],
    )?;
    Ok(())
}

fn write_subscription_body(
    conn: &Connection,
    list: &SubscriptionSource<'_>,
    body: &SubscriptionBody<'_>,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<FilterListDirectives, FlmError> {
    let directives = parse_list_directives(body.text);
    let digest = blake3::hash(body.text.as_bytes()).to_hex().to_string();
    let now = unix_now_secs();

    conn.execute(
        r#"
        INSERT INTO filter_lists (
            id, name, source_kind, url, enabled, etag, last_modified,
            expires_secs, checksum, body_blake3, diff_path, rule_count,
            synced_channel, last_download_time, last_update_time, raw_body
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16
        )
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            source_kind = excluded.source_kind,
            url = excluded.url,
            enabled = excluded.enabled,
            etag = excluded.etag,
            last_modified = excluded.last_modified,
            expires_secs = excluded.expires_secs,
            checksum = excluded.checksum,
            body_blake3 = excluded.body_blake3,
            diff_path = excluded.diff_path,
            rule_count = excluded.rule_count,
            synced_channel = excluded.synced_channel,
            last_download_time = excluded.last_download_time,
            last_update_time = excluded.last_update_time,
            raw_body = excluded.raw_body
        "#,
        params![
            list.id,
            list.name,
            list.kind.as_db_str(),
            list.url,
            i64::from(list.enabled),
            etag,
            last_modified,
            directives.expires_secs.map(|v| v as i64),
            directives.checksum.as_deref(),
            digest,
            directives.diff_path.as_deref(),
            body.rule_count as i64,
            body.channel,
            now as i64,
            now as i64,
            body.text,
        ],
    )?;
    Ok(directives)
}

fn record_pending_preferences(conn: &Connection, value: &str) -> Result<i64, FlmError> {
    conn.execute(
        "INSERT OR REPLACE INTO flm_meta (key, value) VALUES ('pending_rule_preferences', ?1)",
        [value],
    )?;
    conn.execute(
        "INSERT INTO flm_meta (key, value) VALUES ('app_rule_revision', 1)
        ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
        [],
    )?;
    Ok(conn.query_row(
        "SELECT CAST(value AS INTEGER) FROM flm_meta WHERE key = 'app_rule_revision'",
        [],
        |row| row.get(0),
    )?)
}

fn read_user_rules(conn: &Connection) -> Result<Vec<String>, FlmError> {
    let mut stmt =
        conn.prepare("SELECT rule_text FROM user_rules WHERE enabled != 0 ORDER BY ordinal ASC")?;
    Ok(stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?)
}

fn write_user_rules(conn: &Connection, rules: &[String]) -> Result<(), FlmError> {
    conn.execute("DELETE FROM user_rules", [])?;
    let now = unix_now_secs() as i64;
    for (idx, rule) in rules.iter().enumerate() {
        conn.execute(
            "INSERT INTO user_rules (ordinal, rule_text, enabled, created_at) VALUES (?1, ?2, 1, ?3)",
            params![idx as i64, rule, now],
        )?;
    }
    Ok(())
}

/// Resolves the platform-native default path for AdShield's persistent desktop SQLite database.
#[must_use]
pub fn default_desktop_db_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("com.adshield.app")
                .join("flm.sqlite"),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join("AdShield").join("flm.sqlite"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("adshield").join("flm.sqlite"));
        }
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("adshield")
                .join("flm.sqlite"),
        )
    }
}

/// File the desktop app stages for the existing macOS XPC reload protocol.
#[must_use]
pub fn default_desktop_snapshot_path() -> Option<PathBuf> {
    Some(default_desktop_db_path()?.with_file_name("rules.stage.bin"))
}

fn init_connection(conn: &Connection, enable_wal: bool) -> Result<(), FlmError> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    if enable_wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;

    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS flm_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS filter_lists (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            url TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            etag TEXT,
            last_modified TEXT,
            expires_secs INTEGER,
            checksum TEXT,
            body_blake3 TEXT,
            diff_path TEXT,
            rule_count INTEGER NOT NULL DEFAULT 0,
            synced_channel TEXT,
            last_download_time INTEGER,
            last_update_time INTEGER,
            raw_body TEXT
        );

        CREATE TABLE IF NOT EXISTS user_rules (
            ordinal INTEGER PRIMARY KEY,
            rule_text TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS userscripts (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_url TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            version TEXT,
            script_body TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS snapshot_meta (
            generation INTEGER PRIMARY KEY,
            blake3_hex TEXT NOT NULL,
            rule_count INTEGER NOT NULL,
            byte_len INTEGER NOT NULL,
            snapshot_path TEXT,
            compiled_at INTEGER NOT NULL
        );
        "#,
    )?;

    conn.execute(
        "INSERT OR REPLACE INTO flm_meta (key, value) VALUES ('schema_version', ?1)",
        params![SCHEMA_VERSION.to_string()],
    )?;
    Ok(())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_stagers_publish_in_generation_order_and_rollback_failed_writes() {
        use std::sync::{Arc, Barrier};
        let dir = std::env::temp_dir().join(format!("adshield-flm-stagers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let database = dir.join("test.sqlite");
        let stage = dir.join("rules.stage.bin");
        let flm = FilterListManager::open(&database).unwrap();
        let not_a_file = dir.join("directory");
        std::fs::create_dir_all(&not_a_file).unwrap();
        assert!(flm.compile_snapshot_to_file(&not_a_file).is_err());
        assert!(
            flm.latest_snapshot_meta().unwrap().is_none(),
            "failed stage must not consume a generation"
        );
        flm.replace_user_rules(&["||tracker.test^".into()]).unwrap();
        let start = Arc::new(Barrier::new(3));
        let mut generations = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..3 {
                let manager = FilterListManager::open(&database).unwrap();
                let stage = &stage;
                let start = Arc::clone(&start);
                workers.push(scope.spawn(move || {
                    start.wait();
                    manager.compile_snapshot_to_file(stage).unwrap().generation
                }));
            }
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        generations.sort();
        assert_eq!(generations, [1, 2, 3]);
        let bytes = std::fs::read(&stage).unwrap();
        let header = adshield_filter::RuleSnapshotView::open(&bytes)
            .unwrap()
            .header();
        let latest = flm.latest_snapshot_meta().unwrap().unwrap();
        assert_eq!(latest.generation, header.generation);
        assert_eq!(latest.blake3_hex, header.blake3_hex());
        flm.lock_conn().execute_batch("
            CREATE TABLE fail_parent(id INTEGER PRIMARY KEY);
            CREATE TABLE fail_child(id INTEGER REFERENCES fail_parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fail_commit AFTER INSERT ON snapshot_meta BEGIN INSERT INTO fail_child VALUES (17); END;
        ").unwrap();
        assert!(flm.compile_snapshot_to_file(&stage).is_err());
        assert_eq!(flm.latest_snapshot_meta().unwrap().unwrap().generation, 3);
        flm.lock_conn()
            .execute_batch("DROP TRIGGER fail_commit")
            .unwrap();
        let retried = flm.compile_snapshot_to_file(&stage).unwrap();
        let bytes = std::fs::read(&stage).unwrap();
        assert_eq!(retried.generation, 4);
        assert_eq!(
            retried.blake3_hex,
            RuleSnapshotView::open(&bytes)
                .unwrap()
                .header()
                .blake3_hex()
        );
        drop(flm);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_rule_revision_preserves_sources_and_cached_body() {
        let flm = FilterListManager::open_in_memory().unwrap();
        let source = SubscriptionSource {
            id: "a",
            name: "A",
            kind: SourceKind::Https,
            url: "https://a.test/list",
            enabled: true,
            update: Some(SubscriptionBody {
                text: "||original.test^",
                channel: None,
                rule_count: 1,
            }),
        };
        flm.replace_rule_sources(&[source], &["original".into()], "first")
            .unwrap();
        flm.lock_conn().execute_batch("CREATE TEMP TRIGGER stop_rules BEFORE INSERT ON user_rules BEGIN SELECT RAISE(ABORT, 'fixture'); END;").unwrap();
        assert!(
            flm.replace_rule_sources(&[], &["replacement".into()], "second")
                .is_err()
        );
        flm.acknowledge_rule_preferences(2).unwrap();
        assert_eq!(
            flm.pending_rule_preferences().unwrap(),
            Some((1, "first".into()))
        );
        flm.acknowledge_rule_preferences(1).unwrap();
        assert!(flm.pending_rule_preferences().unwrap().is_none());
        assert_eq!(flm.list_user_rules().unwrap(), ["original"]);
        assert_eq!(
            flm.cached_subscription("a", "https://a.test/list")
                .unwrap()
                .unwrap()
                .0,
            "||original.test^"
        );
        assert!(
            flm.cached_subscription("a", "https://b.test/list")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn flm_boots_pure_byol_persists_lists_applies_diff_and_compiles_snapshot() {
        let dir = std::env::temp_dir().join(format!("adshield-flm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("flm.sqlite");
        let snap_path = dir.join("rules.stage.bin");

        // 1. Fresh DB starts with 0 built-in blocklists (pure BYOL).
        {
            let flm = FilterListManager::open(&db_path).expect("open db");
            assert!(flm.list_subscriptions().expect("list").is_empty());
            assert!(flm.load_all_fetched_bodies().expect("bodies").is_empty());

            let initial_body = "\
! Title: Privacy Test
! Expires: 4 hours
! Diff-Path: patches/v2.patch
||tracker-a.example.invalid^
194.105.148.87:443$network
";
            let dirs = flm
                .store_subscription_body(
                    "sub-1",
                    "Privacy Test",
                    SourceKind::Https,
                    "https://filters.example.invalid/privacy.txt",
                    true,
                    initial_body,
                    Some("\"etag-1\""),
                    None,
                    Some("Direct"),
                    2,
                )
                .expect("store body");
            assert_eq!(dirs.expires_secs, Some(4 * 3600));
            flm.replace_user_rules(&["@@||safe.tracker-a.example.invalid^".to_owned()])
                .expect("store user rules");
        }

        // 2. Re-open after simulated app restart: bodies & user rules survive intact!
        {
            let flm = FilterListManager::open(&db_path).expect("reopen db");
            let bodies = flm.load_all_fetched_bodies().expect("load bodies");
            assert_eq!(bodies.len(), 1);
            assert!(bodies["sub-1"].contains("tracker-a.example.invalid"));
            assert_eq!(
                flm.list_user_rules().expect("user rules"),
                vec!["@@||safe.tracker-a.example.invalid^"]
            );

            // Apply differential patch adding a new tracker domain.
            let patch = "a5 1\n||tracker-b.example.invalid^\n";
            let patched = flm
                .apply_diff_update("sub-1", patch, Some("\"etag-2\""), Some("Mirror-1"))
                .expect("apply diff");
            assert!(patched.contains("tracker-b.example.invalid"));

            // Compile flat binary snapshot to file and verify zero-copy evaluation.
            let desc = flm
                .compile_snapshot_to_file(&snap_path)
                .expect("compile snapshot");
            assert_eq!(desc.generation, 1);
            assert!(desc.rule_count >= 4);
            assert!(snap_path.exists());

            let bytes = std::fs::read(&snap_path).expect("read snapshot");
            let snap = adshield_filter::OwnedSnapshot::from_bytes(bytes).expect("verify snapshot");
            assert!(
                snap.evaluate_domain("tracker-b.example.invalid")
                    .is_blocked()
            );
            assert!(
                !snap
                    .evaluate_domain("safe.tracker-a.example.invalid")
                    .is_blocked()
            );
            assert!(
                snap.evaluate_network_ip("194.105.148.87".parse().unwrap(), 443)
                    .is_blocked()
            );

            let meta = flm
                .latest_snapshot_meta()
                .expect("meta")
                .expect("some meta");
            assert_eq!(meta.generation, 1);
            assert_eq!(meta.blake3_hex, desc.blake3_hex);

            flm.clear_all_data().expect("clear");
            assert!(flm.list_subscriptions().expect("list").is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
