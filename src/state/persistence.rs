//! Persistent configuration (`nsh_core::storage::Storage`), desktop `adshield-flm` SQLite WAL
//! bridge, and lightweight atomic file cache for mobile (iOS / Android) subscription payloads.

#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
#[cfg(any(
    test,
    target_os = "android",
    target_os = "ios",
    target_os = "macos",
    target_os = "windows",
    target_os = "linux"
))]
use std::path::{Path, PathBuf};

use super::*;

/// Parses a persisted JSON snapshot, prunes all legacy built-in preset IDs and empty-URL
/// rows (pure BYOL migration), preserves user-added `https://` URL sources, `local://`
/// imported files, and `user_rules`, migrates unknown upstreams to `cloudflare-doh`, and
/// enforces explicit privacy consent before allowing protection to start active.
#[must_use]
pub fn parse_persisted_state(raw: &str) -> PersistedState {
    let Ok(mut state) = serde_json::from_str::<PersistedState>(raw) else {
        return PersistedState::default();
    };

    // Pure BYOL migration: remove any legacy built-in preset references and empty-URL rows.
    state.enabled_presets.clear();
    state.known_presets.clear();
    state
        .custom_subscriptions
        .retain(|sub| !sub.url.trim().is_empty());

    if upstream_preset_by_id(&state.upstream_id).is_none() {
        state.upstream_id = UPSTREAM_PRESETS[0].id.to_owned();
    }

    if !state.privacy_consent_accepted {
        state.protection_enabled = false;
    }
    if !state.https_mitm_consent_accepted {
        state.https_mitm_enabled = false;
    }

    state
}

pub(super) fn load_persisted_state() -> PersistedState {
    Storage::get_item(STORAGE_KEY)
        .map(|raw| parse_persisted_state(&raw))
        .unwrap_or_else(|| PersistedState {
            upstream_id: default_upstream_id_for_locale().to_owned(),
            ..PersistedState::default()
        })
}

/// Sanitizes a subscription identifier into a safe filename stem (`[a-zA-Z0-9_-]`, max 96 chars).
#[cfg(any(test, target_os = "android", target_os = "ios"))]
#[must_use]
pub(crate) fn safe_subscription_cache_stem(id: &str) -> Option<String> {
    let clean: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(96)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

/// Saves a validated subscription payload atomically (`*.tmp` + rename) into `dir`.
#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn save_subscription_body_to_dir(dir: &Path, id: &str, body: &str) {
    let Some(stem) = safe_subscription_cache_stem(id) else {
        return;
    };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!("{stem}.tmp"));
    let final_path = dir.join(format!("{stem}.txt"));
    if std::fs::write(&tmp, body.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, &final_path);
    }
}

/// Restores cached subscription bodies from `dir`, restricted strictly to `valid_ids`.
#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn load_subscription_bodies_from_dir(
    dir: &Path,
    valid_ids: &HashSet<&str>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if valid_ids.is_empty() {
        return out;
    }
    for &id in valid_ids {
        let Some(stem) = safe_subscription_cache_stem(id) else {
            continue;
        };
        let path = dir.join(format!("{stem}.txt"));
        if let Ok(text) = std::fs::read_to_string(&path)
            && !text.is_empty()
        {
            out.insert(id.to_owned(), text);
        }
    }
    out
}

/// Prunes cached `.txt` / `.tmp` files in `dir` whose subscription IDs are no longer active.
#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn prune_subscription_dir(dir: &Path, valid_ids: &HashSet<&str>) {
    let allowed: HashSet<String> = valid_ids
        .iter()
        .filter_map(|id| safe_subscription_cache_stem(id))
        .collect();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("txt" | "tmp")) {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if !allowed.contains(stem) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Deletes all cached subscription payload files inside `dir`.
#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn clear_subscription_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("txt" | "tmp")
        ) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(super) fn mobile_subscription_cache_dir() -> Option<PathBuf> {
    if crate::uses_ephemeral_storage() {
        return None;
    }
    #[cfg(target_os = "android")]
    {
        if let Some(dir) = crate::mobile_platform::android_vpn_subscriptions_dir() {
            return Some(dir);
        }
    }
    #[cfg(target_os = "ios")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Some(
                PathBuf::from(home)
                    .join("Library")
                    .join("Caches")
                    .join("com.adshield.app")
                    .join("subscriptions"),
            );
        }
    }
    None
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(super) fn restore_mobile_subscription_payloads(
    custom_subs: &[CustomSubscription],
) -> BTreeMap<String, String> {
    let Some(dir) = mobile_subscription_cache_dir() else {
        return BTreeMap::new();
    };
    let valid_ids: HashSet<&str> = custom_subs.iter().map(|s| s.id.as_str()).collect();
    let bodies = load_subscription_bodies_from_dir(&dir, &valid_ids);
    if !bodies.is_empty() {
        tracing::info!(
            restored_lists = bodies.len(),
            "Restored cached BYOL filter list bodies from mobile app-private cache"
        );
    }
    bodies
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn open_desktop_flm() -> Option<Arc<adshield_flm::FilterListManager>> {
    // Keep automated `nsh test` runs 100% isolated from the developer's live SQLite database.
    if crate::uses_ephemeral_storage() {
        return adshield_flm::FilterListManager::open_in_memory()
            .ok()
            .map(Arc::new);
    }
    let path = adshield_flm::default_desktop_db_path()?;
    match adshield_flm::FilterListManager::open(&path) {
        Ok(mgr) => Some(Arc::new(mgr)),
        Err(err) => {
            tracing::warn!(error = %err, "Failed opening desktop FLM SQLite database; using in-memory fallback");
            adshield_flm::FilterListManager::open_in_memory()
                .ok()
                .map(Arc::new)
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn restore_desktop_flm_payloads(
    flm: Option<&Arc<adshield_flm::FilterListManager>>,
    custom_subs: &[CustomSubscription],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let Some(flm) = flm else {
        return (BTreeMap::new(), BTreeMap::new());
    };
    let valid_ids: HashSet<&str> = custom_subs.iter().map(|s| s.id.as_str()).collect();
    if valid_ids.is_empty() {
        return (BTreeMap::new(), BTreeMap::new());
    }

    let mut bodies = flm.load_all_fetched_bodies().unwrap_or_default();
    bodies.retain(|id, _| valid_ids.contains(id.as_str()));

    let mut channels = flm.load_synced_channels().unwrap_or_default();
    channels.retain(|id, _| valid_ids.contains(id.as_str()));

    if !bodies.is_empty() {
        tracing::info!(
            restored_lists = bodies.len(),
            "Restored persisted BYOL filter list bodies from desktop FLM SQLite WAL"
        );
    }
    (bodies, channels)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const ROOT_CA_PEM_FILE: &str = "root_ca.pem";
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const ROOT_CA_DER_FILE: &str = "root_ca.cer";
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const ROOT_CA_KEY_FILE: &str = "root_ca.key.pem";

/// Persisted local personal Root CA bundle loaded from (or freshly saved to) the desktop app data directory.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) struct PersistedDesktopRootCa {
    pub material: RootCaMaterial,
    pub cert_der: Vec<u8>,
    pub cert_path: Option<PathBuf>,
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn ensure_ca_path_not_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to access symlinked Root CA path",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn write_ca_file_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write as _;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Root CA file path has no parent directory",
        )
    })?;
    ensure_ca_path_not_symlink(parent)?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to overwrite symlinked or non-regular Root CA file",
        ));
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("root_ca");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        ensure_ca_path_not_symlink(path)?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn read_regular_ca_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read symlinked or non-regular Root CA file",
        ));
    }
    std::fs::read(path)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn desktop_root_ca_dir() -> Option<PathBuf> {
    if crate::uses_ephemeral_storage() {
        return None;
    }
    adshield_flm::default_desktop_db_path()
        .and_then(|db_path| db_path.parent().map(|dir| dir.join("ca")))
}

/// Loads an existing persisted Layer 2 Root CA from `ca_dir`, or generates and persists a new
/// local personal Root CA (`0700` dir, `0600` private key PEM, `0644` cert PEM + DER).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn load_or_create_root_ca_in_dir(
    ca_dir: &Path,
) -> Result<PersistedDesktopRootCa, String> {
    ensure_ca_path_not_symlink(ca_dir).map_err(|e| e.to_string())?;
    let pem_path = ca_dir.join(ROOT_CA_PEM_FILE);
    let cer_path = ca_dir.join(ROOT_CA_DER_FILE);
    let key_path = ca_dir.join(ROOT_CA_KEY_FILE);

    if pem_path.exists() && key_path.exists() {
        ensure_ca_path_not_symlink(&pem_path).map_err(|e| e.to_string())?;
        ensure_ca_path_not_symlink(&key_path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let cert_pem =
            String::from_utf8(read_regular_ca_bytes(&pem_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let key_pem =
            String::from_utf8(read_regular_ca_bytes(&key_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if let Ok(material) = RootCaMaterial::from_pem(&cert_pem, &key_pem) {
            let cert_der = match read_regular_ca_bytes(&cer_path) {
                Ok(der) if !der.is_empty() => der,
                _ => {
                    let der = material.cert_der().to_vec();
                    let _ = write_ca_file_atomic(&cer_path, &der, 0o644);
                    der
                }
            };
            return Ok(PersistedDesktopRootCa {
                material,
                cert_der,
                cert_path: Some(cer_path),
            });
        }
        tracing::warn!(
            "Existing persisted Root CA could not be parsed; regenerating local personal CA"
        );
    }

    let material = RootCaMaterial::generate_local_personal_ca().map_err(|e| e.to_string())?;
    let cert_der = material.cert_der().to_vec();
    let key_pem = material.key_pem_zeroizing();

    write_ca_file_atomic(&key_path, key_pem.as_bytes(), 0o600).map_err(|e| e.to_string())?;
    write_ca_file_atomic(&pem_path, material.cert_pem().as_bytes(), 0o644)
        .map_err(|e| e.to_string())?;
    write_ca_file_atomic(&cer_path, &cert_der, 0o644).map_err(|e| e.to_string())?;

    Ok(PersistedDesktopRootCa {
        material,
        cert_der,
        cert_path: Some(cer_path),
    })
}

/// Securely removes persisted Root CA files from `ca_dir` (zero-filling `root_ca.key.pem` first).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn remove_root_ca_in_dir(ca_dir: &Path) {
    use std::io::Write as _;

    if ensure_ca_path_not_symlink(ca_dir).is_err() {
        return;
    }
    let key_path = ca_dir.join(ROOT_CA_KEY_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&key_path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
    {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&key_path) {
            let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024)];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(&key_path);
    }
    for name in [ROOT_CA_PEM_FILE, ROOT_CA_DER_FILE] {
        let path = ca_dir.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = std::fs::remove_file(&path);
        }
    }
    let _ = std::fs::remove_dir(ca_dir);
}

/// Loads (or generates & persists) the desktop Layer 2 Root CA in the app data directory.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn load_or_create_desktop_root_ca() -> Option<PersistedDesktopRootCa> {
    if crate::uses_ephemeral_storage() {
        return None;
    }
    if let Some(ca_dir) = desktop_root_ca_dir() {
        match load_or_create_root_ca_in_dir(&ca_dir) {
            Ok(persisted) => return Some(persisted),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Failed persisting desktop Root CA to app data directory; falling back to ephemeral in-memory CA"
                );
            }
        }
    }
    let material = RootCaMaterial::generate_local_personal_ca().ok()?;
    let cert_der = material.cert_der().to_vec();
    Some(PersistedDesktopRootCa {
        material,
        cert_der,
        cert_path: None,
    })
}

/// Removes any persisted desktop Layer 2 Root CA files from the app data directory.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn clear_desktop_root_ca() {
    if let Some(ca_dir) = desktop_root_ca_dir() {
        remove_root_ca_in_dir(&ca_dir);
    }
}

impl AppController {
    pub(super) fn persist(&self) {
        let subs = self.subscriptions.get_untracked();
        let custom_subscriptions = subs
            .iter()
            .filter(|r| r.is_custom && !r.url.trim().is_empty())
            .map(|r| CustomSubscription {
                id: r.id.clone(),
                name: r.name.clone(),
                url: r.url.clone(),
                enabled: r.enabled,
            })
            .collect();

        let user_rules = self.user_rules.get_untracked();
        let snapshot = PersistedState {
            protection_enabled: self.protection_enabled.get_untracked(),
            privacy_consent_accepted: self.privacy_consent_accepted.get_untracked(),
            onboarding_dismissed: self.onboarding_dismissed.get_untracked(),
            block_mode: self.block_mode.get_untracked(),
            upstream_id: self.upstream_id.get_untracked(),
            cname_uncloaking: self.cname_uncloaking.get_untracked(),
            cache_enabled: self.cache_enabled.get_untracked(),
            query_logging_enabled: self.query_logging_enabled.get_untracked(),
            appearance: self.appearance.get_untracked(),
            accent: self.accent.get_untracked(),
            language: self.language.get_untracked(),
            github_mirror_mode: self.github_mirror_mode.get_untracked(),
            custom_github_mirror: self.custom_github_mirror.get_untracked(),
            enabled_presets: Vec::new(),
            known_presets: Vec::new(),
            custom_subscriptions,
            user_rules: user_rules.clone(),
            bypassed_apps: self.bypassed_apps.get_untracked(),
            show_status_notification: self.show_status_notification.get_untracked(),
            background_silent_mode: self.background_silent_mode.get_untracked(),
            mobile_guide_dismissed: self.mobile_guide_dismissed.get_untracked(),
            battery_unrestricted_confirmed: self.battery_unrestricted_confirmed.get_untracked(),
            https_mitm_enabled: self.https_mitm_enabled.get_untracked(),
            https_mitm_consent_accepted: self.https_mitm_consent_accepted.get_untracked(),
            https_filter_http3: self.https_filter_http3.get_untracked(),
            https_strip_ech: self.https_strip_ech.get_untracked(),
            ssl_exclusions: self.ssl_exclusions.get_untracked(),
            stealth_enabled: self.stealth_enabled.get_untracked(),
            stealth_strip_tracking: self.stealth_strip_tracking.get_untracked(),
            stealth_dnt_gpc: self.stealth_dnt_gpc.get_untracked(),
            stealth_hide_referrer: self.stealth_hide_referrer.get_untracked(),
            stealth_block_webrtc: self.stealth_block_webrtc.get_untracked(),
            antidpi_enabled: self.antidpi_enabled.get_untracked(),
            dns_filter_browser_doh: self.dns_filter_browser_doh.get_untracked(),
            dns_sequoia_private_relay: self.dns_sequoia_private_relay.get_untracked(),
            dns_fallback_domains: self.dns_fallback_domains.get_untracked(),
            custom_sdns_stamp: self.custom_sdns_stamp.get_untracked(),
            filtered_apps: self.filtered_apps.get_untracked(),
            har_recording_enabled: self.har_recording_enabled.get_untracked(),
        };

        if let Ok(json) = serde_json::to_string(&snapshot) {
            let _ = Storage::set_item(STORAGE_KEY, json);
        }

        self.sync_desktop_flm_metadata(&subs, &user_rules);
        self.prune_mobile_subscription_cache(&subs);
    }

    /// Persists a freshly downloaded or locally imported subscription body into desktop FLM
    /// SQLite WAL (updating `last_download_time` / BLAKE3 / `expires_secs`) or mobile file cache.
    ///
    /// Called strictly on download/import/undo — NEVER on unrelated UI settings toggles — so
    /// desktop automatic refresh schedules (`last_download_time` + `expires_secs`) stay accurate.
    pub(super) fn persist_subscription_body(
        &self,
        row: &SubscriptionRow,
        body: &str,
        channel: Option<&str>,
    ) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(flm) = self.flm.as_ref() {
            let kind = if row.url.starts_with("local://") {
                adshield_flm::SourceKind::LocalFile
            } else {
                adshield_flm::SourceKind::Https
            };
            let _ = flm.store_subscription_body(
                &row.id,
                &row.name,
                kind,
                &row.url,
                row.enabled,
                body,
                None,
                None,
                channel,
                row.rule_count,
            );
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = channel;
            if let Some(dir) = mobile_subscription_cache_dir() {
                save_subscription_body_to_dir(&dir, &row.id, body);
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (row, body, channel);
        }
    }

    /// Synchronizes only subscription metadata (`enabled`, `name`, removals) and `user_rules` to
    /// desktop FLM without touching `raw_body` or resetting `last_download_time`.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    fn sync_desktop_flm_metadata(&self, subs: &[SubscriptionRow], user_rules: &[String]) {
        let Some(flm) = self.flm.as_ref() else {
            return;
        };

        let active_ids: HashSet<&str> = subs.iter().map(|r| r.id.as_str()).collect();
        if let Ok(existing) = flm.list_subscriptions() {
            for item in existing {
                if !active_ids.contains(item.id.as_str()) {
                    let _ = flm.remove_subscription(&item.id);
                }
            }
        }

        for row in subs {
            if !row.is_custom || row.url.trim().is_empty() {
                continue;
            }
            let kind = if row.url.starts_with("local://") {
                adshield_flm::SourceKind::LocalFile
            } else {
                adshield_flm::SourceKind::Https
            };
            let _ = flm.upsert_subscription(&row.id, &row.name, kind, &row.url, row.enabled);
        }
        let _ = flm.replace_user_rules(user_rules);
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    fn sync_desktop_flm_metadata(&self, _subs: &[SubscriptionRow], _user_rules: &[String]) {}

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn prune_mobile_subscription_cache(&self, subs: &[SubscriptionRow]) {
        if let Some(dir) = mobile_subscription_cache_dir() {
            let active_ids: HashSet<&str> = subs.iter().map(|r| r.id.as_str()).collect();
            prune_subscription_dir(&dir, &active_ids);
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn prune_mobile_subscription_cache(&self, _subs: &[SubscriptionRow]) {}

    /// Clears persisted desktop FLM SQLite rows and mobile subscription cache files.
    pub(super) fn clear_desktop_flm(&self) {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(flm) = self.flm.as_ref() {
            let _ = flm.clear_all_data();
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if let Some(dir) = mobile_subscription_cache_dir() {
            clear_subscription_dir(&dir);
        }
    }

    /// Compiles and atomically stages `rules.stage.bin` from the desktop SQLite WAL store.
    ///
    /// Returns [`adshield_proto::SnapshotDescriptor`] ready to be handed off over XPC to the
    /// macOS System Extension or local Tier 3 proxy.
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[must_use]
    pub fn stage_desktop_snapshot(&self) -> Option<adshield_proto::SnapshotDescriptor> {
        let flm = self.flm.as_ref()?;
        if crate::uses_ephemeral_storage() {
            return flm.compile_snapshot_bytes().ok().map(|(_, desc)| desc);
        }
        let db_path = adshield_flm::default_desktop_db_path()?;
        let stage_path = db_path.parent()?.join("rules.stage.bin");
        match flm.compile_snapshot_to_file(&stage_path) {
            Ok(desc) => Some(desc),
            Err(err) => {
                tracing::warn!(error = %err, "Failed staging desktop binary rule snapshot");
                None
            }
        }
    }
}

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod tests {
    use super::*;

    #[test]
    fn desktop_tests_do_not_resolve_user_storage() {
        assert!(desktop_root_ca_dir().is_none());
        assert!(crate::uses_ephemeral_storage());
    }

    #[test]
    fn restore_desktop_flm_payloads_filters_to_active_subscriptions_only() {
        let flm = Arc::new(adshield_flm::FilterListManager::open_in_memory().expect("mem flm"));
        flm.store_subscription_body(
            "keep-sub",
            "Keep List",
            adshield_flm::SourceKind::Https,
            "https://filters.example.invalid/keep.txt",
            true,
            "||tracker.example.invalid^\n",
            None,
            None,
            Some("jsDelivr"),
            1,
        )
        .expect("store keep");
        flm.store_subscription_body(
            "removed-sub",
            "Removed List",
            adshield_flm::SourceKind::Https,
            "https://filters.example.invalid/removed.txt",
            true,
            "||stale.example.invalid^\n",
            None,
            None,
            Some("Direct"),
            1,
        )
        .expect("store removed");

        let persisted_subs = vec![CustomSubscription {
            id: "keep-sub".to_owned(),
            name: "Keep List".to_owned(),
            url: "https://filters.example.invalid/keep.txt".to_owned(),
            enabled: true,
        }];
        let (bodies, channels) = restore_desktop_flm_payloads(Some(&flm), &persisted_subs);
        assert_eq!(bodies.len(), 1);
        assert!(bodies.contains_key("keep-sub"));
        assert!(!bodies.contains_key("removed-sub"));
        assert_eq!(
            channels.get("keep-sub").map(String::as_str),
            Some("jsDelivr")
        );

        // Metadata-only upsert MUST preserve stored body & last_download_time for auto-refresh!
        let before = flm
            .list_subscriptions()
            .expect("list")
            .into_iter()
            .find(|s| s.id == "keep-sub")
            .expect("keep-sub exists");
        flm.upsert_subscription(
            "keep-sub",
            "Keep List Renamed",
            adshield_flm::SourceKind::Https,
            "https://filters.example.invalid/keep.txt",
            false,
        )
        .expect("upsert metadata");
        let after = flm
            .list_subscriptions()
            .expect("list after")
            .into_iter()
            .find(|s| s.id == "keep-sub")
            .expect("keep-sub still exists");
        assert_eq!(after.last_download_time, before.last_download_time);
        assert_eq!(after.name, "Keep List Renamed");
        assert!(!after.enabled);
        let bodies_after = flm.load_all_fetched_bodies().expect("bodies after");
        assert!(bodies_after.contains_key("keep-sub"));
    }

    #[test]
    fn mobile_file_cache_saves_loads_prunes_and_clears_safely() {
        let dir =
            std::env::temp_dir().join(format!("adshield-sub-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        save_subscription_body_to_dir(&dir, "sub-alpha", "||alpha.example.invalid^\n");
        save_subscription_body_to_dir(&dir, "sub-beta", "||beta.example.invalid^\n");
        // Path traversal characters are sanitized out safely.
        assert_eq!(
            safe_subscription_cache_stem("../evil/sub"),
            Some("evilsub".to_owned())
        );

        let valid: HashSet<&str> = ["sub-alpha"].into_iter().collect();
        let loaded = load_subscription_bodies_from_dir(&dir, &valid);
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded.get("sub-alpha").map(String::as_str),
            Some("||alpha.example.invalid^\n")
        );

        prune_subscription_dir(&dir, &valid);
        assert!(dir.join("sub-alpha.txt").exists());
        assert!(!dir.join("sub-beta.txt").exists());

        clear_subscription_dir(&dir);
        assert!(!dir.join("sub-alpha.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_root_ca_persists_with_0600_reuses_across_restart_and_removes_cleanly() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base_dir = std::env::temp_dir().join(format!(
            "adshield-root-ca-test-{}-{nanos}",
            std::process::id()
        ));
        let ca_dir = base_dir.join("ca");

        let first = load_or_create_root_ca_in_dir(&ca_dir).expect("create initial Root CA");
        let pem_path = ca_dir.join(ROOT_CA_PEM_FILE);
        let cer_path = ca_dir.join(ROOT_CA_DER_FILE);
        let key_path = ca_dir.join(ROOT_CA_KEY_FILE);
        assert!(pem_path.is_file());
        assert!(cer_path.is_file());
        assert!(key_path.is_file());
        assert_eq!(first.cert_path.as_deref(), Some(cer_path.as_path()));
        assert!(!first.cert_der.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = std::fs::symlink_metadata(&ca_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let key_mode = std::fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(key_mode, 0o600);
        }

        // Reloading simulates an app restart: exact key and DER bytes must be reused.
        let reloaded = load_or_create_root_ca_in_dir(&ca_dir).expect("reload persisted Root CA");
        assert_eq!(reloaded.cert_der, first.cert_der);
        assert_eq!(
            reloaded.material.key_pkcs8_der(),
            first.material.key_pkcs8_der()
        );
        assert_eq!(reloaded.cert_path, first.cert_path);

        // Reloaded Root CA must cleanly mint an ephemeral Intermediate CA and leaf cert.
        let inter = reloaded
            .material
            .mint_intermediate_ca(DEFAULT_INTERMEDIATE_CA_TTL)
            .expect("mint intermediate from reloaded Root CA");
        let leaf = inter
            .mint_leaf("example.test", &[], 30)
            .expect("mint leaf from reloaded intermediate");
        assert_eq!(leaf.chain_der.len(), 2);

        // Removal wipes key, PEM, and DER cleanly (used on Clear All Local Data / Reset Defaults).
        remove_root_ca_in_dir(&ca_dir);
        assert!(!key_path.exists());
        assert!(!pem_path.exists());
        assert!(!cer_path.exists());

        #[cfg(unix)]
        {
            std::fs::create_dir_all(&ca_dir).unwrap();
            let victim = base_dir.join("victim.pem");
            std::fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, &key_path).unwrap();
            assert!(load_or_create_root_ca_in_dir(&ca_dir).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        }

        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
