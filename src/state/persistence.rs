//! Persistent configuration (`nsh_core::storage::Storage`), desktop `adshield-flm` SQLite WAL
//! bridge, and lightweight atomic file cache for mobile (iOS / Android) subscription payloads.

#[cfg(any(test, target_os = "ios", target_os = "android"))]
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
        state.mobile_pairing = None;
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
pub(super) fn save_subscription_body_to_dir(
    dir: &Path,
    id: &str,
    body: &str,
) -> std::io::Result<()> {
    let stem = safe_subscription_cache_stem(id)
        .ok_or_else(|| std::io::Error::other("empty subscription cache filename"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{stem}.tmp"));
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, dir.join(format!("{stem}.txt")))
}

#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn store_downloaded_bodies(
    dir: &Path,
    updates: &mut BTreeMap<String, SubscriptionPayload>,
) -> usize {
    let attempted = updates.len();
    updates.retain(
        |id, body| match save_subscription_body_to_dir(dir, id, &body.text) {
            Ok(()) => {
                body.needs_save = false;
                true
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed storing downloaded list");
                false
            }
        },
    );
    attempted - updates.len()
}

/// Whether a paired mobile VPN needs a fresh local copy of an HTTPS list.
#[cfg(any(test, target_os = "android", target_os = "ios"))]
pub(super) fn mobile_subscription_due(dir: &Path, id: &str, now: std::time::SystemTime) -> bool {
    let Some(stem) = safe_subscription_cache_stem(id) else {
        return false;
    };
    let modified = std::fs::metadata(dir.join(format!("{stem}.txt"))).and_then(|m| m.modified());
    modified.map_or(true, |last| {
        now.duration_since(last).unwrap_or_default() >= Duration::from_secs(24 * 3600)
    })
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
pub(super) fn clear_subscription_dir(dir: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("txt" | "tmp")
        ) {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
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
            tracing::warn!(error = %err, "Failed opening desktop FLM SQLite database");
            None
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn restore_desktop_flm_payloads(
    flm: Option<&Arc<adshield_flm::FilterListManager>>,
    custom_subs: &[CustomSubscription],
) -> BTreeMap<String, SubscriptionPayload> {
    let mut payloads = BTreeMap::new();
    if let Some(flm) = flm {
        for row in custom_subs {
            match flm.cached_subscription(&row.id, &row.url) {
                Ok(Some((text, channel))) => {
                    payloads.insert(
                        row.id.clone(),
                        SubscriptionPayload {
                            text: Rc::new(text),
                            channel,
                            needs_save: false,
                        },
                    );
                }
                Ok(None) => {}
                Err(err) => tracing::warn!(error = %err, "Failed restoring cached subscription"),
            }
        }
    }
    payloads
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

pub(super) fn configured_lists(rows: &[SubscriptionRow]) -> Vec<CustomSubscription> {
    rows.iter()
        .filter(|r| r.is_custom && !r.url.trim().is_empty())
        .map(|r| CustomSubscription {
            id: r.id.clone(),
            name: r.name.clone(),
            url: r.url.clone(),
            enabled: r.enabled,
        })
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub(super) fn recover_rule_preferences(
    prefs: &mut PersistedState,
    store: Option<&adshield_flm::FilterListManager>,
) -> Option<i64> {
    #[derive(Deserialize)]
    struct Receipt {
        rule_revision: Option<i64>,
    }
    let (revision, json) = match store?.pending_rule_preferences() {
        Ok(value) => value?,
        Err(err) => {
            tracing::warn!(error = %err, "Failed reading pending preferences");
            return None;
        }
    };
    let saved = Storage::get_item(STORAGE_KEY)
        .and_then(|raw| serde_json::from_str::<Receipt>(&raw).ok())
        .and_then(|receipt| receipt.rule_revision);
    if saved != Some(revision) {
        match serde_json::from_str(&json) {
            Ok(recovered) => *prefs = recovered,
            Err(err) => {
                tracing::warn!(error = %err, "Invalid pending preferences");
                return None;
            }
        }
    }
    Some(revision)
}

impl AppController {
    pub(super) fn persist(&self) -> bool {
        if let Err(err) = self.save_preferences(
            &self.subscriptions.get_untracked(),
            self.user_rules.get_untracked(),
        ) {
            self.show_status_toast(self.lang_untracked().notice_file_write_failed(&err));
            return false;
        }
        true
    }

    fn preferences_for(&self, rows: &[SubscriptionRow], user_rules: Vec<String>) -> PersistedState {
        let custom_subscriptions = configured_lists(rows);
        PersistedState {
            mobile_pairing: self.mobile_pairing.get_untracked(),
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
            user_rules,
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
        }
    }

    pub(super) fn save_preferences(
        &self,
        rows: &[SubscriptionRow],
        user_rules: Vec<String>,
    ) -> Result<(), String> {
        let snapshot = self.preferences_for(rows, user_rules);
        #[derive(Serialize)]
        struct Save<'a> {
            #[serde(flatten)]
            state: &'a PersistedState,
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            #[serde(skip_serializing_if = "Option::is_none")]
            rule_revision: Option<i64>,
        }
        let saved = serde_json::to_string(&Save {
            state: &snapshot,
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            rule_revision: self.pending_rule_preferences.get(),
        })
        .map_err(|err| err.to_string())
        .and_then(|json| Storage::set_item(STORAGE_KEY, json).map_err(|err| err.to_string()));
        if let Err(err) = saved {
            tracing::warn!(error = %err, "Failed saving app preferences");
            return Err(err);
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if let Some(value) = self.pending_rule_preferences.get()
            && let Some(store) = &self.flm
            && let Err(err) = store.acknowledge_rule_preferences(value)
        {
            tracing::warn!(error = %err, "Failed acknowledging saved preferences");
            return Ok(());
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        self.pending_rule_preferences.set(None);
        Ok(())
    }

    /// Stores the proposed source revision before any runtime observes it.
    pub(super) fn persist_rule_sources(
        &self,
        _rows: &[SubscriptionRow],
        _rules: &[String],
        _payloads: &mut BTreeMap<String, SubscriptionPayload>,
    ) -> Result<(), String> {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            let flm = self.flm.as_ref().ok_or("rule database unavailable")?;
            let lists: Vec<_> = _rows
                .iter()
                .filter(|r| r.is_custom && !r.url.trim().is_empty())
                .map(|row| {
                    let update = _payloads
                        .get(&row.id)
                        .filter(|p| p.needs_save)
                        .map(|payload| adshield_flm::SubscriptionBody {
                            text: &payload.text,
                            channel: payload.channel.as_deref(),
                            rule_count: row.rule_count,
                        });
                    adshield_flm::SubscriptionSource {
                        id: &row.id,
                        name: &row.name,
                        kind: if row.is_local_import() {
                            adshield_flm::SourceKind::LocalFile
                        } else {
                            adshield_flm::SourceKind::Https
                        },
                        url: &row.url,
                        enabled: row.enabled,
                        update,
                    }
                })
                .collect();
            let projection = serde_json::to_string(&self.preferences_for(_rows, _rules.to_vec()))
                .map_err(|err| err.to_string())?;
            let revision = flm
                .replace_rule_sources(&lists, _rules, &projection)
                .map_err(|err| err.to_string())?;
            self.pending_rule_preferences.set(Some(revision));
            for payload in _payloads.values_mut() {
                payload.needs_save = false;
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if !crate::uses_ephemeral_storage() {
            let dir = mobile_subscription_cache_dir().ok_or("subscription storage unavailable")?;
            for (id, payload) in _payloads.iter_mut().filter(|(_, p)| p.needs_save) {
                save_subscription_body_to_dir(&dir, id, &payload.text)
                    .map_err(|err| err.to_string())?;
                payload.needs_save = false;
            }
        }
        Ok(())
    }

    /// Clears persisted desktop FLM SQLite rows and mobile subscription cache files.
    pub(super) fn clear_stored_rules(&self) -> Result<(), String> {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            let defaults = PersistedState {
                upstream_id: default_upstream_id_for_locale().to_owned(),
                ..Default::default()
            };
            let projection = serde_json::to_string(&defaults).map_err(|err| err.to_string())?;
            let revision = self
                .flm
                .as_ref()
                .ok_or("rule database unavailable")?
                .reset_rule_sources(&projection)
                .map_err(|err| err.to_string())?;
            self.pending_rule_preferences.set(Some(revision));
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            // Commit empty membership before the mobile cache is removed.
            let defaults = PersistedState {
                upstream_id: default_upstream_id_for_locale().to_owned(),
                ..Default::default()
            };
            let json = serde_json::to_string(&defaults).map_err(|err| err.to_string())?;
            Storage::set_item(STORAGE_KEY, json).map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub(super) fn publish_desktop_snapshot(&self) {
        if let Some(desc) = self.stage_desktop_snapshot()
            && let Err(err) = self.control_plane.borrow_mut().reload_snapshot(&desc)
        {
            tracing::warn!(error = %err, "Failed reloading control-plane snapshot");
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
        let stage_path = adshield_flm::default_desktop_snapshot_path()?;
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
        let bodies = restore_desktop_flm_payloads(Some(&flm), &persisted_subs);
        assert_eq!(bodies.len(), 1);
        assert!(bodies.contains_key("keep-sub"));
        assert!(!bodies.contains_key("removed-sub"));
        assert_eq!(bodies["keep-sub"].channel.as_deref(), Some("jsDelivr"));

        let mut replacement = persisted_subs.clone();
        replacement[0].url = "https://other.invalid/replaced".into();
        assert!(restore_desktop_flm_payloads(Some(&flm), &replacement).is_empty());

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

        save_subscription_body_to_dir(&dir, "sub-alpha", "||alpha.example.invalid^\n").unwrap();
        save_subscription_body_to_dir(&dir, "sub-beta", "||beta.example.invalid^\n").unwrap();
        let now = std::time::SystemTime::now();
        assert!(!mobile_subscription_due(&dir, "sub-alpha", now));
        assert!(mobile_subscription_due(
            &dir,
            "sub-alpha",
            now + Duration::from_secs(25 * 3600)
        ));
        assert!(mobile_subscription_due(&dir, "absent", now));
        assert!(!mobile_subscription_due(&dir, "", now));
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

        std::fs::create_dir(dir.join("fail.txt")).unwrap();
        let mut updates = BTreeMap::from([
            (
                "fail".into(),
                SubscriptionPayload::updated("lost".into(), None),
            ),
            (
                "keep".into(),
                SubscriptionPayload::updated("retained".into(), None),
            ),
        ]);
        assert_eq!(store_downloaded_bodies(&dir, &mut updates), 1);
        assert_eq!(updates.len(), 1);
        assert!(!updates["keep"].needs_save);
        assert_eq!(
            std::fs::read_to_string(dir.join("keep.txt")).unwrap(),
            "retained"
        );
        std::fs::remove_dir(dir.join("fail.txt")).unwrap();
        clear_subscription_dir(&dir).unwrap();
        assert!(!dir.join("sub-alpha.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_pairing_preserves_existing_rules_and_consent() {
        for bad in [
            serde_json::json!({"port": 12345, "mode": "Sharing", "key": "short"}),
            serde_json::json!({"mode": "unknown"}),
        ] {
            let raw = serde_json::json!({"privacy_consent_accepted":true, "user_rules":["||keep.test^"], "mobile_pairing":bad});
            let restored = parse_persisted_state(&raw.to_string());
            assert!(restored.mobile_pairing.is_none());
            assert!(restored.privacy_consent_accepted);
            assert_eq!(restored.user_rules, ["||keep.test^"]);
        }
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
