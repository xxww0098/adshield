//! Local offline-only `#0 HarWriter`, `#1 Safebrowsing`, `#6 Parental`, and `#9 LocalAPI` token stores.

use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use adshield_filter::normalize_domain;
use adshield_proto::hex_encode;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use http::{Method, StatusCode};
use parking_lot::{Mutex, RwLock};
use ring::{hmac, rand::SystemRandom};

use super::LOCAL_API_TOKEN_MAX_TTL;

/// `#0 HarWriter`: Strictly opt-in (disabled by default) HAR 1.2 diagnostic recorder writing `0600` files.
#[derive(Debug, Default)]
pub struct HarRecorder {
    target_path: Mutex<Option<PathBuf>>,
    entries: Mutex<Vec<serde_json::Value>>,
}

impl HarRecorder {
    /// Configures the output HAR file path (`None` disables recording).
    pub fn set_output_path(&self, path: Option<PathBuf>) {
        *self.target_path.lock() = path;
    }

    /// Records a single HTTP request/response entry when `har_recording_enabled` is true.
    pub fn record_entry(
        &self,
        method: &Method,
        url: &str,
        status: StatusCode,
        elapsed_ms: f64,
        resp_bytes: usize,
    ) {
        let entry = serde_json::json!({
            "startedDateTime": unix_iso8601_now(),
            "time": elapsed_ms,
            "request": {
                "method": method.as_str(),
                "url": url,
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "queryString": [],
                "headersSize": -1,
                "bodySize": -1,
            },
            "response": {
                "status": status.as_u16(),
                "statusText": status.canonical_reason().unwrap_or(""),
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "content": { "size": resp_bytes, "mimeType": "" },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": resp_bytes,
            },
            "cache": {},
            "timings": { "send": 0, "wait": elapsed_ms, "receive": 0 }
        });
        let mut guard = self.entries.lock();
        if guard.len() >= 1024 {
            guard.remove(0);
        }
        guard.push(entry);
    }

    /// Returns a cloned snapshot of all in-memory recorded HAR 1.2 entries.
    #[must_use]
    pub fn entries_snapshot(&self) -> Vec<serde_json::Value> {
        self.entries.lock().clone()
    }

    /// Flushes recorded HAR 1.2 JSON to disk with strict `0600` owner-only permissions on Unix.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if writing fails.
    pub fn flush_to_disk(&self) -> std::io::Result<Option<PathBuf>> {
        let Some(path) = self.target_path.lock().clone() else {
            return Ok(None);
        };
        let entries = self.entries.lock().clone();
        write_har_file_0600(&path, &entries)?;
        Ok(Some(path))
    }
}

fn write_har_file_0600(path: &Path, entries: &[serde_json::Value]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let har = serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "AdShield", "version": env!("CARGO_PKG_VERSION") },
            "entries": entries,
        }
    });
    let bytes = serde_json::to_vec_pretty(&har).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

/// `#1 SafebrowsingFilter`: 100% offline BYOL local threat / phishing domain set (default empty, zero telemetry).
#[derive(Debug, Default)]
pub struct LocalSafebrowsingStore {
    blocked_domains: RwLock<HashSet<String>>,
}

impl LocalSafebrowsingStore {
    /// Creates an empty pure-BYOL store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the local threat domains from user-imported open-source threat feeds.
    pub fn set_domains<I: IntoIterator<Item = String>>(&self, domains: I) {
        let mut set = HashSet::new();
        for d in domains {
            if let Some(norm) = normalize_domain(&d) {
                set.insert(norm);
            }
        }
        *self.blocked_domains.write() = set;
    }

    /// Returns `true` if `host` or any parent suffix is listed in the local BYOL threat store.
    #[must_use]
    pub fn is_threat(&self, host: &str) -> bool {
        let Some(norm) = normalize_domain(host) else {
            return false;
        };
        let guard = self.blocked_domains.read();
        if guard.is_empty() {
            return false;
        }
        let mut cur: &str = &norm;
        loop {
            if guard.contains(cur) {
                return true;
            }
            match cur.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => cur = parent,
                _ => return false,
            }
        }
    }
}

/// `#6 ParentalControlFilter`: 100% local adult domain store + Argon2 password verifier.
#[derive(Debug, Default)]
pub struct LocalParentalStore {
    adult_domains: RwLock<HashSet<String>>,
    temp_unlocked_until: Mutex<Option<Instant>>,
}

impl LocalParentalStore {
    /// Creates an empty pure-BYOL parental store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the user-selected local adult domain blocklist.
    pub fn set_adult_domains<I: IntoIterator<Item = String>>(&self, domains: I) {
        let mut set = HashSet::new();
        for d in domains {
            if let Some(norm) = normalize_domain(&d) {
                set.insert(norm);
            }
        }
        *self.adult_domains.write() = set;
    }

    /// Verifies `password` against an Argon2 PHC hash string stored in `LocalParentalConfig`.
    #[must_use]
    pub fn verify_password(phc_hash: &str, password: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(phc_hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }

    /// Grants a short local temporary unlock after successful password verification.
    pub fn grant_temporary_unlock(&self, duration: Duration) {
        *self.temp_unlocked_until.lock() = Some(Instant::now() + duration);
    }

    /// Returns `true` if parental blocking is temporarily unlocked.
    #[must_use]
    pub fn is_temporarily_unlocked(&self) -> bool {
        self.temp_unlocked_until
            .lock()
            .is_some_and(|exp| exp > Instant::now())
    }

    /// Returns `true` if `host` matches a local user-configured adult domain.
    #[must_use]
    pub fn is_adult_domain(&self, host: &str) -> bool {
        if self.is_temporarily_unlocked() {
            return false;
        }
        let Some(norm) = normalize_domain(host) else {
            return false;
        };
        let guard = self.adult_domains.read();
        if guard.is_empty() {
            return false;
        }
        let mut cur: &str = &norm;
        loop {
            if guard.contains(cur) {
                return true;
            }
            match cur.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => cur = parent,
                _ => return false,
            }
        }
    }
}

/// `#9 BrowserApiFilter`: Single-use, URL-bound, short-TTL (<= 120s) HMAC-SHA256 token store
/// plus temporary per-URL bypass table (resolving Ch 17.11 token leakage & replay risks).
#[derive(Debug)]
pub struct LocalApiTokenStore {
    hmac_key: hmac::Key,
    issued_tokens: Mutex<HashMap<String, (String, Instant)>>,
    temporary_bypasses: Mutex<HashMap<String, Instant>>,
}

impl Default for LocalApiTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalApiTokenStore {
    /// Creates a new [`LocalApiTokenStore`] with a cryptographically random ephemeral HMAC-SHA256 key.
    #[must_use]
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let mut secret = [0u8; 32];
        let _ = ring::rand::SecureRandom::fill(&rng, &mut secret);
        Self {
            hmac_key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            issued_tokens: Mutex::new(HashMap::new()),
            temporary_bypasses: Mutex::new(HashMap::new()),
        }
    }

    /// Mints a single-use token cryptographically bound to `target_url` with TTL clamped <= 120s.
    #[must_use]
    pub fn issue_token(&self, target_url: &str, ttl: Duration) -> String {
        let clamped = ttl.min(LOCAL_API_TOKEN_MAX_TTL);
        let rng = SystemRandom::new();
        let mut nonce = [0u8; 16];
        let _ = ring::rand::SecureRandom::fill(&rng, &mut nonce);
        let nonce_hex = hex_encode(&nonce);
        let msg = format!("{nonce_hex}|{target_url}");
        let sig = hmac::sign(&self.hmac_key, msg.as_bytes());
        let token = format!("{nonce_hex}.{}", hex_encode(sig.as_ref()));

        let mut guard = self.issued_tokens.lock();
        let now = Instant::now();
        guard.retain(|_, (_, exp)| *exp > now);
        guard.insert(token.clone(), (target_url.to_owned(), now + clamped));
        token
    }

    /// Consumes and verifies a single-use token bound to `target_url`.
    /// Returns `true` at most once and ONLY when `target_url` matches verbatim and TTL has not expired.
    #[must_use]
    pub fn consume_token(&self, token: &str, target_url: &str) -> bool {
        let Some((nonce_hex, sig_hex)) = token.split_once('.') else {
            return false;
        };
        let Ok(sig_bytes) = hex_decode(sig_hex) else {
            return false;
        };
        let msg = format!("{nonce_hex}|{target_url}");
        if hmac::verify(&self.hmac_key, msg.as_bytes(), &sig_bytes).is_err() {
            return false;
        }
        let mut guard = self.issued_tokens.lock();
        let Some((bound_url, exp)) = guard.remove(token) else {
            return false; // Already consumed or unknown (replay blocked!)
        };
        exp > Instant::now() && bound_url == target_url
    }

    /// Registers a temporary bypass for `target_url` (e.g., user clicked "Proceed anyway" on block page).
    pub fn register_temporary_bypass(&self, target_url: &str, ttl: Duration) {
        let mut guard = self.temporary_bypasses.lock();
        let now = Instant::now();
        guard.retain(|_, exp| *exp > now);
        guard.insert(
            target_url.to_owned(),
            now + ttl.min(Duration::from_secs(300)),
        );
    }

    /// Returns `true` if `target_url` has an active temporary bypass.
    #[must_use]
    pub fn is_temporarily_bypassed(&self, target_url: &str) -> bool {
        let mut guard = self.temporary_bypasses.lock();
        if let Some(exp) = guard.get(target_url) {
            if *exp > Instant::now() {
                return true;
            }
            guard.remove(target_url);
        }
        false
    }
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| ())?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| ())?);
    }
    Ok(out)
}

fn unix_iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("1970-01-01T00:00:00Z+{secs}s")
}
