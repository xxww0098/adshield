//! 10-stage streaming HTTP filter chain (`#0 HarWriter` through `#9 BrowserApiFilter`),
//! strictly aligned with AdGuard's filter order (Ch 5.4 / 11.5) while enforcing AdShield's
//! pure-BYOL, zero-telemetry, and domain-isolated LocalAPI security contracts.

use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use adshield_filter::{NetworkDecision, domain_matches_suffix, normalize_domain};
use adshield_proto::{
    AppliedRuleRef, ResourceTypeFlags, RuleTypeFlags, ServiceConfig, StealthAndAntiDpiConfig,
};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use parking_lot::{Mutex, RwLock};
use ring::{hmac, rand::SystemRandom};

use crate::{
    content_transform::{
        ContentEncodingKind, HtmlTransformPlan, MAX_DECOMPRESSED_INSPECT_BYTES, apply_hls_rules,
        apply_jsonprune_rules, apply_replace_rules, apply_xmlprune_rules, compress_body,
        decompress_body_bounded, extract_csp_nonce, rewrite_html_streaming,
    },
    rules_index::{
        HttpEvalContext, HttpEvalOutcome, HttpRuleIndex, RedirectResource,
        resolve_redirect_resource,
    },
};

/// Internal virtual HTTPS domain intercepted exclusively by `#9 BrowserApiFilter`.
///
/// Serves only public Root CA installation (`/cert`, `/cert.cer`) and short-TTL, single-use,
/// URL-bound HMAC-SHA256 temporary bypass / parental unlock endpoints — NEVER high-privilege
/// control-plane actions (which are restricted to isolated-world extensions per Ch 17.11).
pub const VIRTUAL_LOCAL_API_HOST: &str = "local.adshield.internal";

/// Maximum lifetime of a single-use URL-bound LocalAPI token (120 seconds per Ch 5.6 / 17.11).
pub const LOCAL_API_TOKEN_MAX_TTL: Duration = Duration::from_secs(120);

/// Stealth action telemetry bitmask recorded on [`adshield_proto::FilteringEvent::stealth_flags`].
pub mod stealth_bits {
    pub const STRIPPED_TRACKING_PARAMS: u32 = 1 << 0;
    pub const HIDDEN_SEARCH_QUERY: u32 = 1 << 1;
    pub const HIDDEN_THIRD_PARTY_REFERER: u32 = 1 << 2;
    pub const REMOVED_X_CLIENT_DATA: u32 = 1 << 3;
    pub const SENT_DNT: u32 = 1 << 4;
    pub const SENT_GPC: u32 = 1 << 5;
    pub const CAPPED_COOKIES: u32 = 1 << 6;
    pub const CUSTOM_USER_AGENT: u32 = 1 << 7;
    pub const DOM_PRIVACY_SHIMS: u32 = 1 << 8;
}

/// Tracking query parameters stripped when `stealth.strip_tracking_params` is enabled.
const TRACKING_QUERY_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "yclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "igshid",
    "spm",
    "ref_src",
    "si",
];

/// Framing / hop-by-hop headers that `$removeheader` is NEVER allowed to strip.
const PROTECTED_FRAMING_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "upgrade",
];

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
        let nonce_hex = hex_lower(&nonce);
        let msg = format!("{nonce_hex}|{target_url}");
        let sig = hmac::sign(&self.hmac_key, msg.as_bytes());
        let token = format!("{nonce_hex}.{}", hex_lower(sig.as_ref()));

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
        guard.insert(target_url.to_owned(), now + ttl.min(Duration::from_secs(300)));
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

/// Immediate short-circuit HTTP response produced by the request-side filters (`#1`, `#2`, `#6`, `#9`).
#[derive(Debug, Clone)]
pub struct ImmediateHttpResponse {
    pub status: StatusCode,
    pub content_type: String,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

/// Request-stage decision emitted by [`FilterPipeline::process_request`].
#[derive(Debug)]
pub enum RequestFilterAction {
    /// Short-circuit the request and return a synthetic response (block page, redirect resource, LocalAPI).
    Respond {
        response: ImmediateHttpResponse,
        blocked: bool,
        redirected: bool,
        applied_rules: Vec<AppliedRuleRef>,
        stealth_flags: u32,
    },
    /// Forward the (possibly modified) request upstream and carry `state` into [`FilterPipeline::process_response`].
    Continue {
        state: Box<RequestFilterState>,
    },
}

/// Per-request state carried from request filtering into response filtering.
#[derive(Debug, Clone)]
pub struct RequestFilterState {
    pub host: String,
    pub full_url: String,
    pub eval: HttpEvalOutcome,
    pub stealth_flags: u32,
    pub modified_request: bool,
    pub block_webrtc: bool,
    pub block_push_api: bool,
    pub block_location_api: bool,
}

/// Response-stage result returned by [`FilterPipeline::process_response`].
#[derive(Debug, Clone)]
pub struct ResponseFilterResult {
    pub body: Vec<u8>,
    pub modified: bool,
}

/// Complete 10-stage streaming HTTP filter pipeline shared by Tier 3 desktop proxy & Tier 1 SysExt.
#[derive(Debug)]
pub struct FilterPipeline {
    config: RwLock<ServiceConfig>,
    rules: RwLock<Arc<HttpRuleIndex>>,
    har: HarRecorder,
    safebrowsing: LocalSafebrowsingStore,
    parental: LocalParentalStore,
    local_api_tokens: LocalApiTokenStore,
    root_ca_der: RwLock<Option<Vec<u8>>>,
}

impl Default for FilterPipeline {
    fn default() -> Self {
        Self::new(ServiceConfig::default(), Arc::new(HttpRuleIndex::empty()))
    }
}

impl FilterPipeline {
    /// Constructs a new 10-stage [`FilterPipeline`].
    #[must_use]
    pub fn new(config: ServiceConfig, rules: Arc<HttpRuleIndex>) -> Self {
        Self {
            config: RwLock::new(config),
            rules: RwLock::new(rules),
            har: HarRecorder::default(),
            safebrowsing: LocalSafebrowsingStore::new(),
            parental: LocalParentalStore::new(),
            local_api_tokens: LocalApiTokenStore::new(),
            root_ca_der: RwLock::new(None),
        }
    }

    /// Hot-replaces the active [`ServiceConfig`] without interrupting active connections.
    pub fn set_config(&self, cfg: ServiceConfig) {
        *self.config.write() = cfg;
    }

    /// Returns a snapshot clone of the active [`ServiceConfig`].
    #[must_use]
    pub fn config(&self) -> ServiceConfig {
        self.config.read().clone()
    }

    /// Atomically swaps the compiled [`HttpRuleIndex`] (zero connection drops).
    pub fn set_rules(&self, rules: Arc<HttpRuleIndex>) {
        *self.rules.write() = rules;
    }

    /// Updates the public Root CA DER bytes served on `https://local.adshield.internal/cert.cer`.
    pub fn set_root_ca_der(&self, cert_der: Option<Vec<u8>>) {
        *self.root_ca_der.write() = cert_der;
    }

    /// Returns the `#0 HarRecorder` handle.
    #[must_use]
    pub const fn har(&self) -> &HarRecorder {
        &self.har
    }

    /// Returns the `#1 LocalSafebrowsingStore` handle.
    #[must_use]
    pub const fn safebrowsing(&self) -> &LocalSafebrowsingStore {
        &self.safebrowsing
    }

    /// Returns the `#6 LocalParentalStore` handle.
    #[must_use]
    pub const fn parental(&self) -> &LocalParentalStore {
        &self.parental
    }

    /// Returns the `#9 LocalApiTokenStore` handle.
    #[must_use]
    pub const fn local_api_tokens(&self) -> &LocalApiTokenStore {
        &self.local_api_tokens
    }

    /// `#8 NetworkFilter`: Evaluates a destination `(ip, port, app_name)` against `$network` rules.
    #[must_use]
    pub fn evaluate_network_target(
        &self,
        ip: IpAddr,
        port: u16,
        app_name: Option<&str>,
    ) -> NetworkDecision {
        self.rules.read().network_engine().evaluate(ip, port, app_name)
    }

    /// Runs request-side stages (`#9 BrowserApiFilter`, `#1 Safebrowsing`, `#6 ParentalControl`,
    /// `#2 UrlFilter`, `#3 StealthModeFilter`, `#7 HeadersFilter`) on an incoming HTTP request.
    #[allow(clippy::too_many_arguments)]
    pub fn process_request(
        &self,
        scheme: &str,
        host: &str,
        method: &Method,
        uri: &mut Uri,
        headers: &mut HeaderMap,
        body_for_local_api: &[u8],
        app_name: Option<&str>,
        anti_dpi_exempt: &Arc<AtomicBool>,
    ) -> RequestFilterAction {
        let cfg = self.config.read().clone();

        // Stage #9 (virtual domain short-circuit): `local.adshield.internal` never leaves the device!
        if host.eq_ignore_ascii_case(VIRTUAL_LOCAL_API_HOST) {
            return RequestFilterAction::Respond {
                response: self.handle_virtual_local_api(method, uri, body_for_local_api, &cfg),
                blocked: false,
                redirected: false,
                applied_rules: Vec::new(),
                stealth_flags: 0,
            };
        }

        if !cfg.protection_enabled {
            return RequestFilterAction::Continue {
                state: Box::new(RequestFilterState {
                    host: host.to_owned(),
                    full_url: build_full_url(scheme, host, uri),
                    eval: HttpEvalOutcome::default(),
                    stealth_flags: 0,
                    modified_request: false,
                    block_webrtc: false,
                    block_push_api: false,
                    block_location_api: false,
                }),
            };
        }

        let full_url = build_full_url(scheme, host, uri);
        if self.local_api_tokens.is_temporarily_bypassed(&full_url) {
            return RequestFilterAction::Continue {
                state: Box::new(RequestFilterState {
                    host: host.to_owned(),
                    full_url,
                    eval: HttpEvalOutcome {
                        whitelisted_all: true,
                        ..HttpEvalOutcome::default()
                    },
                    stealth_flags: 0,
                    modified_request: false,
                    block_webrtc: false,
                    block_push_api: false,
                    block_location_api: false,
                }),
            };
        }

        // Stage #1: Local BYOL SafebrowsingFilter (0 built-in threats, 0 cloud lookups)
        if self.safebrowsing.is_threat(host) {
            let token = self
                .local_api_tokens
                .issue_token(&full_url, LOCAL_API_TOKEN_MAX_TTL);
            return RequestFilterAction::Respond {
                response: build_block_page_response(&full_url, "Local Threat List", &token),
                blocked: true,
                redirected: false,
                applied_rules: vec![AppliedRuleRef {
                    raw: format!("safebrowsing:{host}"),
                    list_id: "local-safebrowsing".to_owned(),
                    rule_types: RuleTypeFlags::URL_BLOCK,
                }],
                stealth_flags: 0,
            };
        }

        // Stage #6 (pre-check): Local ParentalControlFilter adult domain block + SafeSearch enforcement
        let mut modified_request = false;
        if cfg.parental.enabled {
            if self.parental.is_adult_domain(host) {
                let token = self
                    .local_api_tokens
                    .issue_token(&full_url, LOCAL_API_TOKEN_MAX_TTL);
                return RequestFilterAction::Respond {
                    response: build_block_page_response(&full_url, "Local Parental Control", &token),
                    blocked: true,
                    redirected: false,
                    applied_rules: vec![AppliedRuleRef {
                        raw: format!("parental:{host}"),
                        list_id: "local-parental".to_owned(),
                        rule_types: RuleTypeFlags::URL_BLOCK,
                    }],
                    stealth_flags: 0,
                };
            }
            if cfg.parental.enforce_safe_search && enforce_safe_search_on_request(host, uri, headers)
            {
                modified_request = true;
            }
        }

        // Stage #2: UrlFilter (23 rule bits & 12 resource bits)
        let resource_type = infer_resource_type(uri, headers);
        let document_host = extract_referer_host(headers);
        let third_party = document_host
            .as_deref()
            .is_some_and(|doc| !is_same_site(doc, host));

        let eval = {
            let rules = self.rules.read();
            rules.evaluate_request(&HttpEvalContext {
                url: &full_url,
                host,
                document_host: document_host.as_deref(),
                resource_type,
                third_party,
                app_name,
            })
        };

        // Sync `$stealth` exception to session-level AntiDpiWriter exemption flag!
        if eval.disable_stealth || eval.whitelisted_all {
            anti_dpi_exempt.store(true, Ordering::Relaxed);
        }

        // `$redirect=...` takes precedence as a benign redirected 200 response
        if let Some(ref redir_name) = eval.redirect_resource
            && let Some(RedirectResource { content_type, body }) =
                resolve_redirect_resource(redir_name)
        {
            return RequestFilterAction::Respond {
                response: ImmediateHttpResponse {
                    status: StatusCode::OK,
                    content_type: content_type.to_owned(),
                    body: body.to_vec(),
                    extra_headers: vec![("X-AdShield-Redirect".to_owned(), redir_name.clone())],
                },
                blocked: true,
                redirected: true,
                applied_rules: eval.applied_rules,
                stealth_flags: 0,
            };
        }

        if eval.blocked {
            return RequestFilterAction::Respond {
                response: ImmediateHttpResponse {
                    status: StatusCode::FORBIDDEN,
                    content_type: "text/plain; charset=utf-8".to_owned(),
                    body: b"Blocked by AdShield".to_vec(),
                    extra_headers: vec![("X-AdShield-Blocked".to_owned(), "1".to_owned())],
                },
                blocked: true,
                redirected: false,
                applied_rules: eval.applied_rules,
                stealth_flags: 0,
            };
        }

        // Apply `$removeparam` and `$urltransform` to request URI.
        if !eval.remove_params.is_empty() && apply_remove_params_to_uri(uri, &eval.remove_params) {
            modified_request = true;
        }
        if !eval.url_transforms.is_empty() && apply_url_transforms_to_uri(uri, &eval.url_transforms)
        {
            modified_request = true;
        }

        // Stage #3: StealthModeFilter
        let mut stealth_flags = 0u32;
        let mut block_webrtc = false;
        let mut block_push_api = false;
        let mut block_location_api = false;
        if cfg.stealth.enabled && !eval.disable_stealth && !eval.whitelisted_all {
            let (s_flags, s_mod) =
                apply_stealth_request_transforms(&cfg.stealth, host, third_party, uri, headers);
            stealth_flags |= s_flags;
            modified_request |= s_mod;
            block_webrtc = cfg.stealth.block_webrtc;
            block_push_api = cfg.stealth.block_push_api;
            block_location_api = cfg.stealth.block_location_api;
            if block_webrtc || block_push_api || block_location_api {
                stealth_flags |= stealth_bits::DOM_PRIVACY_SHIMS;
            }
        }

        // Stage #7 (request side): HeadersFilter `$removeheader=request:...`
        if remove_headers_safely(headers, &eval.remove_request_headers) {
            modified_request = true;
        }

        RequestFilterAction::Continue {
            state: Box::new(RequestFilterState {
                host: host.to_owned(),
                full_url: build_full_url(scheme, host, uri),
                eval,
                stealth_flags,
                modified_request,
                block_webrtc,
                block_push_api,
                block_location_api,
            }),
        }
    }

    /// Runs response-side stages (`#7 HeadersFilter`, `$csp`/`$permissions`/`$referrerpolicy`/
    /// `$cookie` + Stealth cookie capping, `#4 ContentFilter`, `#5 HtmlFilter`) on an upstream response.
    pub fn process_response(
        &self,
        state: &RequestFilterState,
        resp_headers: &mut HeaderMap,
        raw_body: Vec<u8>,
    ) -> ResponseFilterResult {
        let cfg = self.config.read().clone();
        if !cfg.protection_enabled || state.eval.whitelisted_all {
            return ResponseFilterResult {
                body: raw_body,
                modified: false,
            };
        }

        let mut modified = false;

        // Stage #7 (response side): `$removeheader`
        if remove_headers_safely(resp_headers, &state.eval.remove_response_headers) {
            modified = true;
        }

        // Inject `$csp`, `$permissions`, `$referrerpolicy` headers
        for csp in &state.eval.csp_directives {
            if let Ok(val) = HeaderValue::from_str(csp) {
                resp_headers.append(HeaderName::from_static("content-security-policy"), val);
                modified = true;
            }
        }
        for perm in &state.eval.permissions_directives {
            if let Ok(val) = HeaderValue::from_str(perm) {
                resp_headers.append(HeaderName::from_static("permissions-policy"), val);
                modified = true;
            }
        }
        for rp in &state.eval.referrer_policies {
            if let Ok(val) = HeaderValue::from_str(rp) {
                resp_headers.insert(header::REFERRER_POLICY, val);
                modified = true;
            }
        }

        // Stage #3 (response side): `$cookie` / Stealth cookie Max-Age capping
        if !state.eval.disable_stealth
            && cfg.stealth.enabled
            && let Some(ttl_mins) = cfg.stealth.block_first_party_cookies_ttl_mins
            && cap_set_cookie_max_age(resp_headers, ttl_mins * 60)
        {
            modified = true;
        }
        if !state.eval.cookie_rules.is_empty()
            && apply_cookie_rules(resp_headers, &state.eval.cookie_rules)
        {
            modified = true;
        }

        // Determine if body inspection / transformation is needed (skip binary media/images completely!).
        let content_type = resp_headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_html = content_type.contains("text/html") || content_type.contains("application/xhtml");
        let is_json = content_type.contains("json");
        let is_xml = content_type.contains("xml");
        let is_hls = content_type.contains("mpegurl") || state.full_url.ends_with(".m3u8");
        let is_text = is_html
            || is_json
            || is_xml
            || is_hls
            || content_type.starts_with("text/")
            || content_type.contains("javascript");

        let cosmetic_plan = if is_html {
            self.rules
                .read()
                .cosmetic_plan_for_host(&state.host, &state.eval)
        } else {
            crate::rules_index::CosmeticPlan::default()
        };
        let needs_html_rewrite = is_html
            && (!cosmetic_plan.standard_css_selectors.is_empty()
                || !cosmetic_plan.extended_css_selectors.is_empty()
                || !cosmetic_plan.css_inject_rules.is_empty()
                || !cosmetic_plan.html_filter_rules.is_empty()
                || !cosmetic_plan.scriptlet_invocations.is_empty()
                || state.block_webrtc
                || state.block_push_api
                || state.block_location_api);

        let needs_content_transform = !state.eval.disable_content
            && ((!state.eval.replace_rules.is_empty() && is_text)
                || (!state.eval.jsonprune_rules.is_empty() && is_json)
                || (!state.eval.xmlprune_rules.is_empty() && is_xml)
                || (!state.eval.hls_rules.is_empty() && is_hls));

        if !needs_html_rewrite && !needs_content_transform {
            return ResponseFilterResult {
                body: raw_body,
                modified,
            };
        }

        let encoding = ContentEncodingKind::from_header(
            resp_headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
        );
        let Some(enc) = encoding else {
            return ResponseFilterResult {
                body: raw_body,
                modified,
            };
        };

        let Ok(mut plain) = decompress_body_bounded(&raw_body, enc, MAX_DECOMPRESSED_INSPECT_BYTES)
        else {
            return ResponseFilterResult {
                body: raw_body,
                modified,
            };
        };

        let mut body_changed = false;

        // Stage #4: ContentFilter (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`)
        if needs_content_transform
            && let Ok(mut text) = String::from_utf8(plain.clone())
        {
            if !state.eval.replace_rules.is_empty() {
                let (next, ch) = apply_replace_rules(&text, &state.eval.replace_rules);
                if ch {
                    text = next;
                    body_changed = true;
                }
            }
            if is_json
                && !state.eval.jsonprune_rules.is_empty()
                && let Some(pruned) = apply_jsonprune_rules(&text, &state.eval.jsonprune_rules)
            {
                text = pruned;
                body_changed = true;
            }
            if is_xml && !state.eval.xmlprune_rules.is_empty() {
                let (next, ch) = apply_xmlprune_rules(&text, &state.eval.xmlprune_rules);
                if ch {
                    text = next;
                    body_changed = true;
                }
            }
            if is_hls && !state.eval.hls_rules.is_empty() {
                let (next, ch) = apply_hls_rules(&text, &state.eval.hls_rules);
                if ch {
                    text = next;
                    body_changed = true;
                }
            }
            if body_changed {
                plain = text.into_bytes();
            }
        }

        // Stage #5: HtmlFilter (`lol_html` streaming removal + CSP-nonce-aware `<head>` injection)
        if needs_html_rewrite {
            let csp_nonce = resp_headers
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .and_then(extract_csp_nonce);
            let html_plan = HtmlTransformPlan {
                cosmetic: cosmetic_plan,
                block_webrtc: state.block_webrtc,
                block_push_api: state.block_push_api,
                block_location_api: state.block_location_api,
                csp_nonce,
            };
            if let Ok((rewritten, ch)) = rewrite_html_streaming(&plain, &html_plan)
                && ch
            {
                plain = rewritten;
                body_changed = true;
            }
        }

        if !body_changed {
            return ResponseFilterResult {
                body: raw_body,
                modified,
            };
        }

        let final_body = compress_body(&plain, enc).unwrap_or_else(|_| {
            resp_headers.remove(header::CONTENT_ENCODING);
            plain
        });
        resp_headers.remove(header::TRANSFER_ENCODING);
        if let Ok(len_val) = HeaderValue::from_str(&final_body.len().to_string()) {
            resp_headers.insert(header::CONTENT_LENGTH, len_val);
        }

        ResponseFilterResult {
            body: final_body,
            modified: true,
        }
    }

    /// `#9 BrowserApiFilter`: Handles requests strictly to virtual domain `local.adshield.internal`.
    fn handle_virtual_local_api(
        &self,
        method: &Method,
        uri: &Uri,
        body: &[u8],
        cfg: &ServiceConfig,
    ) -> ImmediateHttpResponse {
        match (method, uri.path()) {
            (&Method::GET, "/cert.cer") => {
                if let Some(der) = self.root_ca_der.read().clone() {
                    ImmediateHttpResponse {
                        status: StatusCode::OK,
                        content_type: "application/pkix-cert".to_owned(),
                        body: der,
                        extra_headers: vec![(
                            "Content-Disposition".to_owned(),
                            "attachment; filename=\"AdShield-Local-CA.cer\"".to_owned(),
                        )],
                    }
                } else {
                    ImmediateHttpResponse {
                        status: StatusCode::NOT_FOUND,
                        content_type: "text/plain; charset=utf-8".to_owned(),
                        body: b"HTTPS MITM is disabled (Layer 1 zero-CA mode)".to_vec(),
                        extra_headers: Vec::new(),
                    }
                }
            }
            (&Method::GET, "/cert" | "/") => ImmediateHttpResponse {
                status: StatusCode::OK,
                content_type: "text/html; charset=utf-8".to_owned(),
                body: b"<!doctype html><html><head><title>AdShield Local CA</title></head><body><h1>AdShield Local Personal CA</h1><p><a href=\"/cert.cer\">Download Local Personal Root CA (.cer)</a></p></body></html>".to_vec(),
                extra_headers: Vec::new(),
            },
            (&Method::POST, "/api/v1/bypass") => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                let token = parsed["token"].as_str().unwrap_or("");
                let target_url = parsed["url"].as_str().unwrap_or("");
                if !token.is_empty()
                    && !target_url.is_empty()
                    && self.local_api_tokens.consume_token(token, target_url)
                {
                    self.local_api_tokens
                        .register_temporary_bypass(target_url, Duration::from_secs(120));
                    ImmediateHttpResponse {
                        status: StatusCode::OK,
                        content_type: "application/json".to_owned(),
                        body: br#"{"ok":true,"bypass_ttl_secs":120}"#.to_vec(),
                        extra_headers: Vec::new(),
                    }
                } else {
                    ImmediateHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "application/json".to_owned(),
                        body: br#"{"ok":false,"error":"invalid_or_replayed_token"}"#.to_vec(),
                        extra_headers: Vec::new(),
                    }
                }
            }
            (&Method::POST, "/api/v1/parental/unlock") => {
                let parsed: serde_json::Value =
                    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                let token = parsed["token"].as_str().unwrap_or("");
                let target_url = parsed["url"].as_str().unwrap_or("");
                let password = parsed["password"].as_str().unwrap_or("");
                let pwd_ok = cfg
                    .parental
                    .password_hash
                    .as_deref()
                    .is_some_and(|h| LocalParentalStore::verify_password(h, password));
                if pwd_ok && self.local_api_tokens.consume_token(token, target_url) {
                    self.parental.grant_temporary_unlock(Duration::from_secs(600));
                    ImmediateHttpResponse {
                        status: StatusCode::OK,
                        content_type: "application/json".to_owned(),
                        body: br#"{"ok":true,"unlock_ttl_secs":600}"#.to_vec(),
                        extra_headers: Vec::new(),
                    }
                } else {
                    ImmediateHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "application/json".to_owned(),
                        body: br#"{"ok":false,"error":"parental_auth_failed"}"#.to_vec(),
                        extra_headers: Vec::new(),
                    }
                }
            }
            _ => ImmediateHttpResponse {
                status: StatusCode::NOT_FOUND,
                content_type: "application/json".to_owned(),
                body: br#"{"error":"not_found"}"#.to_vec(),
                extra_headers: Vec::new(),
            },
        }
    }
}

fn build_block_page_response(url: &str, reason: &str, token: &str) -> ImmediateHttpResponse {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Blocked by AdShield</title></head><body><h1>Blocked ({reason})</h1><p>{url}</p><meta name=\"adshield-bypass-token\" content=\"{token}\"></body></html>"
    );
    ImmediateHttpResponse {
        status: StatusCode::FORBIDDEN,
        content_type: "text/html; charset=utf-8".to_owned(),
        body: body.into_bytes(),
        extra_headers: vec![("X-AdShield-Blocked".to_owned(), reason.to_owned())],
    }
}

fn build_full_url(scheme: &str, host: &str, uri: &Uri) -> String {
    let pq = uri.path_and_query().map_or("/", |p| p.as_str());
    format!("{scheme}://{host}{pq}")
}

fn infer_resource_type(uri: &Uri, headers: &HeaderMap) -> ResourceTypeFlags {
    if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        return match dest.trim().to_ascii_lowercase().as_str() {
            "document" => ResourceTypeFlags::DOCUMENT,
            "iframe" | "frame" => ResourceTypeFlags::SUBDOCUMENT,
            "script" | "worker" | "sharedworker" | "serviceworker" => ResourceTypeFlags::SCRIPT,
            "image" => ResourceTypeFlags::IMAGE,
            "style" => ResourceTypeFlags::STYLESHEET,
            "font" => ResourceTypeFlags::FONT,
            "audio" | "video" | "track" => ResourceTypeFlags::MEDIA,
            "object" | "embed" => ResourceTypeFlags::OBJECT,
            "empty" => ResourceTypeFlags::XMLHTTPREQUEST,
            _ => ResourceTypeFlags::OTHER,
        };
    }
    if headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
    {
        return ResourceTypeFlags::WEBSOCKET;
    }
    let path = uri.path().to_ascii_lowercase();
    if path.ends_with(".js") || path.ends_with(".mjs") {
        ResourceTypeFlags::SCRIPT
    } else if path.ends_with(".css") {
        ResourceTypeFlags::STYLESHEET
    } else if path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".gif")
        || path.ends_with(".webp")
        || path.ends_with(".svg")
    {
        ResourceTypeFlags::IMAGE
    } else if path.ends_with(".woff2") || path.ends_with(".woff") || path.ends_with(".ttf") {
        ResourceTypeFlags::FONT
    } else if path.ends_with(".mp4") || path.ends_with(".m3u8") || path.ends_with(".mp3") {
        ResourceTypeFlags::MEDIA
    } else if headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"))
    {
        ResourceTypeFlags::DOCUMENT
    } else {
        ResourceTypeFlags::OTHER
    }
}

fn extract_referer_host(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::REFERER)
        .or_else(|| headers.get(header::ORIGIN))
        .and_then(|v| v.to_str().ok())?;
    let uri: Uri = raw.parse().ok()?;
    uri.host().map(str::to_ascii_lowercase)
}

fn is_same_site(a: &str, b: &str) -> bool {
    let ra = registrable_suffix(a);
    let rb = registrable_suffix(b);
    ra.eq_ignore_ascii_case(&rb)
}

fn registrable_suffix(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        h
    }
}

fn apply_stealth_request_transforms(
    stealth: &StealthAndAntiDpiConfig,
    host: &str,
    third_party: bool,
    uri: &mut Uri,
    headers: &mut HeaderMap,
) -> (u32, bool) {
    let mut flags = 0u32;
    let mut modified = false;

    if stealth.strip_tracking_params {
        let params: Vec<String> = TRACKING_QUERY_PARAMS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        if apply_remove_params_to_uri(uri, &params) {
            flags |= stealth_bits::STRIPPED_TRACKING_PARAMS;
            modified = true;
        }
    }

    if stealth.remove_x_client_data && headers.remove("x-client-data").is_some() {
        flags |= stealth_bits::REMOVED_X_CLIENT_DATA;
        modified = true;
    }

    if stealth.send_do_not_track {
        headers.insert(HeaderName::from_static("dnt"), HeaderValue::from_static("1"));
        flags |= stealth_bits::SENT_DNT;
        modified = true;
    }

    if stealth.send_gpc {
        headers.insert(
            HeaderName::from_static("sec-gpc"),
            HeaderValue::from_static("1"),
        );
        flags |= stealth_bits::SENT_GPC;
        modified = true;
    }

    if stealth.hide_referrer_from_third_parties && third_party && headers.contains_key(header::REFERER)
    {
        if let Ok(val) = HeaderValue::from_str(&format!("https://{host}/")) {
            headers.insert(header::REFERER, val);
            flags |= stealth_bits::HIDDEN_THIRD_PARTY_REFERER;
            modified = true;
        }
    } else if stealth.hide_search_queries
        && let Some(ref_val) = headers.get(header::REFERER).and_then(|v| v.to_str().ok())
        && (ref_val.contains("?q=") || ref_val.contains("&q=") || ref_val.contains("query="))
        && let Ok(parsed) = ref_val.parse::<Uri>()
        && let Some(ref_host) = parsed.host()
        && let Ok(clean_ref) = HeaderValue::from_str(&format!("https://{ref_host}/"))
    {
        headers.insert(header::REFERER, clean_ref);
        flags |= stealth_bits::HIDDEN_SEARCH_QUERY;
        modified = true;
    }

    if let Some(ref ua) = stealth.custom_user_agent
        && !ua.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(ua.trim())
    {
        headers.insert(header::USER_AGENT, val);
        flags |= stealth_bits::CUSTOM_USER_AGENT;
        modified = true;
    }

    (flags, modified)
}

fn apply_remove_params_to_uri(uri: &mut Uri, rules: &[String]) -> bool {
    let Some(query) = uri.query() else {
        return false;
    };
    let mut kept = Vec::new();
    let mut changed = false;

    for pair in query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let should_remove = rules.iter().any(|rule| {
            let r = rule.trim();
            if r.is_empty() {
                return true; // bare `$removeparam` strips entire query string
            }
            if let Some(re_inner) = r.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
                regex::Regex::new(re_inner).is_ok_and(|re| re.is_match(pair))
            } else if let Some(neg) = r.strip_prefix('~') {
                !key.eq_ignore_ascii_case(neg)
            } else {
                key.eq_ignore_ascii_case(r)
            }
        });
        if should_remove {
            changed = true;
        } else {
            kept.push(pair);
        }
    }

    if !changed {
        return false;
    }
    let path = uri.path();
    let new_pq = if kept.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", kept.join("&"))
    };
    if let Ok(new_uri) = new_pq.parse::<Uri>() {
        *uri = new_uri;
        return true;
    }
    false
}

fn apply_url_transforms_to_uri(uri: &mut Uri, rules: &[String]) -> bool {
    let current = uri.to_string();
    let (next, changed) = apply_replace_rules(&current, rules);
    if changed && let Ok(new_uri) = next.parse::<Uri>() {
        *uri = new_uri;
        return true;
    }
    false
}

fn enforce_safe_search_on_request(host: &str, uri: &mut Uri, headers: &mut HeaderMap) -> bool {
    let h = host.to_ascii_lowercase();
    headers.insert(HeaderName::from_static("prefer"), HeaderValue::from_static("safe"));
    let changed = true;

    if domain_matches_suffix(&h, "youtube.com") {
        headers.insert(
            HeaderName::from_static("youtube-restrict"),
            HeaderValue::from_static("Moderate"),
        );
    }

    let param_to_add = if domain_matches_suffix(&h, "google.com") && uri.path().starts_with("/search")
    {
        Some(("safe", "active"))
    } else if domain_matches_suffix(&h, "bing.com") && uri.path().starts_with("/search") {
        Some(("adlt", "strict"))
    } else if domain_matches_suffix(&h, "duckduckgo.com") {
        Some(("kp", "1"))
    } else {
        None
    };

    if let Some((k, v)) = param_to_add {
        let q = uri.query().unwrap_or("");
        if !q.contains(&format!("{k}={v}")) {
            let new_pq = if q.is_empty() {
                format!("{}?{k}={v}", uri.path())
            } else {
                format!("{}?{q}&{k}={v}", uri.path())
            };
            if let Ok(new_uri) = new_pq.parse::<Uri>() {
                *uri = new_uri;
            }
        }
    }
    changed
}

fn remove_headers_safely(headers: &mut HeaderMap, names: &[String]) -> bool {
    let mut changed = false;
    for name in names {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() || PROTECTED_FRAMING_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(lower.as_bytes())
            && headers.remove(hn).is_some()
        {
            changed = true;
        }
    }
    changed
}

fn cap_set_cookie_max_age(headers: &mut HeaderMap, max_secs: u32) -> bool {
    let existing: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    if existing.is_empty() {
        return false;
    }
    headers.remove(header::SET_COOKIE);
    for cookie in existing {
        let updated = if cookie.to_ascii_lowercase().contains("max-age=") {
            cookie
        } else {
            format!("{cookie}; Max-Age={max_secs}")
        };
        if let Ok(hv) = HeaderValue::from_str(&updated) {
            headers.append(header::SET_COOKIE, hv);
        }
    }
    true
}

fn apply_cookie_rules(headers: &mut HeaderMap, cookie_rules: &[String]) -> bool {
    let existing: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    if existing.is_empty() {
        return false;
    }
    let mut kept = Vec::with_capacity(existing.len());
    let mut changed = false;
    for cookie in existing {
        let name = cookie.split('=').next().unwrap_or("").trim();
        let blocked = cookie_rules.iter().any(|r| {
            let pat = r.split(';').next().unwrap_or("").trim();
            pat.is_empty() || name.eq_ignore_ascii_case(pat)
        });
        if blocked {
            changed = true;
        } else {
            kept.push(cookie);
        }
    }
    if changed {
        headers.remove(header::SET_COOKIE);
        for c in kept {
            if let Ok(hv) = HeaderValue::from_str(&c) {
                headers.append(header::SET_COOKIE, hv);
            }
        }
    }
    changed
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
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
