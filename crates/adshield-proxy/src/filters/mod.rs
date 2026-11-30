//! 10-stage streaming HTTP filter chain (`#0 HarWriter` through `#9 BrowserApiFilter`),
//! strictly aligned with AdGuard's filter order (Ch 5.4 / 11.5) while enforcing AdShield's
//! pure-BYOL, zero-telemetry, and domain-isolated LocalAPI security contracts.

mod stealth;
mod stores;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use adshield_filter::NetworkDecision;
use adshield_proto::{AppliedRuleRef, ResourceTypeFlags, RuleTypeFlags, ServiceConfig};
use adshield_tls::TlsMitmEngine;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use parking_lot::RwLock;

use self::stealth::{
    apply_cookie_rules, apply_remove_params_to_uri, apply_stealth_request_transforms,
    apply_url_transforms_to_uri, build_block_page_response, build_full_url, cap_set_cookie_max_age,
    enforce_safe_search_on_request, extract_referer_host, infer_resource_type, is_same_site,
    remove_headers_safely,
};
pub use self::stores::{
    HarRecorder, LocalApiTokenStore, LocalParentalStore, LocalSafebrowsingStore,
};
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
    Continue { state: Box<RequestFilterState> },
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

/// Decision produced by [`FilterPipeline::process_response_headers`] so callers can stream
/// binary, unrewritten, or `>16 MiB` response bodies directly without buffering or truncation.
#[derive(Debug, Clone)]
pub struct ResponseBodyPlan {
    pub headers_modified: bool,
    pub needs_body_rewrite: bool,
    encoding: Option<ContentEncodingKind>,
    is_json: bool,
    is_xml: bool,
    is_hls: bool,
    cosmetic_plan: crate::rules_index::CosmeticPlan,
    needs_html_rewrite: bool,
    needs_content_transform: bool,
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
    tls_engine: RwLock<Option<Arc<TlsMitmEngine>>>,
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
            tls_engine: RwLock::new(None),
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

    /// Updates the fallback static Root CA DER bytes served on `/cert.cer` when no live
    /// [`TlsMitmEngine`] is bound via [`Self::bind_tls_engine`].
    pub fn set_root_ca_der(&self, cert_der: Option<Vec<u8>>) {
        *self.root_ca_der.write() = cert_der;
    }

    /// Binds a live [`TlsMitmEngine`] so `GET /cert.cer` dynamically serves the currently
    /// active Root CA DER across Layer 2 activation, rotation, and deactivation.
    pub fn bind_tls_engine(&self, tls: Arc<TlsMitmEngine>) {
        *self.tls_engine.write() = Some(tls);
    }

    /// Returns the currently active Root CA DER bytes (live from bound [`TlsMitmEngine`] when
    /// attached, otherwise falling back to [`Self::set_root_ca_der`]).
    #[must_use]
    pub fn current_root_ca_der(&self) -> Option<Vec<u8>> {
        if let Some(tls) = self.tls_engine.read().as_ref() {
            return tls.root_ca_cert_der();
        }
        self.root_ca_der.read().clone()
    }

    /// Evaluates `$stealth` / `$document` exception rules for `(host, app_name)` BEFORE a TLS
    /// handshake or tunnel begins so `AntiDpiWriter` honors exemptions on the very first packet.
    #[must_use]
    pub fn is_anti_dpi_exempt(&self, host: &str, app_name: Option<&str>) -> bool {
        if !self.config.read().protection_enabled {
            return true;
        }
        let norm_host = host.trim().trim_matches(|c| c == '[' || c == ']');
        if norm_host.is_empty() {
            return false;
        }
        let synthetic_url = format!("https://{norm_host}/");
        let eval = self.rules.read().evaluate_request(&HttpEvalContext {
            url: &synthetic_url,
            host: norm_host,
            document_host: Some(norm_host),
            resource_type: ResourceTypeFlags::DOCUMENT,
            third_party: false,
            app_name,
        });
        eval_exempts_anti_dpi(&eval)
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
        self.rules
            .read()
            .network_engine()
            .evaluate(ip, port, app_name)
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
                    response: build_block_page_response(
                        &full_url,
                        "Local Parental Control",
                        &token,
                    ),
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
            if cfg.parental.enforce_safe_search
                && enforce_safe_search_on_request(host, uri, headers)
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
        if eval_exempts_anti_dpi(&eval) {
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

    /// Runs response-header stages (`#7 HeadersFilter`, `$csp`/`$permissions`/`$referrerpolicy`/
    /// `$cookie` + Stealth cookie capping) and returns a [`ResponseBodyPlan`] telling the caller
    /// whether the response body requires bounded buffering & rewriting or can be streamed
    /// directly pass-through (zero buffering / zero `>16 MiB` truncation).
    pub fn process_response_headers(
        &self,
        state: &RequestFilterState,
        resp_headers: &mut HeaderMap,
    ) -> ResponseBodyPlan {
        let cfg = self.config.read().clone();
        if !cfg.protection_enabled || state.eval.whitelisted_all {
            return ResponseBodyPlan {
                headers_modified: false,
                needs_body_rewrite: false,
                encoding: None,
                is_json: false,
                is_xml: false,
                is_hls: false,
                cosmetic_plan: crate::rules_index::CosmeticPlan::default(),
                needs_html_rewrite: false,
                needs_content_transform: false,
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
        let is_html =
            content_type.contains("text/html") || content_type.contains("application/xhtml");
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

        let declared_len_exceeds_cap = resp_headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|len| len > MAX_DECOMPRESSED_INSPECT_BYTES as u64);

        let encoding =
            if (needs_html_rewrite || needs_content_transform) && !declared_len_exceeds_cap {
                ContentEncodingKind::from_header(
                    resp_headers
                        .get(header::CONTENT_ENCODING)
                        .and_then(|v| v.to_str().ok()),
                )
            } else {
                None
            };

        let needs_body_rewrite = (needs_html_rewrite || needs_content_transform)
            && !declared_len_exceeds_cap
            && encoding.is_some();

        ResponseBodyPlan {
            headers_modified: modified,
            needs_body_rewrite,
            encoding,
            is_json,
            is_xml,
            is_hls,
            cosmetic_plan,
            needs_html_rewrite,
            needs_content_transform,
        }
    }

    /// Runs response-body stages (`#4 ContentFilter`, `#5 HtmlFilter`) using a [`ResponseBodyPlan`]
    /// previously computed by [`Self::process_response_headers`].
    pub fn process_response_body(
        &self,
        state: &RequestFilterState,
        plan: &ResponseBodyPlan,
        resp_headers: &mut HeaderMap,
        raw_body: Vec<u8>,
    ) -> ResponseFilterResult {
        if !plan.needs_body_rewrite {
            return ResponseFilterResult {
                body: raw_body,
                modified: plan.headers_modified,
            };
        }

        let Some(enc) = plan.encoding else {
            return ResponseFilterResult {
                body: raw_body,
                modified: plan.headers_modified,
            };
        };

        let Ok(mut plain) = decompress_body_bounded(&raw_body, enc, MAX_DECOMPRESSED_INSPECT_BYTES)
        else {
            return ResponseFilterResult {
                body: raw_body,
                modified: plan.headers_modified,
            };
        };

        let mut body_changed = false;

        // Stage #4: ContentFilter (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`)
        if plan.needs_content_transform
            && let Ok(mut text) = String::from_utf8(plain.clone())
        {
            if !state.eval.replace_rules.is_empty() {
                let (next, ch) = apply_replace_rules(&text, &state.eval.replace_rules);
                if ch {
                    text = next;
                    body_changed = true;
                }
            }
            if plan.is_json
                && !state.eval.jsonprune_rules.is_empty()
                && let Some(pruned) = apply_jsonprune_rules(&text, &state.eval.jsonprune_rules)
            {
                text = pruned;
                body_changed = true;
            }
            if plan.is_xml && !state.eval.xmlprune_rules.is_empty() {
                let (next, ch) = apply_xmlprune_rules(&text, &state.eval.xmlprune_rules);
                if ch {
                    text = next;
                    body_changed = true;
                }
            }
            if plan.is_hls && !state.eval.hls_rules.is_empty() {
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
        if plan.needs_html_rewrite {
            let csp_nonce = resp_headers
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok())
                .and_then(extract_csp_nonce);
            let html_plan = HtmlTransformPlan {
                cosmetic: plan.cosmetic_plan.clone(),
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
                modified: plan.headers_modified,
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

    /// Runs response-side stages (`#7 HeadersFilter`, `$csp`/`$permissions`/`$referrerpolicy`/
    /// `$cookie` + Stealth cookie capping, `#4 ContentFilter`, `#5 HtmlFilter`) on an upstream response.
    pub fn process_response(
        &self,
        state: &RequestFilterState,
        resp_headers: &mut HeaderMap,
        raw_body: Vec<u8>,
    ) -> ResponseFilterResult {
        let plan = self.process_response_headers(state, resp_headers);
        self.process_response_body(state, &plan, resp_headers, raw_body)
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
                if let Some(der) = self.current_root_ca_der() {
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

fn eval_exempts_anti_dpi(eval: &HttpEvalOutcome) -> bool {
    if eval.whitelisted_all || eval.blanket_stealth_exempt {
        return true;
    }
    if eval.disable_stealth {
        if eval.stealth_exempt_options.is_empty() {
            return true;
        }
        return eval.stealth_exempt_options.iter().any(|opt| {
            opt.split('|').any(|part| {
                let p = part.trim().to_ascii_lowercase();
                p.is_empty() || matches!(p.as_str(), "dpi" | "antidpi" | "anti-dpi" | "all")
            })
        });
    }
    false
}
