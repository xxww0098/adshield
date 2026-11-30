//! Request/response stealth transformations, `$removeparam`, header stripping, and block-page helpers.

use std::{
    collections::{HashMap, VecDeque},
    sync::LazyLock,
};

use adshield_filter::domain_matches_suffix;
use adshield_proto::{ResourceTypeFlags, StealthAndAntiDpiConfig};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder};

use super::{
    ImmediateHttpResponse, PROTECTED_FRAMING_HEADERS, TRACKING_QUERY_PARAMS, stealth_bits,
};
use crate::content_transform::apply_replace_rules;

const MAX_REMOVE_PARAM_REGEX_CACHE: usize = 256;

struct BoundedRegexCache {
    map: HashMap<String, Option<Regex>>,
    order: VecDeque<String>,
}

impl BoundedRegexCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_or_compile(&mut self, pattern: &str) -> Option<Regex> {
        if let Some(cached) = self.map.get(pattern) {
            return cached.clone();
        }
        let compiled = RegexBuilder::new(pattern)
            .size_limit(256 * 1024)
            .build()
            .ok();
        if self.order.len() >= MAX_REMOVE_PARAM_REGEX_CACHE
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
        let key = pattern.to_owned();
        self.order.push_back(key.clone());
        self.map.insert(key, compiled.clone());
        compiled
    }
}

static REMOVE_PARAM_REGEX_CACHE: LazyLock<Mutex<BoundedRegexCache>> =
    LazyLock::new(|| Mutex::new(BoundedRegexCache::new()));

enum RemoveParamRule<'a> {
    All,
    Regex(Option<Regex>),
    NegatedKey(&'a str),
    ExactKey(&'a str),
}

pub(super) fn build_block_page_response(
    url: &str,
    reason: &str,
    token: &str,
) -> ImmediateHttpResponse {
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

pub(super) fn build_full_url(scheme: &str, host: &str, uri: &Uri) -> String {
    let pq = uri.path_and_query().map_or("/", |p| p.as_str());
    format!("{scheme}://{host}{pq}")
}

pub(super) fn infer_resource_type(uri: &Uri, headers: &HeaderMap) -> ResourceTypeFlags {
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

pub(super) fn extract_referer_host(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::REFERER)
        .or_else(|| headers.get(header::ORIGIN))
        .and_then(|v| v.to_str().ok())?;
    let uri: Uri = raw.parse().ok()?;
    uri.host().map(str::to_ascii_lowercase)
}

pub(super) fn is_same_site(a: &str, b: &str) -> bool {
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

pub(super) fn apply_stealth_request_transforms(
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
        headers.insert(
            HeaderName::from_static("dnt"),
            HeaderValue::from_static("1"),
        );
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

    if stealth.hide_referrer_from_third_parties
        && third_party
        && headers.contains_key(header::REFERER)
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

pub(super) fn apply_remove_params_to_uri(uri: &mut Uri, rules: &[String]) -> bool {
    let Some(query) = uri.query() else {
        return false;
    };
    let compiled_rules: Vec<RemoveParamRule<'_>> = rules
        .iter()
        .map(|rule| {
            let r = rule.trim();
            if r.is_empty() {
                RemoveParamRule::All
            } else if let Some(re_inner) = r.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
                let re = REMOVE_PARAM_REGEX_CACHE.lock().get_or_compile(re_inner);
                RemoveParamRule::Regex(re)
            } else if let Some(neg) = r.strip_prefix('~') {
                RemoveParamRule::NegatedKey(neg)
            } else {
                RemoveParamRule::ExactKey(r)
            }
        })
        .collect();

    let mut kept = Vec::new();
    let mut changed = false;

    for pair in query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let should_remove = compiled_rules.iter().any(|rule| match rule {
            RemoveParamRule::All => true,
            RemoveParamRule::Regex(Some(re)) => re.is_match(pair),
            RemoveParamRule::Regex(None) => false,
            RemoveParamRule::NegatedKey(neg) => !key.eq_ignore_ascii_case(neg),
            RemoveParamRule::ExactKey(k) => key.eq_ignore_ascii_case(k),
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

pub(super) fn apply_url_transforms_to_uri(uri: &mut Uri, rules: &[String]) -> bool {
    let current = uri.to_string();
    let (next, changed) = apply_replace_rules(&current, rules);
    if changed && let Ok(new_uri) = next.parse::<Uri>() {
        *uri = new_uri;
        return true;
    }
    false
}

pub(super) fn enforce_safe_search_on_request(
    host: &str,
    uri: &mut Uri,
    headers: &mut HeaderMap,
) -> bool {
    let h = host.to_ascii_lowercase();
    headers.insert(
        HeaderName::from_static("prefer"),
        HeaderValue::from_static("safe"),
    );
    let changed = true;

    if domain_matches_suffix(&h, "youtube.com") {
        headers.insert(
            HeaderName::from_static("youtube-restrict"),
            HeaderValue::from_static("Moderate"),
        );
    }

    let param_to_add =
        if domain_matches_suffix(&h, "google.com") && uri.path().starts_with("/search") {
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

pub(super) fn remove_headers_safely(headers: &mut HeaderMap, names: &[String]) -> bool {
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

pub(super) fn cap_set_cookie_max_age(headers: &mut HeaderMap, max_secs: u32) -> bool {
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

pub(super) fn apply_cookie_rules(headers: &mut HeaderMap, cookie_rules: &[String]) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_params_supports_cached_regex_exact_and_negated_rules() {
        let mut uri: Uri = "/search?q=rust&utm_source=x&utm_medium=y&fbclid=1"
            .parse()
            .unwrap();
        let rules = vec!["/^utm_/".to_owned(), "fbclid".to_owned()];
        assert!(apply_remove_params_to_uri(&mut uri, &rules));
        assert_eq!(uri.to_string(), "/search?q=rust");

        // Second call exercises cached compiled regex path.
        let mut uri2: Uri = "/p?utm_campaign=z&keep=1".parse().unwrap();
        assert!(apply_remove_params_to_uri(&mut uri2, &rules));
        assert_eq!(uri2.to_string(), "/p?keep=1");

        // Negated rule keeps only `keep`
        let mut uri3: Uri = "/p?keep=1&drop=2".parse().unwrap();
        assert!(apply_remove_params_to_uri(&mut uri3, &["~keep".to_owned()]));
        assert_eq!(uri3.to_string(), "/p?keep=1");
    }
}
