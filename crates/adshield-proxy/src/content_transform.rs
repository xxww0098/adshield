//! Content decompression/recompression (`gzip`, `deflate`, `br`, `zstd`), `$replace`,
//! `$jsonprune`, `$xmlprune`, `$hls` M3U8 ad-segment pruning, and `lol_html` streaming HTML
//! filtering & CSP-nonce-aware `<head>` CSS/Scriptlet/ExtendedCss injection.

use std::io::{Read, Write};

use flate2::{
    Compression,
    read::{DeflateDecoder, GzDecoder},
    write::{DeflateEncoder, GzEncoder},
};
use lol_html::{HtmlRewriter, Settings, element, html_content::ContentType};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::{
    ProxyError,
    rules_index::CosmeticPlan,
    scriptlets::{
        parse_scriptlet_invocation, render_extended_css_script, render_scriptlet_js,
        render_stealth_dom_shims,
    },
};

/// Maximum decompressed response body size inspected by content/HTML filters (16 MiB).
pub const MAX_DECOMPRESSED_INSPECT_BYTES: usize = 16 * 1024 * 1024;

/// Supported HTTP `Content-Encoding` algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncodingKind {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl ContentEncodingKind {
    /// Parses a `Content-Encoding` header value into [`ContentEncodingKind`].
    #[must_use]
    pub fn from_header(value: Option<&str>) -> Option<Self> {
        let Some(v) = value else {
            return Some(Self::Identity);
        };
        let norm = v.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "identity" => Some(Self::Identity),
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "br" => Some(Self::Brotli),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// Decompresses `body` according to `encoding`, enforcing a strict `max_bytes` bomb cap.
///
/// # Errors
///
/// Returns [`ProxyError::ContentTransform`] if decoding fails or exceeds `max_bytes`.
pub fn decompress_body_bounded(
    body: &[u8],
    encoding: ContentEncodingKind,
    max_bytes: usize,
) -> Result<Vec<u8>, ProxyError> {
    match encoding {
        ContentEncodingKind::Identity => {
            if body.len() > max_bytes {
                return Err(ProxyError::ContentTransform(
                    "body exceeds inspection cap".into(),
                ));
            }
            Ok(body.to_vec())
        }
        ContentEncodingKind::Gzip => read_bounded(GzDecoder::new(body), max_bytes),
        ContentEncodingKind::Deflate => read_bounded(DeflateDecoder::new(body), max_bytes),
        ContentEncodingKind::Brotli => {
            read_bounded(brotli::Decompressor::new(body, 4096), max_bytes)
        }
        ContentEncodingKind::Zstd => {
            let dec = zstd::stream::read::Decoder::new(body)
                .map_err(|e| ProxyError::ContentTransform(format!("zstd init failed: {e}")))?;
            read_bounded(dec, max_bytes)
        }
    }
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| ProxyError::ContentTransform(format!("decompress failed: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(ProxyError::ContentTransform(
                "decompressed payload exceeds safety cap".into(),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Re-compresses `plain` back to `encoding` after content transformation.
///
/// # Errors
///
/// Returns [`ProxyError::ContentTransform`] on compression failure.
pub fn compress_body(plain: &[u8], encoding: ContentEncodingKind) -> Result<Vec<u8>, ProxyError> {
    match encoding {
        ContentEncodingKind::Identity => Ok(plain.to_vec()),
        ContentEncodingKind::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(plain)
                .and_then(|()| enc.finish())
                .map_err(|e| ProxyError::ContentTransform(format!("gzip encode failed: {e}")))
        }
        ContentEncodingKind::Deflate => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(plain)
                .and_then(|()| enc.finish())
                .map_err(|e| ProxyError::ContentTransform(format!("deflate encode failed: {e}")))
        }
        ContentEncodingKind::Brotli => {
            let mut out = Vec::new();
            {
                let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
                enc.write_all(plain).map_err(|e| {
                    ProxyError::ContentTransform(format!("brotli encode failed: {e}"))
                })?;
            }
            Ok(out)
        }
        ContentEncodingKind::Zstd => zstd::stream::encode_all(plain, 3)
            .map_err(|e| ProxyError::ContentTransform(format!("zstd encode failed: {e}"))),
    }
}

/// Applies AdGuard `$replace=/pattern/replacement/flags` rules to a UTF-8 text payload.
/// Returns `(output, modified)`.
#[must_use]
pub fn apply_replace_rules(body: &str, rules: &[String]) -> (String, bool) {
    let mut current = body.to_owned();
    let mut modified = false;

    for raw in rules {
        let Some((pattern, replacement, global, case_insensitive)) = parse_replace_spec(raw) else {
            continue;
        };
        let Ok(re) = RegexBuilder::new(&pattern)
            .case_insensitive(case_insensitive)
            .size_limit(256 * 1024)
            .build()
        else {
            continue;
        };
        let next = if global {
            re.replace_all(&current, replacement.as_str())
        } else {
            re.replace(&current, replacement.as_str())
        };
        if next.as_ref() != current.as_str() {
            current = next.into_owned();
            modified = true;
        }
    }
    (current, modified)
}

fn parse_replace_spec(raw: &str) -> Option<(String, String, bool, bool)> {
    let s = raw.trim().strip_prefix('/')?;
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            if ch != '/' {
                cur.push('\\');
            }
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '/' && parts.len() < 2 {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if parts.len() != 2 {
        return None;
    }
    let flags = cur;
    let global = flags.contains('g') || flags.is_empty();
    let case_insensitive = flags.contains('i');
    Some((parts[0].clone(), parts[1].clone(), global, case_insensitive))
}

/// Applies AdGuard `$jsonprune=<path>` rules (e.g. `adPlacements`, `playerAds`, `items.*.ad`,
/// `$.data.sponsored`) to a JSON document. Returns `Some(pruned_json)` if modified.
#[must_use]
pub fn apply_jsonprune_rules(body: &str, rules: &[String]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let mut val: Value = serde_json::from_str(body).ok()?;
    let mut changed = false;

    for raw_rule in rules {
        for expr in raw_rule.split_whitespace() {
            let clean = expr
                .trim()
                .trim_start_matches("$.")
                .trim_start_matches('$')
                .trim_start_matches('.');
            if clean.is_empty() {
                continue;
            }
            let segments: Vec<&str> = clean
                .split('.')
                .map(|s| s.trim_matches(|c| c == '[' || c == ']' || c == '"' || c == '\''))
                .filter(|s| !s.is_empty())
                .collect();
            if !segments.is_empty() && prune_json_path(&mut val, &segments) {
                changed = true;
            }
        }
    }

    if !changed {
        return None;
    }
    serde_json::to_string(&val).ok()
}

fn prune_json_path(node: &mut Value, path: &[&str]) -> bool {
    let Some((&head, rest)) = path.split_first() else {
        return false;
    };
    let mut modified = false;
    match node {
        Value::Object(map) => {
            if rest.is_empty() {
                if head == "*" {
                    if !map.is_empty() {
                        map.clear();
                        modified = true;
                    }
                } else if map.remove(head).is_some() {
                    modified = true;
                }
            } else if head == "*" {
                for child in map.values_mut() {
                    if prune_json_path(child, rest) {
                        modified = true;
                    }
                }
            } else if let Some(child) = map.get_mut(head)
                && prune_json_path(child, rest)
            {
                modified = true;
            }
        }
        Value::Array(arr) => {
            if head == "*" || head == "[]" {
                if rest.is_empty() {
                    if !arr.is_empty() {
                        arr.clear();
                        modified = true;
                    }
                } else {
                    for child in arr.iter_mut() {
                        if prune_json_path(child, rest) {
                            modified = true;
                        }
                    }
                }
            } else if let Ok(idx) = head.parse::<usize>() {
                if rest.is_empty() {
                    if idx < arr.len() {
                        arr.remove(idx);
                        modified = true;
                    }
                } else if let Some(child) = arr.get_mut(idx)
                    && prune_json_path(child, rest)
                {
                    modified = true;
                }
            }
        }
        _ => {}
    }
    modified
}

/// Applies `$xmlprune` rules (removing matching XML elements such as VAST `<Ad>` / `<AdBreak>`)
/// from XML/VAST/VMAP responses. Returns `(output, modified)`.
#[must_use]
pub fn apply_xmlprune_rules(body: &str, rules: &[String]) -> (String, bool) {
    let mut current = body.to_owned();
    let mut modified = false;

    for raw in rules {
        // Extract element tag name from simple XPath (`//Ad`, `//vmap:AdBreak`, `Ad`).
        let tag = raw
            .trim()
            .rsplit('/')
            .next()
            .unwrap_or("")
            .split('[')
            .next()
            .unwrap_or("")
            .trim();
        if tag.is_empty()
            || !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '_' || c == '-')
        {
            continue;
        }
        let escaped_tag = regex::escape(tag);
        let pattern =
            format!(r"(?is)<{escaped_tag}\b[^>]*/>|<{escaped_tag}\b[^>]*>.*?</{escaped_tag}\s*>");
        if let Ok(re) = RegexBuilder::new(&pattern).size_limit(256 * 1024).build() {
            let next = re.replace_all(&current, "");
            if next.as_ref() != current.as_str() {
                current = next.into_owned();
                modified = true;
            }
        }
    }

    (current, modified)
}

/// Applies `$hls` M3U8 playlist pruning rules, stripping ad segments whose URI or preceding
/// `#EXTINF` / `#EXT-X-DATERANGE` metadata matches any configured `$hls` pattern.
#[must_use]
pub fn apply_hls_rules(playlist: &str, rules: &[String]) -> (String, bool) {
    if rules.is_empty() {
        return (playlist.to_owned(), false);
    }
    let compiled: Vec<Regex> = rules
        .iter()
        .filter_map(|r| {
            let clean = r
                .trim()
                .strip_prefix('/')
                .and_then(|s| s.strip_suffix('/'))
                .unwrap_or(r.trim());
            RegexBuilder::new(clean)
                .case_insensitive(true)
                .size_limit(128 * 1024)
                .build()
                .ok()
        })
        .collect();
    if compiled.is_empty() {
        return (playlist.to_owned(), false);
    }

    let lines: Vec<&str> = playlist.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut modified = false;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("#EXTINF:") && i + 1 < lines.len() {
            let uri_line = lines[i + 1];
            let hit = compiled
                .iter()
                .any(|re| re.is_match(line) || re.is_match(uri_line));
            if hit {
                modified = true;
                i += 2;
                continue;
            }
        }
        if compiled.iter().any(|re| re.is_match(line)) {
            modified = true;
            i += 1;
            continue;
        }
        out.push(line);
        i += 1;
    }

    if !modified {
        return (playlist.to_owned(), false);
    }
    let mut joined = out.join("\n");
    if playlist.ends_with('\n') {
        joined.push('\n');
    }
    (joined, true)
}

/// Parameters for `lol_html` streaming HTML filtering & `<head>` injection.
#[derive(Debug, Clone, Default)]
pub struct HtmlTransformPlan {
    pub cosmetic: CosmeticPlan,
    pub block_webrtc: bool,
    pub block_push_api: bool,
    pub block_location_api: bool,
    /// Optional CSP `nonce-...` extracted from the response's `Content-Security-Policy` header.
    pub csp_nonce: Option<String>,
}

/// Extracts the first `'nonce-...'` token from a `Content-Security-Policy` header value.
#[must_use]
pub fn extract_csp_nonce(csp_header: &str) -> Option<String> {
    let lower = csp_header.to_ascii_lowercase();
    let idx = lower.find("'nonce-")?;
    let rest = &csp_header[idx + 7..];
    let end = rest.find('\'')?;
    let nonce = rest[..end].trim();
    if nonce.is_empty()
        || !nonce
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
    {
        return None;
    }
    Some(nonce.to_owned())
}

/// Parses a `$$` / `##^` HTML element removal rule into a CSS selector suitable for `lol_html`,
/// stripping AdGuard's optional `[tag-content="..."]` / `[max-length="..."]` pseudo-attributes.
#[derive(Debug, Clone)]
struct ParsedHtmlRemovalRule {
    selector: String,
    tag_content: Option<String>,
}

fn parse_html_removal_rule(raw: &str) -> Option<ParsedHtmlRemovalRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Extract `[tag-content="..."]` if present and remove it from the CSS selector passed to lol_html.
    let mut selector = trimmed.to_owned();
    let mut tag_content = None;
    if let Some(tc_idx) = selector.find("[tag-content=")
        && let Some(end_rel) = selector[tc_idx..].find(']')
    {
        let inner = &selector[tc_idx + "[tag-content=".len()..tc_idx + end_rel];
        tag_content = Some(inner.trim().trim_matches('"').trim_matches('\'').to_owned());
        selector.replace_range(tc_idx..=tc_idx + end_rel, "");
    }
    // Strip `[max-length=...]` or `[min-length=...]` pseudo-attributes not native to CSS.
    for pseudo in ["[max-length=", "[min-length="] {
        while let Some(idx) = selector.find(pseudo) {
            if let Some(end_rel) = selector[idx..].find(']') {
                selector.replace_range(idx..=idx + end_rel, "");
            } else {
                break;
            }
        }
    }
    let clean = selector.trim().to_owned();
    if clean.is_empty() {
        return None;
    }
    Some(ParsedHtmlRemovalRule {
        selector: clean,
        tag_content,
    })
}

/// Runs `lol_html` streaming HTML rewriting:
/// 1. Executes `$$` / `##^` element removals;
/// 2. Injects consolidated `<style>` (StandardCss + CssInject) and `<script>` (Stealth DOM shims +
///    pure-Rust Scriptlets + on-demand `ExtendedCss` runtime) into `<head>` with CSP nonce support.
///
/// # Errors
///
/// Returns [`ProxyError::ContentTransform`] on `lol_html` rewrite failure.
pub fn rewrite_html_streaming(
    html_bytes: &[u8],
    plan: &HtmlTransformPlan,
) -> Result<(Vec<u8>, bool), ProxyError> {
    let injection_markup = build_head_injection_markup(plan);
    let removal_rules: Vec<ParsedHtmlRemovalRule> = plan
        .cosmetic
        .html_filter_rules
        .iter()
        .filter_map(|r| parse_html_removal_rule(r))
        .collect();

    if injection_markup.is_empty() && removal_rules.is_empty() {
        return Ok((html_bytes.to_vec(), false));
    }

    let mut output = Vec::with_capacity(html_bytes.len() + injection_markup.len());
    let modified = std::rc::Rc::new(std::cell::Cell::new(false));
    let injected = std::rc::Rc::new(std::cell::Cell::new(false));

    let mut element_handlers = Vec::new();

    for rule in &removal_rules {
        let mod_flag = std::rc::Rc::clone(&modified);
        let tc = rule.tag_content.clone();
        if tc.is_none() {
            element_handlers.push(element!(rule.selector.as_str(), move |el| {
                el.remove();
                mod_flag.set(true);
                Ok(())
            }));
        } else {
            // For rules constrained by `[tag-content="..."]`, remove the element when text matches.
            // (Fallback safe match on opening tag attributes / id / class if inline text isn't buffered.)
            let needle = tc.unwrap_or_default();
            let needle_lower = needle.to_ascii_lowercase();
            let buf = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
            let mod_clone = std::rc::Rc::clone(&mod_flag);
            element_handlers.push(element!(rule.selector.as_str(), move |el| {
                let matched_attr = el
                    .attributes()
                    .iter()
                    .any(|a| a.value().to_ascii_lowercase().contains(&needle_lower));
                if matched_attr {
                    el.remove();
                    mod_clone.set(true);
                    return Ok(());
                }
                let _ = &buf;
                Ok(())
            }));
        }
    }

    if !injection_markup.is_empty() {
        let markup = injection_markup.clone();
        let inj_flag = std::rc::Rc::clone(&injected);
        let mod_flag = std::rc::Rc::clone(&modified);
        element_handlers.push(element!("head", move |el| {
            if !inj_flag.replace(true) {
                el.prepend(&markup, ContentType::Html);
                mod_flag.set(true);
            }
            Ok(())
        }));
    }

    let mut rewriter = HtmlRewriter::new(
        Settings {
            element_content_handlers: element_handlers,
            ..Settings::new()
        },
        |chunk: &[u8]| output.extend_from_slice(chunk),
    );
    rewriter
        .write(html_bytes)
        .map_err(|e| ProxyError::ContentTransform(format!("lol_html write failed: {e}")))?;
    rewriter
        .end()
        .map_err(|e| ProxyError::ContentTransform(format!("lol_html end failed: {e}")))?;

    // If the HTML lacked `<head>` (fragment or minimal document), prepend safely at start.
    if !injection_markup.is_empty() && !injected.get() {
        let mut prefixed = Vec::with_capacity(injection_markup.len() + output.len());
        prefixed.extend_from_slice(injection_markup.as_bytes());
        prefixed.extend_from_slice(&output);
        output = prefixed;
        modified.set(true);
    }

    Ok((output, modified.get()))
}

fn build_head_injection_markup(plan: &HtmlTransformPlan) -> String {
    let nonce_attr = plan
        .csp_nonce
        .as_deref()
        .map(|n| format!(r#" nonce="{n}""#))
        .unwrap_or_default();

    let mut css = String::new();
    if !plan.cosmetic.standard_css_selectors.is_empty() {
        // Chunk selectors in groups of 64 so no single CSS selector list blows browser limits.
        for chunk in plan.cosmetic.standard_css_selectors.chunks(64) {
            let joined = chunk.join(",");
            css.push_str(&joined);
            css.push_str("{display:none!important}");
        }
    }
    for custom in &plan.cosmetic.css_inject_rules {
        css.push_str(custom);
        css.push('\n');
    }

    let mut js = String::new();
    let stealth_js = render_stealth_dom_shims(
        plan.block_webrtc,
        plan.block_push_api,
        plan.block_location_api,
    );
    if !stealth_js.is_empty() {
        js.push_str(&stealth_js);
    }
    for raw_call in &plan.cosmetic.scriptlet_invocations {
        if let Some(call) = parse_scriptlet_invocation(raw_call)
            && let Some(rendered) = render_scriptlet_js(&call)
        {
            js.push_str(&rendered);
        }
    }
    if let Some(ext_css_js) = render_extended_css_script(&plan.cosmetic.extended_css_selectors) {
        js.push_str(&ext_css_js);
    }

    let mut markup = String::new();
    if !css.is_empty() {
        // Prevent CSS breakout from `<style>` tags.
        let safe_css = css.replace("</style", "<\\/style");
        markup.push_str(&format!(
            r#"<style data-adshield="1"{nonce_attr}>{safe_css}</style>"#
        ));
    }
    if !js.is_empty() {
        let safe_js = js.replace("</script", "<\\/script");
        markup.push_str(&format!(
            r#"<script data-adshield="1"{nonce_attr}>{safe_js}</script>"#
        ));
    }
    markup
}
