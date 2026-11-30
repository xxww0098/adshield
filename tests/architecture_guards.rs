//! Enforceable architecture guard tests for AdShield.
//!
//! Runs directly inside `cargo test --workspace --all-features` without spawning
//! nested Cargo invocations, verifying crate isolation, workspace dependency SSOT,
//! deletion of eliminated legacy modules, UI/state separation, hot-path safety,
//! and pure-BYOL cold-start invariants.

use std::{
    fs,
    path::{Path, PathBuf},
};

use adshield::state::PersistedState;
use adshield_filter::{BUILTIN_PRESETS, FilterEngine};

const WORKSPACE_CRATES: &[&str] = &[
    "adshield-dns",
    "adshield-ffi",
    "adshield-filter",
    "adshield-flm",
    "adshield-macos-helper",
    "adshield-netext-ffi",
    "adshield-nm",
    "adshield-proto",
    "adshield-proxy",
    "adshield-tls",
];

const WORKSPACE_HOISTED_DEPS: &[&str] = &[
    "adshield-proto",
    "adshield-filter",
    "adshield-flm",
    "adshield-dns",
    "adshield-tls",
    "adshield-proxy",
    "base64",
    "blake3",
    "bytes",
    "http",
    "ipnet",
    "memmap2",
    "parking_lot",
    "quinn",
    "regex",
    "ring",
    "rustc-hash",
    "rustls",
    "serde",
    "serde_json",
    "thiserror",
    "tokio",
    "tokio-rustls",
    "tracing",
    "webpki-roots",
    "zeroize",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_text(rel: &str) -> String {
    let path = workspace_root().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            out.extend(collect_rs_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    out
}

/// Parses logical `key = value` entries inside TOML sections, collapsing multi-line `{ ... }`
/// tables and stripping `#` comments outside quotes.
fn parse_toml_entries(toml: &str) -> Vec<(String, String, String)> {
    let mut entries = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    let mut brace_depth = 0i32;

    for raw_line in toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if brace_depth == 0 && line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            continue;
        }

        if !pending.is_empty() {
            pending.push(' ');
        }
        pending.push_str(line);
        brace_depth += net_braces(line);

        if brace_depth <= 0 {
            brace_depth = 0;
            if let Some((k, v)) = pending.split_once('=') {
                entries.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
            }
            pending.clear();
        }
    }
    entries
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn net_braces(line: &str) -> i32 {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut delta = 0i32;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '{' if !in_single && !in_double => delta += 1,
            '}' if !in_single && !in_double => delta -= 1,
            _ => {}
        }
    }
    delta
}

/// Strips `#[cfg(test)]` items (`mod tests { ... }` or `fn ... { ... }`) and `//` comments
/// so production safety scans never trip on unit tests or doc comments.
fn extract_non_test_code(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("#[cfg(test)]") {
            i += 1;
            let mut started_block = false;
            let mut depth = 0i32;
            while i < lines.len() {
                let l = lines[i];
                let t = l.trim();
                if !started_block && t.ends_with(';') && !t.contains('{') {
                    i += 1;
                    break;
                }
                let delta = net_braces(l);
                if l.contains('{') {
                    started_block = true;
                }
                depth += delta;
                i += 1;
                if started_block && depth <= 0 {
                    break;
                }
            }
            continue;
        }
        if !trimmed.starts_with("//") {
            out.push_str(lines[i]);
            out.push('\n');
        }
        i += 1;
    }
    out
}

#[test]
fn crate_boundary_isolation_is_preserved() {
    // 1. Mobile FFI crate must never pull heavy desktop/proxy/TLS/SQLite/QUIC dependencies.
    let ffi_toml = read_text("crates/adshield-ffi/Cargo.toml");
    let ffi_entries = parse_toml_entries(&ffi_toml);
    let forbidden_ffi_deps = [
        "adshield-proxy",
        "adshield-tls",
        "adshield-flm",
        "adshield-netext-ffi",
        "lol_html",
        "rusqlite",
        "quinn",
    ];
    for (section, key, _) in &ffi_entries {
        if section.ends_with("dependencies") {
            let dep_name = key.split('.').next().unwrap_or(key);
            assert!(
                !forbidden_ffi_deps.contains(&dep_name),
                "crates/adshield-ffi/Cargo.toml must not depend on `{dep_name}` (in [{section}])"
            );
        }
    }

    // 2. adshield-proto must remain minimal (`serde` and `thiserror` only in [dependencies]).
    let proto_toml = read_text("crates/adshield-proto/Cargo.toml");
    let proto_deps: Vec<String> = parse_toml_entries(&proto_toml)
        .into_iter()
        .filter(|(sec, _, _)| sec == "dependencies")
        .map(|(_, key, _)| key.split('.').next().unwrap_or(&key).to_owned())
        .collect();
    assert_eq!(
        proto_deps,
        vec!["serde".to_owned(), "thiserror".to_owned()],
        "adshield-proto [dependencies] must stay minimal (`serde` + `thiserror` only)"
    );

    // 3. adshield-filter and adshield-dns must keep default features empty (`default = []`).
    for rel in [
        "crates/adshield-filter/Cargo.toml",
        "crates/adshield-dns/Cargo.toml",
    ] {
        let toml = read_text(rel);
        let entries = parse_toml_entries(&toml);
        let default_val = entries
            .iter()
            .find(|(sec, key, _)| sec == "features" && key == "default")
            .map(|(_, _, val)| val.as_str());
        assert_eq!(
            default_val,
            Some("[]"),
            "{rel} must keep `default = []` to prevent feature leakage to mobile/WASM"
        );
    }
}

#[test]
fn workspace_dependency_ssot_is_enforced() {
    for crate_name in WORKSPACE_CRATES {
        let rel = format!("crates/{crate_name}/Cargo.toml");
        let toml = read_text(&rel);
        for (section, key, val) in parse_toml_entries(&toml) {
            if !section.ends_with("dependencies") {
                continue;
            }
            let (dep_name, is_dotted_workspace) = match key.split_once('.') {
                Some((base, "workspace")) => (base, true),
                _ => (key.as_str(), false),
            };
            if !WORKSPACE_HOISTED_DEPS.contains(&dep_name) {
                continue;
            }
            if *crate_name == "adshield-dns"
                && section == "target.'cfg(target_arch = \"wasm32\")'.dependencies"
                && dep_name == "tokio"
            {
                // Intentional wasm32 sync-only tokio override.
                continue;
            }
            let uses_workspace = (is_dotted_workspace && val == "true")
                || (val.starts_with('{') && val.contains("workspace") && val.contains("= true"));
            assert!(
                uses_workspace,
                "{rel} [{section}] dependency `{key} = {val}` must inherit from [workspace.dependencies]"
            );
        }
    }
}

#[test]
fn legacy_and_parallel_files_stay_deleted() {
    let root = workspace_root();
    for removed in [
        "crates/adshield-dns/src/http_proxy.rs",
        "src/state/helpers.rs",
        "src/i18n.rs",
        "src/mobile_platform.rs",
        "src/ui/settings.rs",
    ] {
        assert!(
            !root.join(removed).exists(),
            "legacy/monolith file must stay deleted: {removed}"
        );
    }

    let canonical_util = root.join("crates/adshield-proto/src/util.rs");
    let mut scan_files = collect_rs_files(&root.join("src"));
    scan_files.extend(collect_rs_files(&root.join("crates")));

    for file in scan_files {
        let text = fs::read_to_string(&file).expect("read rs file");
        assert!(
            !text.contains("HttpFilterProxy"),
            "removed `HttpFilterProxy` referenced in {}",
            file.display()
        );
        if file != canonical_util {
            assert!(
                !text.contains("fn is_loopback_host"),
                "duplicate `fn is_loopback_host` defined outside adshield-proto/src/util.rs in {}",
                file.display()
            );
            assert!(
                !text.contains("fn is_loopback_name"),
                "duplicate `fn is_loopback_name` defined in {}",
                file.display()
            );
        }
    }
}

#[test]
fn ui_layer_separation_and_design_system_ssot() {
    let ui_dir = workspace_root().join("src/ui");
    let forbidden_ui_tokens = [
        "adshield_dns::",
        "adshield_filter::",
        "adshield_proto::",
        "NotificationPermission",
        ".starts_with(\"local://\")",
        "hsla(",
        "AdaptiveColor::rgb(",
        "bg-[#",
    ];

    for file in collect_rs_files(&ui_dir) {
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(name, "theme.rs" | "icons.rs") {
            continue;
        }
        let text = fs::read_to_string(&file).expect("read ui rs file");
        for token in forbidden_ui_tokens {
            assert!(
                !text.contains(token),
                "UI SSOT / layer isolation violation: `{token}` found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn hot_path_and_safety_hygiene() {
    let root = workspace_root();

    for file in collect_rs_files(&root.join("crates/adshield-proxy/src")) {
        let text = fs::read_to_string(&file).expect("read proxy rs file");
        let prod = extract_non_test_code(&text);
        assert!(
            !prod.contains("Regex::new("),
            "non-test `Regex::new(` forbidden in adshield-proxy ({})",
            file.display()
        );
    }

    for rel_dir in [
        "crates/adshield-netext-ffi/src",
        "crates/adshield-macos-helper/src",
    ] {
        for file in collect_rs_files(&root.join(rel_dir)) {
            let text = fs::read_to_string(&file).expect("read helper/netext rs file");
            let prod = extract_non_test_code(&text);
            assert!(
                !prod.contains(".unwrap("),
                "non-test `.unwrap(` forbidden in {rel_dir} ({})",
                file.display()
            );
        }
    }
}

#[test]
fn pure_byol_cold_start_invariants() {
    assert!(
        BUILTIN_PRESETS.is_empty(),
        "BUILTIN_PRESETS must remain empty (pure BYOL)"
    );

    let empty = FilterEngine::empty();
    let stats = empty.stats();
    assert_eq!(stats.total_dns_rules(), 0);
    assert_eq!(stats.pattern_rules, 0);
    assert_eq!(stats.cosmetic_rules, 0);
    assert_eq!(stats.http_path_rules, 0);

    let persisted = PersistedState::default();
    assert!(!persisted.protection_enabled);
    assert!(!persisted.privacy_consent_accepted);
    assert!(persisted.enabled_presets.is_empty());
    assert!(persisted.known_presets.is_empty());
    assert!(persisted.custom_subscriptions.is_empty());
    assert!(persisted.user_rules.is_empty());
}
