//! Enforceable architecture guard tests for AdShield.
//!
//! Uses Cargo metadata, resolved product trees and structured manifests to verify
//! crate isolation, workspace dependency inheritance,
//! deletion of eliminated legacy modules, UI/state separation, hot-path safety,
//! and pure-BYOL cold-start invariants.

use std::{
    fs,
    path::{Path, PathBuf},
};

use adshield::state::PersistedState;
use adshield_filter::{BUILTIN_PRESETS, FilterEngine};

const DESKTOP_PACKAGES: &[&str] = &[
    "adshield-proxy",
    "adshield-tls",
    "adshield-flm",
    "adshield-netext-ffi",
    "lol_html",
    "rusqlite",
    "quinn",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn cargo(args: &[&str]) -> String {
    let output = std::process::Command::new(env!("CARGO"))
        .args(args)
        .current_dir(workspace_root())
        .output()
        .expect("run Cargo");
    assert!(
        output.status.success(),
        "cargo {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("Cargo emits UTF-8")
}

fn workspace_metadata() -> &'static serde_json::Value {
    static METADATA: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    METADATA.get_or_init(|| {
        let json = cargo(&[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--locked",
            "--offline",
        ]);
        serde_json::from_str(&json).unwrap()
    })
}

fn manifest(path: &Path) -> toml::Table {
    fs::read_to_string(path)
        .expect("read manifest")
        .parse()
        .expect("parse Cargo manifest")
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
    let metadata = workspace_metadata();
    for package in metadata["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        for dependency in package["dependencies"].as_array().unwrap() {
            let actual = dependency["name"].as_str().unwrap();
            if name == "adshield-ffi" {
                assert!(!DESKTOP_PACKAGES.contains(&actual), "{name} -> {actual}");
            }
            if name == "adshield-proto" && dependency["kind"].is_null() {
                assert!(
                    matches!(actual, "serde" | "thiserror"),
                    "{name} -> {actual}"
                );
            }
        }
        if matches!(name, "adshield-filter" | "adshield-dns") {
            assert!(
                package["features"]["default"]
                    .as_array()
                    .is_some_and(Vec::is_empty),
                "{name} must keep default features empty"
            );
        }
    }
}

#[test]
fn mobile_and_web_products_exclude_desktop_dependencies() {
    for (name, target) in [
        ("adshield", "wasm32-unknown-unknown"),
        ("adshield", "aarch64-apple-ios"),
        ("adshield", "aarch64-linux-android"),
        ("adshield", "armv7-linux-androideabi"),
        ("adshield-ffi", "aarch64-apple-ios"),
        ("adshield-ffi", "aarch64-linux-android"),
        ("adshield-ffi", "armv7-linux-androideabi"),
    ] {
        let tree = cargo(&[
            "tree",
            "--locked",
            "-p",
            name,
            "--target",
            target,
            "-e",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ]);
        for line in tree.lines() {
            let (package, features) = line.split_once('|').expect("package and features");
            let dependency = package.split_whitespace().next().unwrap();
            if matches!(dependency, "adshield-filter" | "adshield-dns") {
                assert!(
                    !features.split(',').any(|f| f == "full-http"),
                    "{name} on {target} enables {dependency}/full-http"
                );
            }
            assert!(
                !DESKTOP_PACKAGES.contains(&dependency),
                "{name} on {target} includes {dependency}"
            );
        }
    }
}

#[test]
fn workspace_dependency_ssot_is_enforced() {
    let root = manifest(&workspace_root().join("Cargo.toml"));
    let shared = root["workspace"]["dependencies"].as_table().unwrap();
    let shared_packages: std::collections::BTreeSet<_> = shared
        .iter()
        .map(|(alias, spec)| {
            spec.get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(alias)
        })
        .collect();
    let metadata = workspace_metadata();
    for package in metadata["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        let member = manifest(Path::new(package["manifest_path"].as_str().unwrap()));
        let targets = member
            .get("target")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flatten()
            .map(|(target, settings)| (target.as_str(), settings.as_table().unwrap()));
        for (target, settings) in std::iter::once(("", &member)).chain(targets) {
            for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
                if let Some(deps) = settings.get(kind).and_then(toml::Value::as_table) {
                    for (alias, spec) in deps {
                        let actual = spec
                            .get("package")
                            .and_then(toml::Value::as_str)
                            .unwrap_or(alias);
                        if !shared.contains_key(alias) && !shared_packages.contains(actual) {
                            continue;
                        }
                        if name == "adshield-dns"
                            && alias == "tokio"
                            && actual == "tokio"
                            && kind == "dependencies"
                            && target == r#"cfg(target_arch = "wasm32")"#
                        {
                            assert_eq!(
                                spec["version"].as_str(),
                                shared["tokio"].get("version").and_then(toml::Value::as_str)
                            );
                            assert_eq!(
                                spec.get("features")
                                    .and_then(toml::Value::as_array)
                                    .unwrap(),
                                &[toml::Value::String("sync".into())],
                                "WASM Tokio is sync-only"
                            );
                            assert_eq!(
                                spec.get("default-features").and_then(toml::Value::as_bool),
                                Some(false)
                            );
                            continue;
                        }
                        assert_eq!(
                            spec.get("workspace").and_then(toml::Value::as_bool),
                            Some(true),
                            "{name} [{target} {kind}] {alias} must inherit the workspace declaration"
                        );
                    }
                }
            }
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
