//! Native Messaging host manifest generators for Chromium (Chrome/Edge/Brave/Arc) and Firefox.

use std::path::PathBuf;

use serde::Serialize;

/// Canonical Native Messaging host identifier registered by AdShield.
pub const NATIVE_HOST_NAME: &str = "com.adshield.app.nm";

/// Human-readable description embedded in generated host manifests.
pub const NATIVE_HOST_DESCRIPTION: &str =
    "AdShield local isolated-world browser assistant native messaging host";

#[derive(Debug, Serialize)]
struct ChromiumManifest {
    name: &'static str,
    description: &'static str,
    path: String,
    #[serde(rename = "type")]
    kind: &'static str,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Serialize)]
struct FirefoxManifest {
    name: &'static str,
    description: &'static str,
    path: String,
    #[serde(rename = "type")]
    kind: &'static str,
    allowed_extensions: Vec<String>,
}

/// Builds a Chrome / Chromium / Edge Native Messaging host manifest JSON string.
///
/// Each item in `extension_ids` may be either a bare 32-character extension ID or a full
/// `chrome-extension://<id>/` origin string.
#[must_use]
pub fn build_chromium_manifest_json(binary_path: &str, extension_ids: &[&str]) -> String {
    let allowed_origins = extension_ids
        .iter()
        .map(|id| {
            let trimmed = id.trim();
            if trimmed.starts_with("chrome-extension://") {
                if trimmed.ends_with('/') {
                    trimmed.to_owned()
                } else {
                    format!("{trimmed}/")
                }
            } else {
                format!("chrome-extension://{trimmed}/")
            }
        })
        .collect();

    let manifest = ChromiumManifest {
        name: NATIVE_HOST_NAME,
        description: NATIVE_HOST_DESCRIPTION,
        path: binary_path.to_owned(),
        kind: "stdio",
        allowed_origins,
    };
    serde_json::to_string_pretty(&manifest).unwrap_or_default()
}

/// Builds a Mozilla Firefox Native Messaging host manifest JSON string.
#[must_use]
pub fn build_firefox_manifest_json(binary_path: &str, allowed_extensions: &[&str]) -> String {
    let manifest = FirefoxManifest {
        name: NATIVE_HOST_NAME,
        description: NATIVE_HOST_DESCRIPTION,
        path: binary_path.to_owned(),
        kind: "stdio",
        allowed_extensions: allowed_extensions
            .iter()
            .map(|id| id.trim().to_owned())
            .collect(),
    };
    serde_json::to_string_pretty(&manifest).unwrap_or_default()
}

/// Returns the default user-level macOS Native Messaging manifest paths for Chrome, Edge, and Firefox.
#[must_use]
pub fn default_macos_manifest_paths(home_dir: &str) -> Vec<(&'static str, PathBuf)> {
    let base = PathBuf::from(home_dir).join("Library/Application Support");
    let filename = format!("{NATIVE_HOST_NAME}.json");
    vec![
        (
            "Google Chrome",
            base.join("Google/Chrome/NativeMessagingHosts")
                .join(&filename),
        ),
        (
            "Microsoft Edge",
            base.join("Microsoft Edge/NativeMessagingHosts")
                .join(&filename),
        ),
        (
            "Chromium",
            base.join("Chromium/NativeMessagingHosts").join(&filename),
        ),
        (
            "Mozilla Firefox",
            base.join("Mozilla/NativeMessagingHosts").join(&filename),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_chromium_and_firefox_manifests() {
        let chrome_json = build_chromium_manifest_json(
            "/Applications/AdShield.app/Contents/MacOS/adshield-nm",
            &["abcdefghijklmnopqrstuvwxyzabcdef"],
        );
        let parsed: serde_json::Value = serde_json::from_str(&chrome_json).expect("valid json");
        assert_eq!(parsed["name"], NATIVE_HOST_NAME);
        assert_eq!(parsed["type"], "stdio");
        assert_eq!(
            parsed["allowed_origins"][0],
            "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/"
        );

        let ff_json = build_firefox_manifest_json(
            "/Applications/AdShield.app/Contents/MacOS/adshield-nm",
            &["assistant@adshield.local"],
        );
        let parsed_ff: serde_json::Value = serde_json::from_str(&ff_json).expect("valid ff json");
        assert_eq!(
            parsed_ff["allowed_extensions"][0],
            "assistant@adshield.local"
        );
    }
}
