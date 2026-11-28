//! `adshield-nm` — Pure-Rust, lightweight Chrome/Firefox/Edge Native Messaging host for AdShield.
//!
//! Bridges isolated-world browser extensions to AdShield's macOS SysExt (`NEMachServiceName`)
//! or local desktop data plane without injecting privileged tokens into untrusted web pages.

pub mod framing;
pub mod manifest;
pub mod protocol;

pub use crate::{
    framing::{
        FramingError, MAX_NATIVE_MESSAGE_BYTES, read_frame, read_json_message, write_frame,
        write_json_message,
    },
    manifest::{
        NATIVE_HOST_DESCRIPTION, NATIVE_HOST_NAME, build_chromium_manifest_json,
        build_firefox_manifest_json, default_macos_manifest_paths,
    },
    protocol::{
        BrowserRequest, BrowserResponse, InMemoryNativeBackend, LocalIpcBackend, MAX_USER_RULE_LEN,
        NativeHostBackend, NativeHostSession, OriginalCertInfo, sanitize_domain,
        sanitize_user_rule,
    },
};
