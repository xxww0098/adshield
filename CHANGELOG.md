# Changelog

All notable changes to **AdShield** are documented in this file.

## [v0.0.3] - 2026-11-28

### Added
- **Expanded Encrypted DNS & Protocol Engine**: Added DNSCrypt, DNS Stamps (`sdns://`), DoQ, and SVCB/HTTPS record filtering (`adshield-dns`), alongside full-rule/network-rule compilation, mmap filter snapshots (`adshield-filter`), and differential Filter List Manager (`adshield-flm`).
- **macOS Native Companion Architecture**: Added `adshield-macos-helper`, `adshield-netext-ffi` (Transparent Proxy Network Extension with flow gate and HTTP/3 MITM support), and `adshield-nm` (isolated-world Native Messaging host for Browser & Safari extensions).
- **Live Telemetry Wave & Rule Inspector Quick Overrides**: Added a live telemetry activity sparkline on the Protection screen and one-tap Allow/Block overrides in the Rule Inspector with Undo syncing verdicts cleanly without inflating query statistics.
- **Android Predictive-Back & Keyboard Safe-Area Polish**: Added conditional `on_back_press` navigation handling (preserving native back-to-home at the root Protection tab) and soft-keyboard inset handling that keeps forms visible and hides the mobile bottom dock while typing.
- **Enforceable Architecture Guards**: Added automated architecture governance tests (`tests/architecture_guards.rs`) and hardened CI checks.

### Changed & Improved
- **Workspace & Core Modularization**: Hoisted workspace dependencies, unified protocol config via `adshield-proto`, removed legacy `adshield-dns::http_proxy`, cached `$removeparam` regexes, eliminated `h3_mitm` unwraps, and routed runtime lifecycle through `ControlPlaneBackend`.
- **UI Design System SSOT & Motion Polish**: Established `src/ui/theme.rs` as the single source of truth across all screens, modularized `src/i18n/`, `src/state/`, `src/ui/settings/`, and `src/mobile_platform/`, separated root-level blocking modal scrims from floating toasts, refined hero shield medallion motion (respecting OS Reduce Motion), and polished Browser/Safari extension popup typography.

## [v0.0.2] - 2026-11-27

### Added
- **Embedded Non-Root Android Encrypted DNS VPN Service**: Packaged `AdShieldVpnService` directly into the Android APK (`nsh.json` `android.libraries` + `android.application`) with an in-process JNI bridge (`src/mobile_platform.rs`) sharing the live `DnsResolver`, rules, counters, and optional in-memory Activity log.
- **Privacy, Legal & App Store Compliance Hardening**:
  - Added Apple `PrivacyInfo.xcprivacy` privacy manifests for the main app, `PacketTunnelExtension`, and `SafariContentBlocker`, plus compliant extension `Info.plist` files and `ITSAppUsesNonExemptEncryption = false`.
  - Hardened iOS App Group storage with `isExcludedFromBackup = true` and `NSFileProtectionCompleteUntilFirstUserAuthentication`, disabled in-RAM query logging inside headless mobile tunnel extensions, added `vpn.clearData` / `ACTION_CLEAR_DATA` local wipe paths, disabled Android Auto Backup (`android:allowBackup="false"`), and switched Android foreground notifications to `VISIBILITY_SECRET` without lock-screen controls.
  - Switched to a pure **BYOL (Bring Your Own List)** architecture with **zero built-in blocklist rules** bundled in the binary: elevated the HTTPS URL source form with optional auto-derived names and automatic sync-on-add, retained local file imports (`local://<filename>`) and custom rules, and added `NOTICE` and `THIRD_PARTY_LICENSES.md` attribution files (plus an in-app Open-Source Notices modal).
  - Kept Smart GitHub mirror acceleration (`Smart` / `jsDelivr` / `GHProxy` / `Custom` / `Direct`, including `ghfast.top`, `gh-proxy.com`, and `ghproxy.net`) for public GitHub filter URLs while strictly enforcing `https://`-only custom mirrors, host-only redacted logs, and Direct-HTTPS bypass for URLs with `?` query params, `@` userinfo, or `gist.github*`.
  - Removed GitHub auto-updater configuration from mobile/App Store manifests and excluded iOS external binary links from release manifests.
- **Windows Native Installer**: Release workflow now ships `AdShield-<version>-windows-x86_64-setup.exe` alongside the portable `.zip` archive.

### Changed & Improved
- **Android APK Size Optimization**: Split Android releases into dedicated per-ABI APKs (`arm64-v8a` and `armeabi-v7a`) compiled with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, and symbol stripping.
- **Refined Feedback & Mobile Motion**: Replaced the top-right notification bell with a streamlined top-center floating Toast system (in-place Undo morphing, safe-area positioning, AlertDialog confirmations for destructive actions) and added directional tab transitions, accordion layout animations, and spring physics that respect OS Reduce Motion.
- **Faster Cross-Platform CI & Release Packaging**: Decoupled desktop host dependencies behind the optional `desktop-bin` feature, unified `CARGO_TARGET_DIR` for Rust cache hits across NSH build phases, and added CI verification for building `adshield-vpn.jar`.

## [v0.0.1] - 2026-11-27

### Highlights
- **Zero-Certificate Desktop Protection**: Local HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy (`:17890`) with fail-closed local HTTP upstream proxy chaining + Local UDP DNS proxy (`:5353`).
- **Multi-Syntax Filter Engine & CNAME Uncloaking**: Standard DNS blocklists, `/etc/hosts`, wildcards, Regex & domain ruleset syntax compiled into a compact reversed-label trie with CNAME chain uncloaking and 4-tier Safari Content Blocker export.
- **Encrypted DNS Upstreams**: Pure-Rust `rustls` DoH (RFC 8484) and DoT (RFC 7858) resolution with dual-stack bootstrap IPs.
- **BYOL HTTPS Subscription Sync & GitHub Acceleration**: User-managed `https://` filter list synchronization with Smart GitHub mirror failover (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, `jsDelivr`, custom HTTPS mirror, and direct fallback) and strict Direct-HTTPS handling for private URLs.
- **5-Language Native UI**: English, 简体中文, 繁體中文, 日本語, 한국어.
