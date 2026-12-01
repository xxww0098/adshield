# Changelog

All notable changes to **AdShield** are documented in this file.

## [v0.0.8] - 2026-12-01

### Changed

- The Protection dashboard now shows recent queries alongside the filtering overview on wide screens. Its animations follow the Reduce Motion setting.
- The Filters tab groups subscriptions and custom rules. Android users can browse recommended lists on demand, page through large collections, and pick installed apps to bypass. The manual DNS rules, Safari JSON, and iOS DNS profile export controls have been removed. Safari content blocker rules still sync automatically on iOS.
- Large DNS lists use a more compact domain index that preserves rule priority and source order for equally ranked rules.
- On iOS and Android, **Use with my VPN** serves rule updates to a local Mihomo client and lets users preview the setup script and YAML. The Rule Inspector reflects filtering in this mode while the local VPN tunnel is paused.
- On macOS, the network extension now applies valid proxy rules when another VPN manages DNS.

### Android upgrade

- Both Android APKs now use the same persistent release signing key. If you installed v0.0.6 or earlier, save your custom rules and subscription URLs before uninstalling the old app and installing v0.0.8. Future releases signed with this key can update in place.

## [v0.0.7] - 2026-12-01

### Added
- **Mobile VPN Coexistence ("Use with my VPN")**:
  - Added a device-local Mihomo rule subscription server (`src/rule_feed.rs`, `crates/adshield-filter/src/mihomo.rs`, `src/state/compatibility.rs`) under **Protection -> Use with my VPN** so iPhone, iPad, and Android users can keep FlClash, Clash Mi, or other Mihomo-based VPN clients active while applying AdShield's domain blocking and allowlist rules locally.
  - Added one-time per-device setup artifacts for Android FlClash (copyable extension script), iOS/iPadOS Clash Mi (shareable `adshield.js` JavaScript override), and generic Mihomo clients (mergeable YAML with sub-rules), with automatic rule updates, ETag caching, delivery confirmation, pause/resume without toggling the system VPN, and an iOS background delivery window (`rules.deliveryWindow` in `AdShieldHostBridge.swift`).

### Fixed
- **Persistent Android APK Release Signing**:
  - Both Android APKs (`arm64-v8a` and `armeabi-v7a`) now use the same persistent release signing key for in-place updates. If you installed v0.0.6 or earlier, save your custom rules and subscription URLs before uninstalling once to switch to the new signature.
- **macOS Tier 1 NetworkExtension Rules Alongside VPNs**:
  - Updated `compute_ne_rules` (`crates/adshield-proxy/src/ne_rules.rs`), `FlowGate` (`crates/adshield-netext-ffi/src/flow_gate.rs`), and `AdShieldTransparentProxyProvider.swift` to avoid invalid explicit port-53 and literal-zero wildcard `NENetworkRule` entries, enforce port-53 exclusions in the flow gate, pause cleanly without claiming flows, and read live system DNS, LAN subnets, and VPN proxy endpoints together in the extension.

## [v0.0.6] - 2026-12-01

### Added
- **VPN Coexistence & DNS Rules Export**:
  - Added AdGuard-compatible **Filters -> Export -> DNS Rules** export (`crates/adshield-filter/src/export.rs`) with fidelity warnings and large-ruleset file sharing so mobile and desktop users can keep an existing VPN active while applying AdShield rules.
- **iOS Extensions Packaging & Native Host Bridge**:
  - Added `scripts/ios-extensions.py` and `build.rs` Swift compilation/embedding for `PacketTunnelExtension.appex` and `SafariContentBlocker.appex`, wired serialized `TunnelCommands` and live `NEVPNStatusDidChange` status reporting in `AdShieldHostBridge.swift`, and promoted `package-ios` to a required release gate.
- **Enforceable Architecture & Native CI Gates**:
  - Derived workspace dependency and product-isolation guards in `tests/architecture_guards.rs` directly from Cargo metadata across 7 mobile and WebAssembly targets, enforced `cargo fmt --check` and `-D rustdoc::broken_intra_doc_links` in CI, and added native fixture tests for macOS proxy preference transactions, iOS VPN command ordering, and Android VPN lifecycle races.

### Fixed & Improved
- **macOS System Proxy Atomicity, Upstream Chaining & Restore Safety**:
  - Migrated macOS system proxy management to transactional `SystemConfiguration` (`SCPreferences` / `SCDynamicStore`) APIs (`ProxyPreferences.m`, `src/system_proxy/macos.rs`) so dynamic/scoped VPN proxies are preserved, live upstream proxy port/protocol changes and disconnects update forwarding and UI status (including while backgrounded), failed restores keep the local proxy online with an in-app **Retry** action, and crash/partial-restore recovery never overwrites VPN-owned fields.
- **Android VPN Lifecycle & Tunnel Exit Hardening**:
  - Added session-generation tracking to `AdShieldVpnService` (Java and Kotlin) TUN packet loops so unexpected TUN EOF/`IOException` exits tear down cleanly and report disconnected state, stale readers are ignored after bypass rebuilds, and stop/revoke/destroy races during `establish()` close descriptors cleanly.
- **Rule Persistence, Snapshot Publication & macOS Snapshot Handoff**:
  - Consolidated rule compilation and installation into `src/state/rules.rs`, published committed rule edits with interrupted preference-save recovery, serialized `adshield-flm` snapshot generations with failed-staging rollback, and required verified stable-file delivery for macOS Network Extension snapshot reloads.
- **DNS Engine, Control Plane & Test Reliability**:
  - Made `LocalDnsSlot` own cancellable DNS listener starts, aligned DNS response and ECH cache eviction ordering, unified blocked/rewritten DNS wire encoding and filter verdict attribution, unified native and `abp:` subscription link validation/consent, and isolated test storage and log I/O until host mount.

## [v0.0.5] - 2026-11-29

### Added
- **Desktop in-app updater**:
  - Enabled the NSH updater by default on macOS, Windows, and Linux only. Workspace dependencies stay free of the updater feature, so iOS, Android, and Web builds do not include it.
  - Restored `nsh.json` `"updater": { "github": "xxww0098/adshield" }` so desktop packages embed `nsh-updater.json`, and the release workflow writes a `latest.json` manifest with platform archives and SHA-256 checksums.
  - Web, Android, and iOS packaging strip the `updater` field before `nsh package`, so those bundles stay free of desktop auto-update metadata.
  - Restored **Check for updates** in desktop Settings, the application menu, and the system tray. Packaged desktop builds check silently on launch and fall back to the GitHub `latest.json` / Releases API when `nsh-updater.json` is absent.

## [v0.0.4] - 2026-11-29

### Fixed
- **macOS Tier 1 System Extension & Packaging**:
  - Added `main.swift` entry point (`NEProvider.startSystemExtensionMode()` + `dispatchMain()`), linked `-lbsm`, set `-module-name AdShieldNetworkExtension`, substituted `$(PRODUCT_MODULE_NAME)` / `$(TeamIdentifierPrefix)` in plists, added main-app `AdShield.entitlements`, added `--arch` (`arm64`/`x86_64`/`universal`) + `CARGO_TARGET_DIR` support and inside-out ad-hoc re-signing for unsigned bundles in `scripts/package-macos-full.sh`.
  - Fixed transparent direct TLS 1-byte `PrefixedStream` bypass and 512 B sniff truncation via bounded full ClientHello peeking (`read_tls_client_hello_head`), and carved Gate 0 (`0.0.0.0/32`, `::/128`) and Group B DNS/proxy IPs out of Group C NE excluded ranges.
  - Split `ActiveTcpFlow` read/write halves to eliminate deadlocks, exported full 20-function TCP/UDP/H3/CA C-ABI, hot-reloaded snapshot rules and live encrypted DNS upstreams into `NetExtEngine`, supported zone-scoped IPv6 and domain endpoints, fixed IPv6 H3 upstream bind (`[::]:0`), completed Swift bidirectional TCP/RFC 7766 TCP DNS/UDP/QUIC/H3 relay with race-free `stopProxy` teardown and writable `.userDomainMask` sandbox container, wired `adshield-macos-helper` Unix IPC server, and tightened `is_tier1_eligible()` P0 safety gating so signed bundles never silently drop Tier 3 proxy when SysExt is inactive.
- **Desktop Proxy Encrypted DNS, Streaming & Practical Reliability**:
  - Routed desktop direct outbound dials through `DnsResolver::resolve_host_ips` (A/AAAA wire extraction, rule blocking, cache, CNAME uncloaking, `$dnsrewrite`, and SSRF guards) instead of OS `lookup_host` while keeping chained upstream proxies domain pass-through.
  - Merged and cleanly restored macOS `networksetup` proxy bypass lists (fixing private/LAN `502`), evicted dead HTTP Keep-Alive upstream connections, streamed binary / `>16 MiB` responses without truncation or `Content-Length` corruption, logged actual HTTP methods in HAR entries, persisted desktop Layer 2 Root CA (`0600`) with live `/cert.cer` sync, and preferred `127.0.0.1:5353` (with ephemeral fallback) for the local DNS listener.
- **Anti-DPI & Encrypted DNS Protocols**:
  - Rewrote `AntiDpiWriter` as a bounded multi-write buffering state machine supporting fragmented and post-quantum (`>1.6 KiB`) TLS ClientHello records, fixed `poll_flush` state handling, and evaluated `$stealth` exemptions pre-handshake.
  - Fixed hostname-only `sdns://` stamps (no longer forced onto `1.1.1.1`), preserved non-default stamp ports, enforced 32-byte `TBSCertificate` SHA-256 certificate pinning, and added bounded QUIC connection pooling for DoQ.
  - Enabled `doh-h2`, `doq`, and `dnscrypt` on desktop builds and lightweight ring-only `dnscrypt` on mobile/`adshield-ffi`, propagated `custom_sdns_stamp` across iOS/Android tunnels (including Android `ACTION_START` sync), and aligned docs/UI labels with real capabilities.
- **UI Safe-Area, E2E Suite & CI/Release Coverage**:
  - Fixed Android toast safe-area overlap in `src/ui/feedback.rs`, updated `App.test.tsx` to 100% green (`67/67`), added `nsh test` and macOS arm64 SysExt link verification to `.github/workflows/ci.yml`, and wired `scripts/package-macos-full.sh` into `.github/workflows/release.yml`.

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
