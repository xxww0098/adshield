# Changelog

All notable changes to **AdShield** are documented in this file.

## [v0.0.2] - 2026-11-27

### Added
- **Embedded Non-Root Android DNS VPN Service**: Packaged `AdShieldVpnService` directly into the Android APK (`nsh.json` `android.libraries` + `android.application`) with an in-process JNI bridge (`src/mobile_platform.rs`) sharing the live `DnsResolver`, rules, counters, and Activity query log.
- **Mobile Silent Background Keep-Alive & Lock-Screen Live Status ("负屏显示")**: Added persistent silent notification-shade / lock-screen protection status, Android Private DNS detection, battery-optimization whitelist prompts, OEM keep-alive guidance, and iOS VPN On-Demand + passive notification sync (`AdShieldHostBridge.swift` & `PacketTunnelProvider.swift`).
- **Mainland China DNS & Video Ad Shield Enhancements**: Fresh `zh-CN` installs now default to **AliDNS DoH**, added **DNSPod DoH (`doh.pub`)** as a built-in encrypted upstream preset, and expanded Hongguo / Pangle / ByteDance HTTPDNS ad-blocking rules without affecting video playback.
- **Windows Native Installer**: Release workflow now ships `AdShield-<version>-windows-x86_64-setup.exe` alongside the portable `.zip` archive.

### Changed & Improved
- **Android APK Size Optimization**: Split Android releases into dedicated per-ABI APKs (`arm64-v8a` and `armeabi-v7a`) compiled with `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, and symbol stripping.
- **Refined Feedback & Mobile Motion**: Replaced the top-right notification bell with a streamlined top-center floating Toast system (in-place Undo morphing, safe-area positioning, AlertDialog confirmations for destructive actions) and added directional tab transitions, accordion layout animations, and spring physics that respect OS Reduce Motion.
- **Faster Cross-Platform CI & Release Packaging**: Decoupled desktop host dependencies behind the optional `desktop-bin` feature, unified `CARGO_TARGET_DIR` for Rust cache hits across NSH build phases, and added CI verification for building `adshield-vpn.jar`.

## [v0.0.1] - 2026-11-27

### Highlights
- **Zero-Certificate Desktop Protection**: Local HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy (`:17890`) with automatic Clash/FlClash/Surge upstream chaining + Local UDP DNS proxy (`:5353`).
- **Multi-Syntax Filter Engine & CNAME Uncloaking**: AdGuard DNS, uBlock Origin, Hosts, OISD, Regex & Shadowrocket syntax compiled into a compact reversed-label trie.
- **Video & Short-Drama Ad Shield**: Offline-ready starter rules audited across 11 video platforms (YouTube, TikTok, Twitch, Bilibili, Douyin, Hongguo, Kuaishou, Tencent Video, iQIYI, Youku, MangoTV).
- **Smart GitHub Subscription Acceleration**: Multi-CDN (`jsDelivr`) and reverse-proxy mirror failover with `SmartChannelRanker`.
- **Built-in GitHub Releases Auto-Update**: Packaged apps automatically check `releases/latest/download/latest.json` with SHA-256 verification and one-click Install & Relaunch on desktop.
- **5-Language Native UI**: English, 简体中文, 繁體中文, 日本語, 한국어.
