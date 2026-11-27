<div align="center">
  <img src="assets/icon-macos.png" width="120" height="120" alt="AdShield Icon" />

  <h1>AdShield</h1>

  <p>
    <strong>Native, On-Device Ad &amp; Tracker Blocker for Every Screen</strong><br />
    Zero JS VM · Zero Root CA · Pure Rust + <a href="https://nsh.dev">Native Shell (NSH)</a>
  </p>

  <p>
    <a href="https://github.com/xxww0098/adshield/releases/latest"><img src="https://img.shields.io/github/v/release/xxww0098/adshield?label=Release&color=0A7AFF" alt="Latest Release" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-2024_Edition-DEA584?logo=rust&logoColor=white" alt="Rust Edition 2024" />
    <a href="https://nsh.dev"><img src="https://img.shields.io/badge/UI-Native_Shell_(NSH)_0.7-0A7AFF" alt="Native Shell 0.7" /></a>
    <img src="https://img.shields.io/badge/Platforms-iOS_%7C_Android_%7C_macOS_%7C_Windows_%7C_Linux_%7C_Web-10B981" alt="All Platforms" />
    <img src="https://img.shields.io/badge/Privacy-100%25_On--Device-059669" alt="100% On-Device" />
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
  </p>

  <p>
    <a href="#highlights">Highlights</a> ·
    <a href="#platform-matrix">Platforms</a> ·
    <a href="#how-it-works">How It Works</a> ·
    <a href="#built-in-presets--upstreams">Presets</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#building--packaging">Packaging</a> ·
    <a href="#contributing">Contributing</a>
  </p>
</div>

---

**AdShield** is an open-source, all-platform ad, tracker, and telemetry blocker written in **100% safe-first Rust** on top of **[Native Shell (NSH)](https://nsh.dev)**. It unifies a mobile-memory-disciplined DNS/HTTP filter engine, encrypted DNS-over-HTTPS / DNS-over-TLS resolvers, a zero-certificate desktop filtering proxy, and OS-native system integrations inside a single shared codebase—rendering directly to native platform widgets with **zero JavaScript VM, zero Electron/WebView bloat, and zero cloud telemetry**.

> Inspired by the best ideas from **AdGuard Home**, **uBlock Origin**, **Pi-hole**, **blocky**, **AdAway**, **RethinkDNS**, **Lockdown**, and **Shadowrocket**, paired with a **FlClash-inspired Material You + Apple-refined adaptive interface**.

---

## Highlights

- **True Native UI Across 8 Targets (Zero JS VM)** — Built with `nsh-core` and `nsh-base`, compiling a single Rust UI tree to **iOS (UIKit)**, **Android (Native Views)**, **macOS (AppKit)**, **Windows (Win32)**, **Linux (GTK)**, **Web (WebAssembly)**, **GPUI**, and **Terminal (TUI)**.
- **Zero-Certificate Desktop Protection & Proxy Chaining** — Runs a local mixed **HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy** (`127.0.0.1:17890`) alongside a **Local UDP DNS Proxy** (`127.0.0.1:5353`):
  - Blocks ad/tracker hostnames and plain-HTTP URL paths **without TLS MITM or installing root CA certificates**.
  - On macOS, automatically snapshots active `networksetup` services, seamlessly **chains allowed traffic through existing proxies** (such as Clash / FlClash / Surge on `127.0.0.1:7890` with automatic direct-TCP fallback), and restores exact prior OS proxy settings on pause, quit, or crash recovery.
- **Memory-Disciplined Mobile Firewalls** — Engineered for mobile OS constraints:
  - **iOS**: `NEPacketTunnelProvider` local DNS firewall with slim rule compilation (`< 15 MiB` extension RAM ceiling), WebKit-safe 4-tier **Safari Content Blocker** (`SFContentBlockerManager`), and VPN-slot-free `.mobileconfig` encrypted DNS profiles.
  - **Android**: Non-root `android.net.VpnService` dual-stack IPv4/IPv6 TUN (`10.111.222.1/24`, `fd66::1/126`) with per-app split-tunnel bypass (`addDisallowedApplication`) over a panic-safe JNI 0.22 bridge.
- **Multi-Syntax Filter Engine & CNAME Uncloaking** — Compiles **AdGuard DNS**, **uBlock Origin**, **`/etc/hosts`**, **OISD wildcards**, **Regex**, and **Shadowrocket** rules into a compact reversed-label domain trie. Supports `$important`, `$badfilter`, `$denyallow`, `$dnstype`, cosmetic CSS (`##`), and full **CNAME chain uncloaking** to catch first-party tracker aliases.
- **Video & Short-Drama Ad Shield (11-Platform Verified)** — Ships offline-ready starter rules verified by an automated 11-platform audit suite (**YouTube**, **TikTok**, **Twitch**, **Bilibili**, **Douyin/Xigua**, **Hongguo Short Drama**, **Kuaishou**, **Tencent Video**, **iQIYI**, **Youku**, **MangoTV**) testing both ad SDK interception and zero-false-positive playback safety.
- **Smart GitHub Subscription Acceleration & Auto-Updates** — Built-in `SmartChannelRanker` automatically routes GitHub-hosted filter lists across multi-CDN edges (`jsDelivr` Fastly / Gcore / Cloudflare) and reverse proxies (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, or custom `{url}` mirrors) with health scoring and transparent direct fallback—while never routing private `?token=` URLs through public mirrors. Ships built-in **GitHub Releases auto-updating** (`releases/latest/download/latest.json`) with SHA-256 verification and one-click Install & Relaunch on desktop.
- **Adaptive Design & Compile-Time 5-Locale i18n** — Automatically transitions at `760pt` between a desktop sidebar + 2-column Bento dashboard and a mobile floating capsule dock. Ships Light & Dark themes with 5 Material You accent seeds (`Adaptive`, `Blue`, `Amber`, `Emerald`, `Violet`), Reduce-Motion-aware spring physics, and strongly typed localization (`System`, **English**, **简体中文**, **繁體中文**, **日本語**, **한국어**).

---

## Platform Matrix

| Platform | Native Renderer | System Interception & OS Integration |
| :--- | :--- | :--- |
| **iOS & iPadOS** | Native UIKit | `NEPacketTunnelProvider` DNS firewall (15 MiB budget) · Safari Content Blocker JSON (`SFContentBlockerManager`) · `.mobileconfig` DoH/DoT profile · Shadowrocket export · Share Sheet · `adshield://` deep links |
| **Android** | Native Android Views | Non-root `VpnService` IPv4/IPv6 local TUN · Per-app split-tunnel bypass · Panic-safe JNI 0.22 Rust bridge · Share Sheet & local rule import |
| **macOS** | Native AppKit | Crash-safe OS System Proxy (`127.0.0.1:17890`) with Clash/Surge upstream chaining · Local UDP DNS (`127.0.0.1:5353`) · Menu Bar Tray & App Menu · Global Hotkey (`⌘⇧A`) · Launch at Login (`SMAppService`) · Unified Logging (`os_log`) |
| **Windows** | Native Win32 | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`) · Local UDP DNS (`127.0.0.1:5353`) · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · Launch at Login · Native File Dialogs |
| **Linux** | Native GTK (`AppImage` / `Flatpak`) | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`) · Local UDP DNS (`127.0.0.1:5353`) · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · XDG Autostart · `resolvectl` DNS helper |
| **Web (WASM)** | `wasm32-unknown-unknown` | In-browser Rust filter trie compiler · Live Rule Inspector · Remote subscription sync · Safari JSON / `.mobileconfig` / Shadowrocket rule exporters |
| **GPUI & TUI** | NSH GPUI / Terminal | Runs the exact same Rust application state and layout on NSH's GPU-accelerated desktop host and terminal TUI runner |

---

## How It Works

```mermaid
flowchart LR
    subgraph Clients["Device & App Traffic"]
        Mobile["iOS PacketTunnel / Android VpnService (IPv4 & IPv6 TUN)"]
        DesktopProxy["Desktop HTTP · HTTPS CONNECT · SOCKS5 (:17890)"]
        DesktopDns["Desktop Local UDP DNS (:5353)"]
        Safari["iOS / macOS Safari WebKit"]
    end

    subgraph Core["AdShield Rust Core (On-Device)"]
        Engine["adshield-filter\nReversed-Label Trie · Regex · Path & Cosmetic Rules"]
        Resolver["adshield-dns\nRFC 1035 Codec · TTL Cache · CNAME Uncloaking"]
        Logs["Live Query Log & Telemetry Store"]
    end

    subgraph Upstreams["Encrypted & Chained Upstreams"]
        DoH["DoH / DoT / UDP Resolvers\n(Cloudflare · AdGuard · AliDNS · Quad9)"]
        Chain["Chained Local Proxy\n(e.g. FlClash / Surge :7890 -> Direct Fallback)"]
    end

    Mobile --> Resolver
    DesktopDns --> Resolver
    DesktopProxy --> Engine
    Resolver <--> Engine
    Safari -. "4-Tier Content Blocker JSON" .-> Engine
    Resolver -- "Allowed Miss" --> DoH
    DoH -- "Inspect CNAME Chain" --> Engine
    DesktopProxy -- "Allowed Stream" --> Chain
    Resolver --> Logs
    DesktopProxy --> Logs
```

1. **Pre-Flight Rule Evaluation**: Incoming TUN DNS packets, local UDP `:5353` queries, and `:17890` proxy hostnames/paths are matched in microseconds against `adshield-filter`'s reversed-label domain trie. Blocked queries never leave the device (`0.0.0.0` / `::`, `NXDOMAIN`, `REFUSED`, or proxy `403` / SOCKS5 `0x02`).
2. **Encrypted Resolution & CNAME Uncloaking**: Allowed DNS cache misses are forwarded over pure-Rust `rustls` **DoH (RFC 8484)** or **DoT (RFC 7858)** with dual-stack IPv4/IPv6 bootstrap IPs. Upstream responses have their entire `CNAME` chain re-evaluated against the filter trie so first-party tracking aliases (e.g., `metrics.shop.com -> *.eulerian.net`) are uncloaked and blocked before reaching the caller.
3. **WebKit-Safe Rule Compilation**: For Safari and third-party iOS tools, AdShield compiles active subscriptions and user overrides into strictly ordered 4-tier WebKit Content Blocker JSON (normal blocks -> allowlists & `$denyallow` -> `$important` blocks -> `$important` allowlists), `.mobileconfig` DNS profiles, or Shadowrocket `[Rule]` configs—never silently truncating allowlists even under tight rule caps.

---

## Built-in Presets & Upstreams

Protection works **immediately on first launch with zero network access**: every default preset ships curated offline starter rules and merges remote updates cleanly while preserving foundational video/CNAME safety rules.

<details>
<summary><strong>8 Built-in Open-Source Filter Subscriptions</strong> (click to expand)</summary>

| Preset ID | Name | Category | Default | Highlights |
| :--- | :--- | :--- | :---: | :--- |
| `adguard-dns` | **AdGuard DNS Filter** | Ads | On | EasyList + EasyPrivacy + mobile ad networks |
| `video-ads-shield` | **Video & Short-Drama Ad Shield** | Video | On | Curated video/short-drama ad SDKs + AWAvenue rules with playback-safety allowlists |
| `anti-ad-cn` | **Anti-AD (CN Mobile SDKs)** | Regional | On | App splash ads, Pangle/CSJ, Tencent GDT, Baidu MobAds & telemetry |
| `oisd-small` | **OISD Small (Mobile Safe)** | Trackers | On | Low false-positive wildcard list tuned for iOS 15 MiB tunnel memory |
| `stevenblack-hosts` | **StevenBlack Unified Hosts** | Ads | On | Classic Pi-hole / AdAway hosts blocklist |
| `cname-trackers` | **AdGuard CNAME Trackers** | Trackers | On | First-party CNAME cloaking database (Eulerian, Adobe, Pardot, Criteo) |
| `malware-shield` | **HaGeZi Threat Intelligence** | Malware | Off | Phishing, malware distribution, and cryptojacking domains |
| `social-trackers` | **Peter Lowe & Social Trackers** | Social | Off | Cross-site social widgets, pixels, and tracking beacons |

</details>

<details>
<summary><strong>6 Built-in Encrypted &amp; Fallback DNS Upstreams</strong> (click to expand)</summary>

| Preset ID | Provider | Protocol | Endpoint | Dual-Stack Bootstrap |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare-doh` | **Cloudflare DoH** | DNS-over-HTTPS | `https://cloudflare-dns.com/dns-query` | `1.1.1.1` / `2606:4700:4700::1111` |
| `adguard-doh` | **AdGuard DNS DoH** | DNS-over-HTTPS | `https://dns.adguard-dns.com/dns-query` | `94.140.14.14` / `2a10:50c0::ad1:ff` |
| `alidns-doh` | **AliDNS DoH (CN)** | DNS-over-HTTPS | `https://dns.alidns.com/dns-query` | `223.5.5.5` / `2400:3200::1` |
| `quad9-doh` | **Quad9 Security DoH** | DNS-over-HTTPS | `https://dns.quad9.net/dns-query` | `9.9.9.9` / `2620:fe::fe` |
| `cloudflare-dot` | **Cloudflare DoT** | DNS-over-TLS | `tls://cloudflare-dns.com:853` | `1.1.1.1` / `2606:4700:4700::1111` |
| `cloudflare-udp` | **Cloudflare UDP** | UDP/53 Fallback | `1.1.1.1:53` | `1.1.1.1` / `2606:4700:4700::1111` |

</details>

---

## Architecture

```text
adshield/
├── Cargo.toml                        # Workspace manifest & root NSH app (`adshield`, Rust 2024)
├── nsh.json                          # NSH app manifest (icons, capabilities, iOS App Groups, Android permissions)
├── dev.sh                            # Single-instance hot-reload dev runner (`./dev.sh` / `./dev.sh stop`)
├── App.test.tsx                      # Headless NSH E2E test suite across iOS, Android, Desktop & Web viewports
├── assets/                           # Multi-platform vector SVG sources & 1024px icons (macOS, iOS, Android Adaptive, Tray)
├── src/
│   ├── lib.rs                        # Root NSH component (`App`), responsive shell & unit tests
│   ├── main.rs                       # Native desktop entrypoint (`1040×720` adaptive window)
│   ├── state.rs                      # Reactive `AppController`, storage persistence, sync, exporters & live proxies
│   ├── system_proxy.rs               # Crash-safe OS system proxy manager, upstream proxy chaining & headless test fake
│   ├── desktop_shell.rs              # System Tray, Native App Menu, Global Hotkey, Launch at Login & deep links
│   ├── i18n.rs                       # Compile-time-checked reactive i18n (`System`, `en`, `zh-Hans`, `zh-Hant`, `ja`, `ko`)
│   ├── logging.rs / os_log.c         # `tracing` pipeline: daily rolling files + macOS Unified Logging (`os_log`)
│   └── ui/                           # Adaptive FlClash-inspired native UI:
│       ├── theme.rs / icons.rs       # Light/Dark palettes, 5 Material You accent seeds & custom vector glyphs
│       ├── motion.rs / feedback.rs   # Spring physics (`reduce_motion` aware), floating Toasts & Notification Bell inbox
│       ├── nav.rs                    # Wide vertical sidebar (>= 760pt) + compact floating capsule dock (< 760pt)
│       ├── protection.rs             # Shield hero, live wave telemetry deck, Block Mode & Rule Diagnostics
│       ├── filters.rs                # Preset subscriptions, GitHub mirror config, Custom Rules & Rule Exporters
│       ├── activity.rs               # Live DNS/Proxy query stream with one-tap Allow / Block overrides
│       └── settings.rs               # Language, Appearance, System Proxy/DNS controls, Upstreams & Memory budget bar
├── crates/
│   ├── adshield-filter/              # Zero-IO multi-syntax filter engine (`trie`, `rule`, `engine`, `presets`,
│   │                                 # `mirror` GitHub CDN failover, `export`, `video_audit` 11-platform suite)
│   ├── adshield-dns/                 # RFC 1035 wire codec, IPv4/IPv6 TUN packet builder, DoH/DoT/UDP upstreams,
│   │                                 # TTL cache, bounded `log_store`, `LocalDnsServer` & `HttpFilterProxy`
│   └── adshield-ffi/                 # Panic-safe C-ABI (`include/adshield_ffi.h`) & Android JNI 0.22 bridge
├── platform/
│   ├── ios/                          # Swift `NEPacketTunnelProvider`, Safari Content Blocker & NSH Host Bridge
│   └── android/                      # Kotlin `AdShieldVpnService` (local TUN + per-app bypass) & JNI wrapper
└── scripts/
    ├── build-all.sh                  # Unified build & packaging script across all 11 targets
    ├── build-mobile.sh               # Convenience wrapper forwarding to `build-all.sh`
    └── generate-icons.py             # Deterministic vector & supersampled PNG icon generator
```

---

## Quick Start

### Prerequisites

- **Rust Toolchain**: `1.85+` (Rust **2024 Edition**) via [rustup.rs](https://rustup.rs)
- **NSH CLI (`0.7+`)**: Install from [nsh.dev](https://nsh.dev) for hot-reload dev mode, multi-platform E2E tests, and OS bundle packaging (note: standard `cargo test` and `cargo run` also work out of the box on desktop!)

### Run Locally in Development

```sh
# Clone the repository
git clone https://github.com/xxww0098/adshield.git
cd adshield

# Option A: Hot-reload NSH dev mode (auto-replaces any previous dev instance)
./dev.sh
# Stop background dev instance at any time:
./dev.sh stop

# Option B: Launch directly via NSH CLI or Cargo
nsh run
# or
cargo run --features desktop-bin
```

### Run Verification & Test Suites

```sh
# 1. Run all Rust unit, DNS wire, IPv4/IPv6 TUN, HTTP/SOCKS5 proxy, 11-platform video audit & FFI tests
cargo test --workspace --all-features

# 2. Verify WebAssembly (`wasm32-unknown-unknown`) browser compatibility
cargo check --target wasm32-unknown-unknown -p adshield --lib

# 3. Lint the entire workspace with Clippy warnings treated as errors
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 4. Type-check Rust + TypeScript E2E harness and run headless multi-platform UI tests
nsh check
nsh test
```

---

## Building & Packaging

Use [`scripts/build-all.sh`](./scripts/build-all.sh) to build and package native bundles for any target:

```sh
# Desktop Bundles
./scripts/build-all.sh macos           # macOS AppKit (.app)
./scripts/build-all.sh windows         # Windows Win32 executable / installer
./scripts/build-all.sh linux           # Linux GTK binary / package
./scripts/build-all.sh linux-appimage  # Linux AppImage
./scripts/build-all.sh linux-flatpak   # Linux Flatpak

# Web (WebAssembly)
./scripts/build-all.sh web             # Static WASM browser bundle

# Mobile Apps
./scripts/build-all.sh ios-sim         # iOS Simulator app + Rust FFI staticlib (macOS + Xcode)
./scripts/build-all.sh ios             # iOS XCFramework + signed .ipa (Apple Developer signing)
./scripts/build-all.sh android         # Android JNI (.so) + APK (Android SDK/NDK + cargo-ndk)

# Alternative NSH Hosts
./scripts/build-all.sh gpui            # GPU-accelerated GPUI desktop host
./scripts/build-all.sh tui             # Terminal TUI host
```

### Platform Deployment Notes

- **macOS / Windows / Linux**: AdShield starts its zero-certificate local filtering proxy (`127.0.0.1:17890`) and local UDP DNS proxy (`127.0.0.1:5353`). On macOS, enabling **System Proxy** configures active network services automatically and chains any pre-existing Clash/Surge proxy; on Windows and Linux, copyable one-line DNS/proxy setup commands are available in **Settings**.
- **iOS (`NEPacketTunnelProvider` vs. VPN-Free Mode)**: Building the full Packet Tunnel Extension for physical iOS devices requires an Apple Developer account with the `Network Extensions` (`packet-tunnel-provider`) entitlement. If you prefer **not** to use a VPN slot (or want to run AdShield alongside another VPN), export an **iOS Encrypted DNS Profile (`.mobileconfig`)** + **Safari JSON** directly from the **Filters -> Export** tab.
- **Android**: Uses standard non-root `android.net.VpnService`; Android prompts once on first activation to authorize the local loopback VPN tunnel.
- **Diagnostics & Logs**: Native builds write 7-day rolling logs (`adshield.log.YYYY-MM-DD`, overrideable via `ADSHIELD_LOG_DIR` and `RUST_LOG`) and forward structured events to macOS `Console.app` under subsystem `com.adshield.app`.

---

## Keyboard Shortcuts & Deep Links

| Action | Desktop Shortcut | Deep Link (`adshield://`) |
| :--- | :--- | :--- |
| Toggle Protection | `Cmd/Ctrl + Shift + P` (in-app) · `Cmd/Ctrl + Shift + A` (global) | `adshield://toggle` (`pause` / `resume`) |
| Refresh Filter Lists | `Cmd/Ctrl + R` | — |
| Switch Views | `Cmd/Ctrl + 1..4` (Protection · Filters · Activity · Settings) | `adshield://filters` · `activity` · `settings` |
| Inspect Domain Verdict | — | `adshield://check?domain=ads.google.com` |
| Subscribe to Filter List | — | `adshield://add-list?name=MyList&url=https://...` |

---

## Security & Privacy Guarantees

- **Zero Telemetry, Zero Cloud Accounts**: Every DNS packet, HTTP/SOCKS5 proxy connection, custom rule, and activity log stays strictly in local device memory/storage.
- **No TLS MITM or Root Certificates**: Desktop proxy filtering inspects only connection hostnames (`CONNECT` / SNI target / SOCKS5 domain) and unencrypted HTTP paths—never breaking TLS pinning or weakening system trust stores.
- **Hardened Wire & Subscription Parsers**:
  - Pure-Rust TLS (`rustls` + `webpki-roots`) with zero OpenSSL C surface.
  - RFC 1035 DNS parser defends against compression-pointer loops, `> 255`-octet label amplification, RDATA bounds overflow, and UDP transaction-ID spoofing.
  - Remote subscription loader rejects HTML captive portals, JSON error bodies, invalid WebKit CSS selectors, and oversized payloads (`> 16 MiB`) before touching the active engine.
  - C-ABI and JNI entrypoints catch Rust panics at the FFI boundary (`ADSHIELD_ERR_PANIC`) and support atomic directory reloads so malformed rules never disrupt an active mobile tunnel.

---

## Contributing

Contributions, bug reports, filter-compatibility test cases, and translations are welcome!

1. Fork the repository and create a feature branch (`git checkout -b feat/amazing-improvement`).
2. Keep code formatted and warning-free:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   ```
3. If modifying UI components or localization (`src/i18n.rs`), ensure all 5 locales compile cleanly and run `./dev.sh` or `nsh test` to verify both wide desktop (`>= 760pt`) and compact mobile (`< 760pt`) layouts.
4. Open a Pull Request with a clear summary of the motivation and verification steps.

---

## Acknowledgements

- **[Native Shell (NSH)](https://nsh.dev)** for the pure-Rust multi-platform native UI & system integration runtime.
- Open-source filter maintainers whose tireless community curation powers clean browsing: **AdGuard Team**, **EasyList / uBlock Origin**, **OISD**, **StevenBlack Hosts**, **Anti-AD**, **AWAvenue Ads Rule**, **HaGeZi**, and **Peter Lowe**.

---

## License

Licensed under the **[Apache License, Version 2.0](./LICENSE)**.
