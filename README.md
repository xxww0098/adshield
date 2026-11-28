<div align="center">
  <img src="assets/icon-macos.png" width="120" height="120" alt="AdShield Icon" />

  <h1>AdShield</h1>

  <p>
    <strong>Native, On-Device Encrypted DNS &amp; Privacy Firewall + Safari Content Blocker</strong><br />
    Zero JS VM · Zero Root CA · Pure Rust + <a href="https://nsh.dev">Native Shell (NSH)</a>
  </p>

  <p>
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
    <a href="#filter-sources--encrypted-upstreams">Filter Sources</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#building--packaging">Packaging</a> ·
    <a href="#contributing">Contributing</a>
  </p>
</div>

---

**AdShield** is an open-source, all-platform **encrypted DNS privacy firewall, tracker blocker, and Safari Content Blocker** written in **100% safe-first Rust** on top of **[Native Shell (NSH)](https://nsh.dev)**. It unifies a mobile-memory-disciplined DNS/HTTP filter engine, encrypted DNS-over-HTTPS / DNS-over-TLS resolvers, a zero-certificate desktop filtering proxy, and OS-native system integrations inside a single shared codebase—rendering directly to native platform widgets with **zero JavaScript VM, zero Electron/WebView bloat, and zero cloud telemetry**.

---

## Highlights

- **True Native UI Across 8 Targets (Zero JS VM)** — Built with `nsh-core` and `nsh-base`, compiling a single Rust UI tree to **iOS (UIKit)**, **Android (Native Views)**, **macOS (AppKit)**, **Windows (Win32)**, **Linux (GTK)**, **Web (WebAssembly)**, **GPUI**, and **Terminal (TUI)**.
- **Zero-Certificate Desktop Protection & Fail-Closed Proxy Chaining** — Runs a local mixed **HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy** (`127.0.0.1:17890`) alongside a **Local UDP DNS Proxy** (`127.0.0.1:5353`):
  - Filters tracker hostnames and plain-HTTP URL paths **without TLS MITM or installing root CA certificates**.
  - On macOS, automatically snapshots active `networksetup` services into an app-private (`0o600`) backup file, **chains allowed traffic through an existing local HTTP proxy with fail-closed behavior** (never silently bypassing to direct TCP if a configured upstream proxy is unavailable), and restores exact prior OS proxy settings on pause, quit, or crash recovery.
- **Memory-Disciplined Mobile Privacy Firewalls** — Engineered for mobile OS constraints and privacy compliance:
  - **iOS**: `NEPacketTunnelProvider` local encrypted DNS firewall with slim rule compilation (`< 15 MiB` extension RAM ceiling, in-memory query logging disabled in the headless tunnel), WebKit-safe 4-tier **Safari Content Blocker** (`SFContentBlockerManager`), and VPN-slot-free `.mobileconfig` encrypted DNS profiles.
  - **Android**: Non-root `android.net.VpnService` dual-stack IPv4/IPv6 TUN (`10.111.222.1/24`, `fd66::1/126`) with per-app split-tunnel bypass (`addDisallowedApplication`), `VISIBILITY_SECRET` private notifications, and a panic-safe JNI 0.22 bridge.
- **Multi-Syntax Filter Engine & CNAME Uncloaking** — Compiles standard DNS blocklists (`||domain^`, `@@` exceptions), **`/etc/hosts`**, **wildcards**, **Regex**, and **domain rulesets** (`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD`) into a compact reversed-label domain trie. Supports `$important`, `$badfilter`, `$denyallow`, `$dnstype`, cosmetic CSS (`##`), and full **CNAME chain uncloaking** to catch first-party tracker aliases.
- **Pure BYOL (Bring Your Own List) + Smart GitHub Mirror Acceleration** — Ships **zero bundled blocklists** inside the binary. Filtering rules are loaded exclusively from user-provided `https://` subscription URLs (automatically fetched and compiled when added), imported local rule files (`local://<filename>`), or custom rules. Public GitHub rule URLs benefit from automatic multi-channel acceleration (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, `jsDelivr`, user custom `https://` mirror, and direct fallback), while any URL containing query parameters (`?`), credentials (`@`), or `gist.github*` stays strictly **Direct HTTPS**.
- **Adaptive Design & Compile-Time 5-Locale i18n** — Automatically transitions at `760pt` between a desktop sidebar + 2-column Bento dashboard and a mobile floating capsule dock. Ships Light & Dark themes with 5 Material You accent seeds (`Adaptive`, `Blue`, `Amber`, `Emerald`, `Violet`), Reduce-Motion-aware spring physics, and strongly typed localization (`System`, **English**, **简体中文**, **繁體中文**, **日本語**, **한국어**).

---

## Platform Matrix

| Platform | Native Renderer | System Interception & OS Integration |
| :--- | :--- | :--- |
| **iOS & iPadOS** | Native UIKit | `NEPacketTunnelProvider` local encrypted DNS firewall (15 MiB budget) · Safari Content Blocker JSON (`SFContentBlockerManager`) · `.mobileconfig` DoH/DoT profile · Privacy Manifest (`PrivacyInfo.xcprivacy`) · Share Sheet · `adshield://` deep links |
| **Android** | Native Android Views | Non-root `VpnService` IPv4/IPv6 local DNS TUN · Per-app split-tunnel bypass · `VISIBILITY_SECRET` foreground notification · Panic-safe JNI 0.22 Rust bridge · Share Sheet & local rule import |
| **macOS** | Native AppKit | Crash-safe OS System Proxy (`127.0.0.1:17890`) with fail-closed local upstream proxy chaining · Local UDP DNS (`127.0.0.1:5353`) · Menu Bar Tray & App Menu · Global Hotkey (`⌘⇧A`) · Launch at Login (`SMAppService`) · Privacy-redacted Unified Logging (`os_log`) |
| **Windows** | Native Win32 | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`) · Local UDP DNS (`127.0.0.1:5353`) · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · Launch at Login · Native File Dialogs |
| **Linux** | Native GTK (`AppImage` / `Flatpak`) | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`) · Local UDP DNS (`127.0.0.1:5353`) · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · XDG Autostart · `resolvectl` DNS helper |
| **Web (WASM)** | `wasm32-unknown-unknown` | In-browser Rust filter trie compiler · Live Rule Inspector · Remote HTTPS subscription sync · Safari JSON / `.mobileconfig` rule exporters |
| **GPUI & TUI** | NSH GPUI / Terminal | Runs the exact same Rust application state and layout on NSH's GPU-accelerated desktop host and terminal TUI runner |

---

## How It Works

```mermaid
flowchart LR
    subgraph Clients["Device & Browser Traffic"]
        Mobile["iOS PacketTunnel / Android VpnService (IPv4 & IPv6 DNS TUN)"]
        DesktopProxy["Desktop HTTP · HTTPS CONNECT · SOCKS5 (:17890)"]
        DesktopDns["Desktop Local UDP DNS (:5353)"]
        Safari["iOS / macOS Safari WebKit"]
    end

    subgraph Core["AdShield Rust Core (On-Device)"]
        Engine["adshield-filter\nReversed-Label Trie · Regex · Path & Cosmetic Rules"]
        Resolver["adshield-dns\nRFC 1035 Codec · TTL Cache · CNAME Uncloaking"]
        Logs["Optional Ephemeral In-RAM Activity Log"]
    end

    subgraph Upstreams["Encrypted & Chained Upstreams"]
        DoH["Encrypted DoH / DoT Resolvers\n(Cloudflare · Quad9 · AliDNS)"]
        Chain["Optional Chained Local HTTP Proxy\n(Fail-Closed Forwarding)"]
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

1. **Pre-Flight Rule Evaluation**: Incoming local TUN DNS packets, local UDP `:5353` queries, and `:17890` proxy hostnames/paths are matched in microseconds against `adshield-filter`'s reversed-label domain trie. Filtered queries never leave the device (`0.0.0.0` / `::`, `NXDOMAIN`, `REFUSED`, or proxy `403` / SOCKS5 `0x02`).
2. **Encrypted Resolution & CNAME Uncloaking**: Allowed DNS cache misses are forwarded over pure-Rust `rustls` **DoH (RFC 8484)** or **DoT (RFC 7858)** with dual-stack IPv4/IPv6 bootstrap IPs. Upstream responses have their entire `CNAME` chain re-evaluated against the filter trie so first-party tracking aliases (e.g., `metrics.example -> tracker.thirdparty.test`) are uncloaked and filtered before reaching the caller.
3. **WebKit-Safe Rule Compilation**: For Safari, AdShield compiles active user HTTPS subscriptions, imported local rule files, and custom rules into strictly ordered 4-tier WebKit Content Blocker JSON (normal blocks -> allowlists & `$denyallow` -> `$important` blocks -> `$important` allowlists) or `.mobileconfig` encrypted DNS profiles—never silently truncating allowlists even under tight rule caps.

---

## Filter Sources & Encrypted Upstreams

AdShield ships **zero built-in blocklist rules**. Encrypted DNS forwarding works immediately with 0 filter rules, and you stay in complete control of which filtering rules run on your device:

- **HTTPS URL Subscriptions (BYOL)**: Paste any trusted `https://` rule list URL in **Filters -> Lists** (display name is optional and auto-derived from the URL). AdShield validates the response against HTML captive portals, error JSON, and size limits (`<= 8 MiB`), then compiles and applies rules immediately.
- **Smart GitHub Mirror Acceleration**: Public GitHub raw/blob URLs automatically race and rank fast acceleration channels (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, `jsDelivr`, optional user custom `https://` mirror, plus direct fallback), configurable in **Settings -> Advanced** (`Smart` / `jsDelivr` / `GHProxy` / `Custom` / `Direct`). URLs with query parameters (`?`), embedded credentials (`@`), or `gist.github*` always bypass third-party mirrors and fetch via **Direct HTTPS** only.
- **Local Rule Files & Custom Rules**: Import `.txt` / `.list` / `.hosts` files locally (persisting only basename `local://<filename>`) or write custom domain, wildcard, `/etc/hosts`, cosmetic CSS (`##`), and allowlist (`@@`) rules directly in-app.

<details>
<summary><strong>Encrypted DNS Upstreams</strong> (click to expand)</summary>

| Preset ID | Provider | Protocol | Endpoint | Dual-Stack Bootstrap |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare-doh` | **Cloudflare DoH** *(Default)* | DNS-over-HTTPS | `https://cloudflare-dns.com/dns-query` | `1.1.1.1` / `2606:4700:4700::1111` |
| `quad9-doh` | **Quad9 Security DoH** | DNS-over-HTTPS | `https://dns.quad9.net/dns-query` | `9.9.9.9` / `2620:fe::fe` |
| `cloudflare-dot` | **Cloudflare DoT** | DNS-over-TLS | `tls://cloudflare-dns.com:853` | `1.1.1.1` / `2606:4700:4700::1111` |
| `alidns-doh` | **AliDNS DoH** *(Optional)* | DNS-over-HTTPS | `https://dns.alidns.com/dns-query` | `223.5.5.5` / `2400:3200::1` |

</details>

---

## Architecture

```text
adshield/
├── Cargo.toml                        # Workspace manifest & root NSH app (`adshield`, Rust 2024)
├── nsh.json                          # NSH app manifest (icons, capabilities, iOS App Groups, Android permissions)
├── LICENSE / NOTICE / THIRD_PARTY_LICENSES.md # Apache-2.0 license, attribution notices & Rust dependency inventory
├── dev.sh                            # Single-instance hot-reload dev runner (`./dev.sh` / `./dev.sh stop`)
├── App.test.tsx                      # Headless NSH E2E test suite across iOS, Android, Desktop & Web viewports
├── assets/                           # Multi-platform vector SVG sources & 1024px icons (macOS, iOS, Android Adaptive, Tray)
├── src/
│   ├── lib.rs                        # Root NSH component (`App`), responsive shell & unit tests
│   ├── main.rs                       # Native desktop entrypoint (`1040×720` adaptive window)
│   ├── state.rs                      # Reactive `AppController`, storage persistence, sync, exporters & live proxies
│   ├── system_proxy.rs               # Crash-safe OS system proxy manager, local upstream chaining & headless test fake
│   ├── desktop_shell.rs              # System Tray, Native App Menu, Global Hotkey, Launch at Login & deep links
│   ├── mobile_platform.rs            # Android/iOS native bridge helpers & local DNS VPN lifecycle
│   ├── i18n.rs                       # Compile-time-checked reactive i18n (`System`, `en`, `zh-Hans`, `zh-Hant`, `ja`, `ko`)
│   ├── logging.rs / os_log.c         # Privacy-hardened `tracing` pipeline (opt-in disk logs + redacted `os_log`)
│   └── ui/                           # Adaptive native UI modules:
│       ├── theme.rs / icons.rs       # Light/Dark palettes, 5 Material You accent seeds & custom vector glyphs
│       ├── motion.rs / feedback.rs   # Spring physics (`reduce_motion` aware), confirmation modals & floating Toasts
│       ├── nav.rs                    # Wide vertical sidebar (>= 760pt) + compact floating capsule dock (< 760pt)
│       ├── protection.rs             # Shield hero, live telemetry deck, Block Mode & Rule Diagnostics
│       ├── filters.rs                # Elevated HTTPS URL sources (BYOL), local imports, Custom Rules & Exporters
│       ├── activity.rs               # Optional ephemeral DNS/Proxy query stream with one-tap Allow / Block overrides
│       └── settings.rs               # Privacy consent/controls, Language, Appearance, Upstreams & GitHub mirror selector
├── crates/
│   ├── adshield-filter/              # Zero-IO multi-syntax filter engine (`trie`, `rule`, `engine`, `presets`
│   │                                 # validation/schema with 0 bundled rules, `mirror` Smart GitHub acceleration, `export`)
│   ├── adshield-dns/                 # RFC 1035 wire codec, IPv4/IPv6 TUN packet builder, DoH/DoT upstreams,
│   │                                 # TTL cache, bounded `log_store`, `LocalDnsServer` & `HttpFilterProxy`
│   └── adshield-ffi/                 # Panic-safe C-ABI (`include/adshield_ffi.h`) & Android JNI 0.22 bridge
├── platform/
│   ├── ios/                          # Swift `NEPacketTunnelProvider`, Safari Content Blocker, `Info.plist`,
│   │                                 # `PrivacyInfo.xcprivacy` manifests & NSH Host Bridge
│   └── android/                      # Java/Kotlin `AdShieldVpnService` (local TUN + per-app bypass), manifest & JNI wrapper
└── scripts/
    ├── build-all.sh                  # Unified build & packaging script across all 11 targets
    ├── build-android-vpn-jar.sh      # Compiles `AdShieldVpnService.java` into `adshield-vpn.jar`
    ├── build-mobile.sh               # Convenience wrapper forwarding to `build-all.sh`
    └── generate-icons.py             # Deterministic vector & supersampled PNG icon generator
```

---

## Quick Start

### Prerequisites

- **Rust Toolchain**: `1.85+` (Rust **2024 Edition**) via [rustup.rs](https://rustup.rs)
- **NSH CLI (`0.7+`)**: Install from [nsh.dev](https://nsh.dev) for hot-reload dev mode, multi-platform E2E tests, and OS bundle packaging (standard `cargo test` and `cargo run` also work out of the box on desktop).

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
# 1. Run all Rust unit, DNS wire, IPv4/IPv6 TUN, HTTP/SOCKS5 proxy, filter compliance & FFI tests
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

- **macOS / Windows / Linux**: AdShield starts its zero-certificate local filtering proxy (`127.0.0.1:17890`) and local UDP DNS proxy (`127.0.0.1:5353`) after user consent. On macOS, enabling **System Proxy** configures active network services automatically and chains any pre-existing local HTTP proxy fail-closed; on Windows and Linux, copyable one-line DNS/proxy setup commands are available in **Settings**.
- **iOS (`NEPacketTunnelProvider` & Safari Content Blocker)**: Building the Packet Tunnel Extension for physical iOS devices requires an Apple Developer account with the `Network Extensions` (`packet-tunnel-provider`) entitlement. All app and extension targets ship Apple `PrivacyInfo.xcprivacy` manifests and exclude App Group config/rules from iCloud backups (`isExcludedFromBackup = true`) using `NSFileProtectionCompleteUntilFirstUserAuthentication`. You can also export an **iOS Encrypted DNS Profile (`.mobileconfig`)** + **Safari JSON** from **Filters -> Export**.
- **Android**: Uses standard non-root `android.net.VpnService` with `android:allowBackup="false"` and `VISIBILITY_SECRET` notifications; Android prompts once on first activation to authorize the local loopback DNS VPN tunnel.
- **Diagnostics & Logs**: Release builds do **not** write persistent disk log files by default (opt-in only via `ADSHIELD_FILE_LOG=1`, written with `0o600` permissions) and redact Apple Unified Logging (`%{private}s`). You can wipe all local logs, DNS cache, and mobile VPN state at any time from **Settings**.

---

## Keyboard Shortcuts & Deep Links

All state-mutating `adshield://` deep links require explicit in-app user confirmation before taking effect.

| Action | Desktop Shortcut | Deep Link (`adshield://`) |
| :--- | :--- | :--- |
| Toggle Protection | `Cmd/Ctrl + Shift + P` (in-app) · `Cmd/Ctrl + Shift + A` (global) | `adshield://toggle` (`pause` / `resume`, confirmed in-app) |
| Refresh Filter Lists | `Cmd/Ctrl + R` | — |
| Switch Views | `Cmd/Ctrl + 1..4` (Protection · Filters · Activity · Settings) | `adshield://filters` · `activity` · `settings` |
| Inspect Domain Verdict | — | `adshield://check?domain=tracker.example` |
| Subscribe to HTTPS Filter List | — | `adshield://add-list?name=MyList&url=https://...` (confirmed in-app) |

---

## Security & Privacy Guarantees

- **Zero Telemetry, Zero Cloud Accounts, Zero Unexpected Startup Traffic**: Every DNS packet, HTTP/SOCKS5 proxy connection, custom rule, and optional activity log stays strictly on-device. Mobile and App Store builds contain no external binary auto-updater or startup phone-home checks.
- **Explicit Pre-VPN Consent & Ephemeral Query Logs**: Before enabling local VPN or system proxy protection, AdShield presents a clear on-device data-handling disclosure. The Activity query log is strictly in-RAM, user-toggleable, never written to disk, and disabled inside headless mobile tunnel extensions.
- **No TLS MITM or Root Certificates**: Desktop proxy filtering inspects only connection hostnames (`CONNECT` / SNI target / SOCKS5 domain) and unencrypted HTTP paths—never breaking TLS pinning or weakening system trust stores.
- **Encrypted Upstreams & Hardened Parsers**:
  - Pure-Rust TLS (`rustls` + `webpki-roots`) with zero OpenSSL C surface, defaulting to global encrypted DoH (`cloudflare-doh`).
  - Remote subscriptions require `https://` strictly, keep query/token/Gist URLs Direct HTTPS only, redact mirror logs to host-only, and reject HTML captive portals, JSON error bodies, invalid WebKit CSS selectors, and oversized payloads (`> 8 MiB`).
  - RFC 1035 DNS parser defends against compression-pointer loops, `> 255`-octet label amplification, RDATA bounds overflow, and UDP transaction-ID spoofing.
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
- Open-source Rust crate authors whose permissive libraries power AdShield's DNS, TLS, and native shell layers (see [`NOTICE`](./NOTICE) and [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)).

---

## License

Licensed under the **[Apache License, Version 2.0](./LICENSE)**. Third-party attributions and dependency licenses are documented in [`NOTICE`](./NOTICE) and [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md).
