<div align="center">
  <img src="assets/icon-macos.png" width="120" height="120" alt="AdShield Icon" />

  <h1>AdShield</h1>

  <p>
    <strong>Native, On-Device Encrypted DNS &amp; Privacy Firewall + Safari &amp; Browser Companion</strong><br />
    Zero JS VM · Zero-Cert Default · Pure Rust + <a href="https://nsh.dev">Native Shell (NSH)</a>
  </p>

  <p>
    <a href="https://github.com/xxww0098/adshield/releases"><img src="https://img.shields.io/github/v/release/xxww0098/adshield?color=0A7AFF&label=Release" alt="Latest Release" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-2024_Edition-DEA584?logo=rust&logoColor=white" alt="Rust Edition 2024" />
    <a href="https://nsh.dev"><img src="https://img.shields.io/badge/UI-Native_Shell_(NSH)_0.7-0A7AFF" alt="Native Shell 0.7" /></a>
    <img src="https://img.shields.io/badge/Platforms-iOS_%7C_Android_%7C_macOS_%7C_Windows_%7C_Linux_%7C_Web-10B981" alt="All Platforms" />
    <img src="https://img.shields.io/badge/Privacy-100%25_On--Device-059669" alt="100% On-Device" />
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a> · <a href="./CHANGELOG.md">Changelog</a>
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

**AdShield** is an open-source, all-platform **encrypted DNS privacy firewall, tracker blocker, and browser/Safari companion** written in **100% safe-first Rust** on top of **[Native Shell (NSH)](https://nsh.dev)**. It unifies a mobile-memory-disciplined multi-syntax filter engine, encrypted **DoH / DoT / DoQ / DNSCrypt / `sdns://`** DNS resolvers, a zero-certificate-by-default desktop filtering proxy, macOS native `NETransparentProxyProvider` + isolated-world extension companions, and OS-native integrations inside a single workspace—rendering directly to native platform widgets with **zero JavaScript VM, zero Electron/WebView bloat, and zero cloud telemetry**.

---

## Highlights

- **True Native UI Across 8 Targets (Zero JS VM)** — Built with `nsh-core` and `nsh-base`, compiling a single Rust UI tree to **iOS (UIKit)**, **Android (Native Views)**, **macOS (AppKit)**, **Windows (Win32)**, **Linux (GTK)**, **Web (WebAssembly)**, **GPUI**, and **Terminal (TUI)**.
- **Full Encrypted DNS Protocol Stack** — Pure-Rust `rustls` **DoH (RFC 8484, HTTP/2 + HTTP/1.1)**, **DoT (RFC 7858)**, **DNSCrypt v2**, custom **`sdns://` DNS Stamps**, and **SVCB/HTTPS record filtering**, plus **DoQ (RFC 9250)** on desktop builds (`adshield-dns` desktop features `doh-h2`, `doq`, `dnscrypt`; slim mobile builds enable `DoH / DoT / DNSCrypt` without `quinn` to stay inside mobile RAM/APK budgets), backed by 10 dual-stack encrypted upstream presets, TTL caching, and full **CNAME chain uncloaking**.
- **Zero-Certificate Desktop Default + macOS Native Companion Architecture** — Routes runtime lifecycles through a unified `ControlPlaneBackend`:
  - **Layer 1 (Default, Zero Root CA)**: Local mixed **HTTP / HTTPS `CONNECT` / SOCKS5 filtering proxy** (`127.0.0.1:17890`, powered by `adshield-proxy`, resolving direct targets through AdShield's configured encrypted `DnsResolver` while keeping chained upstream proxies domain pass-through) alongside a **Local UDP/TCP DNS Proxy** (prefers `127.0.0.1:5353`, automatically falling back to an ephemeral loopback port if `5353` is in use). Filters tracker hostnames and plain-HTTP URL paths without touching the system trust store, preserves existing macOS system proxies, and restores only settings AdShield still owns on pause, quit, or crash recovery.
  - **macOS Tier 1 & Browser Companions**: Ships a Swift `NETransparentProxyProvider` (`adshield-netext-ffi` with flow gating and HTTP/3 support, activated only when signed/installed and verified eligible), a zero-setuid `SMAppService.daemon` helper (`adshield-macos-helper`), isolated-world Browser & Safari Web Extension companions (`adshield-nm`), and explicit **opt-in Layer 2 HTTPS filtering** (`adshield-tls`, strictly gated behind an in-app setup wizard, persisting the local personal Root CA with `0600` key permissions, serving `/cert.cer` live, and requiring explicit manual OS/browser trust in zero-privilege proxy mode).
- **Memory-Disciplined Mobile Privacy Firewalls (DNS-Only Virtual TUN)** — Engineered for strict mobile OS constraints and App Store / Play Store privacy compliance. Mobile VPN tunnels intercept **only** virtual DNS routes (non-DNS app TCP/UDP connections stay outside the tunnel at native speed) and support **DoH, DoT, and DNSCrypt v2** (including custom `sdns://` stamps; DoQ/`quinn` is intentionally excluded on mobile):
  - **iOS & iPadOS**: `NEPacketTunnelProvider` local encrypted DNS firewall (`< 15 MiB` extension RAM ceiling, in-RAM query logging disabled in the headless tunnel), WebKit-safe 4-tier **Safari Content Blocker** (`SFContentBlockerManager`), and VPN-slot-free `.mobileconfig` encrypted DNS profiles.
  - **Android**: Embedded non-root `AdShieldVpnService` packaged directly into per-ABI APKs (`arm64-v8a`, `armeabi-v7a`) with dual-stack IPv4/IPv6 virtual DNS-only TUN (`10.111.222.1/24` -> `10.111.222.2/32`, `fd66::1/126` -> `fd66::2/128`), per-app split-tunnel bypass, `VISIBILITY_SECRET` private notifications, conditional Android predictive-back navigation, soft-keyboard safe-area insets, and an in-process panic-safe JNI bridge.
- **Multi-Syntax Filter Engine, Zero-Copy Snapshots & Differential FLM** — Compiles standard DNS blocklists (`||domain^`, `@@` exceptions), **`/etc/hosts`**, **wildcards**, **Regex**, and **domain rulesets** (`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD`) into a compact reversed-label domain trie with `$important`, `$badfilter`, `$denyallow`, `$dnstype`, `$removeparam`, cosmetic CSS (`##`), mmap binary snapshots (`snapshot.rs`), and a differential Filter List Manager (`adshield-flm`).
- **Pure BYOL (Bring Your Own List) + Smart GitHub Mirror Acceleration** — Ships **zero bundled blocklists** inside the binary. Load rules exclusively from user-provided `https://` URLs (including `abp:subscribe`), local rule files (`local://<filename>`), or custom rules. Public GitHub URLs race multi-channel mirrors (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, `jsDelivr`, custom `https://` mirror, and direct fallback), while URLs containing `?`, `@`, or `gist.github*` stay strictly **Direct HTTPS**.
- **Adaptive SSOT Design System & 5-Locale Compile-Time i18n** — Single-source-of-truth `src/ui/theme.rs` with Light & Dark themes, 5 Material You accent seeds (`Adaptive`, `Blue`, `Amber`, `Emerald`, `Violet`), live telemetry wave sparkline, one-tap Rule Inspector Allow/Block overrides with Undo, Reduce-Motion-aware spring/medallion animations, and modularized compile-time localization (`System`, **English**, **简体中文**, **繁體中文**, **日本語**, **한국어**).

---

## Platform Matrix

| Platform | Native Renderer | System Interception & OS Integration |
| :--- | :--- | :--- |
| **iOS & iPadOS** | Native UIKit | `NEPacketTunnelProvider` virtual DNS-only firewall (15 MiB budget; DoH / DoT / DNSCrypt + `sdns://`) · Safari Content Blocker JSON (`SFContentBlockerManager`) · `.mobileconfig` DoH/DoT profile · `PrivacyInfo.xcprivacy` · Share Sheet · `adshield://`, `abp:`, `sdns://` deep links |
| **Android** | Native Android Views | Embedded non-root `AdShieldVpnService` IPv4/IPv6 virtual DNS-only TUN (DoH / DoT / DNSCrypt + `sdns://`; per-ABI `arm64-v8a` & `armeabi-v7a` APKs) · Per-app split-tunnel bypass · `VISIBILITY_SECRET` foreground notification · Predictive back & keyboard-aware dock · Panic-safe JNI Rust bridge |
| **macOS** | Native AppKit | Zero-cert OS System Proxy (`127.0.0.1:17890`) with encrypted DNS dialer, merged LAN bypasses & fail-closed local proxy chaining · Local UDP/TCP DNS (`:5353`, auto-fallback to `:0`) · DoH/DoT/DoQ/DNSCrypt · Tier 1 `NETransparentProxyProvider` + `SMAppService.daemon` helper (`adshield-macos-helper`) · Browser & Safari Web Extension assistants (`adshield-nm`) · Menu Bar Tray, `⌘⇧A` hotkey & redacted `os_log` |
| **Windows** | Native Win32 | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`, encrypted DNS) · Local UDP/TCP DNS (`:5353`, auto-fallback to `:0`) · DoH/DoT/DoQ/DNSCrypt · Copyable PowerShell `nslookup -port=...` & `HTTP_PROXY`/`NO_PROXY` setup commands · Native installer (`setup.exe`) + portable `.zip` · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · Launch at Login · Native File Dialogs |
| **Linux** | Native GTK (`AppImage` / `Flatpak`) | Local HTTP/HTTPS/SOCKS5 Proxy (`127.0.0.1:17890`, encrypted DNS) · Local UDP/TCP DNS (`:5353`, auto-fallback to `:0`) · DoH/DoT/DoQ/DNSCrypt · Copyable `dig` / `resolvectl` DNS & `HTTP_PROXY`/`NO_PROXY` shell commands · System Tray & App Menu · Global Hotkey (`Ctrl+Shift+A`) · XDG Autostart |
| **Web (WASM)** | `wasm32-unknown-unknown` | In-browser Rust filter trie compiler · Live Rule Inspector · Remote HTTPS subscription sync · Safari JSON / `.mobileconfig` rule exporters |
| **GPUI & TUI** | NSH GPUI / Terminal | Runs the exact same Rust application state and layout on NSH's GPU-accelerated desktop host and terminal TUI runner |

---

## How It Works

```mermaid
flowchart LR
    subgraph Clients["Device & Browser Traffic"]
        Mobile["iOS PacketTunnel / Android AdShieldVpnService\n(IPv4 & IPv6 DNS TUN)"]
        DesktopProxy["Desktop HTTP · HTTPS CONNECT · SOCKS5 (:17890)\n/ macOS NETransparentProxyProvider"]
        DesktopDns["Desktop Local UDP DNS (:5353)"]
        Extensions["Safari Content Blocker & Browser Assistants (adshield-nm)"]
    end

    subgraph Core["AdShield Rust Core (On-Device)"]
        Engine["adshield-filter + adshield-flm\nReversed-Label Trie · Full Rules · Mmap Snapshots"]
        Resolver["adshield-dns\nRFC 1035 · SVCB/HTTPS · TTL Cache · CNAME Uncloaking"]
        Proxy["adshield-proxy + opt-in adshield-tls\nZero-Cert Default · Fail-Closed Chaining · Stealth"]
        Logs["Optional Ephemeral In-RAM Activity Log & Telemetry Wave"]
    end

    subgraph Upstreams["Encrypted & Chained Upstreams"]
        DoH["DoH · DoT · DoQ · DNSCrypt · sdns://\n(10 Curated Presets + Custom Stamps)"]
        Chain["Optional Chained Local HTTP Proxy\n(Fail-Closed Forwarding)"]
    end

    Mobile --> Resolver
    DesktopDns --> Resolver
    DesktopProxy --> Proxy
    Proxy <--> Engine
    Resolver <--> Engine
    Extensions -. "4-Tier Safari JSON / Native Messaging" .-> Engine
    Resolver -- "Allowed Miss" --> DoH
    DoH -- "Inspect CNAME Chain" --> Engine
    Proxy -- "Allowed Stream" --> Chain
    Resolver --> Logs
    Proxy --> Logs
```

1. **Pre-Flight Rule Evaluation**: Incoming mobile TUN DNS packets, desktop `:5353` DNS queries, and `:17890` / `NETransparentProxyProvider` flows are matched in microseconds against `adshield-filter`'s reversed-label trie and mmap snapshots. Filtered requests never leave the device (`0.0.0.0` / `::`, `NXDOMAIN`, `REFUSED`, or proxy `403` / SOCKS5 `0x02`).
2. **Encrypted Resolution, SVCB Filtering & CNAME Uncloaking**: Allowed DNS cache misses are forwarded over pure-Rust **DoH (RFC 8484)**, **DoT (RFC 7858)**, **DoQ (RFC 9250)**, or **DNSCrypt v2** (configurable via built-in presets or `sdns://` DNS Stamps) with dual-stack bootstrap IPs. Upstream responses have their full `CNAME` chain and `SVCB`/`HTTPS` records inspected before reaching the caller.
3. **WebKit-Safe Rule Compilation & Isolated-World Extensions**: For Safari, AdShield compiles active BYOL subscriptions, imported local rule files, and custom rules into strictly ordered 4-tier WebKit Content Blocker JSON or `.mobileconfig` encrypted DNS profiles. On desktop, isolated-world Browser & Safari assistants communicate via `adshield-nm` without injecting page-level tokens.

---

## Filter Sources & Encrypted Upstreams

AdShield ships **zero built-in blocklist rules**. Encrypted DNS forwarding works immediately with 0 filter rules, and you stay in complete control of which filtering rules run on your device:

- **HTTPS URL Subscriptions (BYOL)**: Paste any trusted `https://` rule list URL in **Filters -> Lists** (or trigger via `abp:subscribe`). AdShield validates the response against HTML captive portals, error JSON, and size limits (`<= 8 MiB`), supports differential updates via `adshield-flm`, and compiles rules immediately.
- **Smart GitHub Mirror Acceleration**: Public GitHub raw/blob URLs automatically race and rank acceleration channels (`ghfast.top`, `gh-proxy.com`, `ghproxy.net`, `jsDelivr`, optional user custom `https://` mirror, plus direct fallback), configurable in **Settings -> Advanced** (`Smart` / `jsDelivr` / `GHProxy` / `Custom` / `Direct`). URLs with `?`, `@`, or `gist.github*` always fetch via **Direct HTTPS** only.
- **Local Rule Files & Custom Rules**: Import `.txt` / `.list` / `.hosts` files locally (persisting only basename `local://<filename>`) or write custom domain, wildcard, `/etc/hosts`, `$removeparam`, cosmetic CSS (`##`), and allowlist (`@@`) rules—or apply one-tap Allow/Block overrides directly from the **Rule Inspector** and **Activity** views with Undo support.

<details>
<summary><strong>Encrypted DNS Upstreams</strong> (10 presets + custom <code>sdns://</code> DNS Stamps — click to expand)</summary>

| Preset ID | Provider | Protocol | Endpoint | Dual-Stack Bootstrap |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare-doh` | **Cloudflare DoH** *(Default)* | DNS-over-HTTPS | `https://cloudflare-dns.com/dns-query` | `1.1.1.1` / `2606:4700:4700::1111` |
| `cloudflare-security-doh` | **Cloudflare Security DoH** | DNS-over-HTTPS | `https://security.cloudflare-dns.com/dns-query` | `1.1.1.2` / `2606:4700:4700::1112` |
| `quad9-doh` | **Quad9 Security DoH** | DNS-over-HTTPS | `https://dns.quad9.net/dns-query` | `9.9.9.9` / `2620:fe::fe` |
| `google-doh` | **Google Public DoH** | DNS-over-HTTPS | `https://dns.google/dns-query` | `8.8.8.8` / `2001:4860:4860::8888` |
| `mullvad-doh` | **Mullvad Privacy DoH** | DNS-over-HTTPS | `https://dns.mullvad.net/dns-query` | `194.242.2.2` / `2a07:e340::2` |
| `cloudflare-dot` | **Cloudflare DoT** | DNS-over-TLS | `tls://cloudflare-dns.com:853` | `1.1.1.1` / `2606:4700:4700::1111` |
| `quad9-dot` | **Quad9 Security DoT** | DNS-over-TLS | `tls://dns.quad9.net:853` | `9.9.9.9` / `2620:fe::fe` |
| `alidns-doh` | **AliDNS DoH (CN)** *(Optional)* | DNS-over-HTTPS | `https://dns.alidns.com/dns-query` | `223.5.5.5` / `2400:3200::1` |
| `dnspod-doh` | **DNSPod DoH (CN)** *(Optional)* | DNS-over-HTTPS | `https://doh.pub/dns-query` | `1.12.12.12` |
| `alidns-dot` | **AliDNS DoT (CN)** *(Optional)* | DNS-over-TLS | `tls://dns.alidns.com:853` | `223.5.5.5` / `2400:3200::1` |

You can also paste or open any **`sdns://`** DNS Stamp to override presets with custom encrypted resolvers (**DoH / DoT / DoQ / DNSCrypt v2** on desktop; **DoH / DoT / DNSCrypt v2** on iOS and Android; **DoH / DoT** on Web/WASM).

</details>

---

## Architecture

```text
adshield/
├── Cargo.toml                        # Workspace manifest (10 crates + root NSH app `adshield`, Rust 2024)
├── nsh.json                          # NSH app manifest (icons, schemes `adshield`/`abp`/`sdns`, iOS & Android config)
├── CHANGELOG.md                      # Versioned release notes (auto-extracted by Release CI)
├── LICENSE / NOTICE / THIRD_PARTY_LICENSES.md # Apache-2.0 license, attributions & dependency inventory
├── dev.sh                            # Single-instance hot-reload dev runner (`./dev.sh` / `./dev.sh stop`)
├── App.test.tsx                      # Headless NSH E2E test suite across iOS, Android, Desktop & Web viewports
├── tests/architecture_guards.rs      # Enforceable architecture governance & module boundary guards
├── assets/                           # Multi-platform vector SVG sources & 1024px icons (macOS, iOS, Android, Tray)
├── src/
│   ├── lib.rs                        # Root NSH component (`App`), predictive-back, keyboard insets & overlay shells
│   ├── main.rs                       # Native desktop entrypoint (`--features desktop-bin`)
│   ├── app_tests.rs                  # Comprehensive state, deep-link, motion, inspector & privacy regression tests
│   ├── control_plane/                # Unified `ControlPlaneBackend` lifecycle abstraction:
│   │   ├── mod.rs                    # Trait & shared `LocalDnsSlot`
│   │   ├── desktop_proxy.rs          # Zero-privilege desktop system proxy + local DNS backend
│   │   ├── desktop_tun.rs            # Desktop TUN / Fake-DNS CIDR mapping backend
│   │   ├── macos_netext.rs           # macOS Tier 1 `NETransparentProxyProvider` & helper bridge
│   │   └── headless_fake.rs          # Deterministic isolated backend for unit & headless E2E tests
│   ├── state/                        # Modular reactive `AppController` (`mod`, `protection`, `filters`,
│   │                                 # `activity_feedback`, `settings`, `persistence`)
│   ├── mobile_platform/              # Mobile native bridges (`mod.rs`, `android/{mod,vpn,system_ui}.rs`)
│   ├── i18n/                         # Compile-time 5-locale i18n (`mod`, `protection`, `filters`, `activity`,
│   │                                 # `settings`, `desktop`, `modals_mobile`, `notices`)
│   ├── system_proxy.rs               # Crash-safe OS system proxy manager & fail-closed upstream chaining
│   ├── desktop_shell.rs              # System Tray, Native App Menu, Global Hotkey, Launch at Login & deep links
│   ├── logging.rs / os_log.c         # Privacy-hardened `tracing` pipeline (opt-in disk logs + redacted `os_log`)
│   └── ui/                           # Adaptive native UI modules:
│       ├── theme.rs / icons.rs       # Design system SSOT: Light/Dark palettes, 5 accent seeds & vector glyphs
│       ├── motion.rs / feedback.rs   # Spring/medallion physics (`reduce_motion` aware), modal scrims & Toasts
│       ├── nav.rs                    # Wide vertical sidebar (>= 760pt) + compact floating capsule dock (< 760pt)
│       ├── protection.rs             # Shield hero, telemetry wave sparkline, Block Mode & Rule Inspector
│       ├── filters.rs                # BYOL HTTPS sources, local imports, Custom Rules & Safari/`.mobileconfig` export
│       ├── activity.rs               # Optional ephemeral DNS/Proxy query stream with one-tap Allow / Block overrides
│       └── settings/                 # Modular settings (`mod`, `general`, `dns`, `desktop`, `mobile_privacy`)
├── crates/
│   ├── adshield-proto/               # Shared service config, runtime status, feature flags & IPC wire types
│   ├── adshield-filter/              # Zero-IO multi-syntax filter engine (`trie`, `rule`, `full_rule`,
│   │                                 # `network_rule`, mmap `snapshot`, `mirror` acceleration, `export`)
│   ├── adshield-flm/                 # Filter List Manager with differential updates (`diff.rs`)
│   ├── adshield-dns/                 # RFC 1035 codec, IPv4/IPv6 TUN packets, DoH/DoT/DoQ/DNSCrypt/`sdns://`,
│   │                                 # SVCB/HTTPS filtering, TTL cache, CNAME uncloaking & `LocalDnsServer`
│   ├── adshield-tls/                 # Opt-in Layer 2 TLS acceptor, local CA, verifier & QUIC Initial parser
│   ├── adshield-proxy/               # Desktop HTTP / HTTPS `CONNECT` / SOCKS5 proxy, stealth, scriptlets,
│   │                                 # `$removeparam`, DoH interception, anti-DPI & opt-in TLS pipeline
│   ├── adshield-ffi/                 # Panic-safe C-ABI (`include/adshield_ffi.h`) & mobile JNI bridge
│   ├── adshield-macos-helper/        # Zero-setuid `SMAppService.daemon` privileged helper (CA store, proc/IPC)
│   ├── adshield-netext-ffi/          # macOS Network Extension C-ABI, flow gate, H3 MITM & snapshot container
│   └── adshield-nm/                  # Native Messaging stdio host & manifest generator for browser assistants
├── platform/
│   ├── ios/                          # Swift `NEPacketTunnelProvider`, Safari Content Blocker, `Info.plist`,
│   │                                 # `PrivacyInfo.xcprivacy` manifests & NSH Host Bridge
│   ├── android/                      # Java/Kotlin `AdShieldVpnService` (local TUN + per-app bypass), stubs & manifest
│   └── macos/                        # `AppBridge`, `NetworkExtension`, `SafariExtension`, `BrowserExtension` & `LaunchDaemons`
└── scripts/
    ├── build-all.sh                  # Unified build & packaging script across all 11 targets
    ├── build-android-vpn-jar.sh      # Compiles `AdShieldVpnService.java` into `adshield-vpn.jar`
    ├── package-macos-full.sh         # Inside-out signed macOS Tier 1 bundle (App + SysExt + SMAppService helper)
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
# 1. Run all Rust unit, DNS/DoQ/DNSCrypt, proxy, TLS, NetExt, FFI, and architecture guard tests
cargo test --workspace --all-features

# 2. Verify WebAssembly (`wasm32-unknown-unknown`) browser compatibility
RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib

# 3. Verify slim mobile & FFI isolation
cargo check -p adshield-filter --no-default-features
cargo check -p adshield-ffi

# 4. Lint the entire workspace with Clippy warnings treated as errors
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 5. Type-check Rust + TypeScript E2E harness and run headless multi-platform UI tests
nsh check
nsh test
```

---

## Building & Packaging

Use [`scripts/build-all.sh`](./scripts/build-all.sh) to build and package native bundles for any target:

```sh
# Desktop Bundles
./scripts/build-all.sh macos           # macOS AppKit (.app)
./scripts/package-macos-full.sh        # Signed macOS Tier 1 bundle (App + SysExt + helper)
./scripts/build-all.sh windows         # Windows Win32 executable / setup.exe installer
./scripts/build-all.sh linux           # Linux GTK binary / package
./scripts/build-all.sh linux-appimage  # Linux AppImage
./scripts/build-all.sh linux-flatpak   # Linux Flatpak

# Web (WebAssembly)
./scripts/build-all.sh web             # Static WASM browser bundle

# Mobile Apps
./scripts/build-all.sh ios-sim         # iOS Simulator app + Rust FFI staticlib (macOS + Xcode)
./scripts/build-all.sh ios             # iOS XCFramework + signed .ipa (Apple Developer signing)
./scripts/build-all.sh android         # Android JNI (.so) + embedded AdShieldVpnService APK

# Alternative NSH Hosts
./scripts/build-all.sh gpui            # GPU-accelerated GPUI desktop host
./scripts/build-all.sh tui             # Terminal TUI host
```

### Platform Deployment Notes & Physical Boundaries

- **Keep your existing VPN on iPhone, iPad or Android.** Open **Protection → Use with my VPN** and configure your active VPN profile once per device.

  - **FlClash on Android.** Copy the script and select it as the profile’s extension script.
  - **Clash Mi on iPhone or iPad.** Save the shared `adshield.js` to Files, import it as a JavaScript override and select it for the current profile.
  - **Other Mihomo clients with HTTP rule providers and sub-rules.** Merge the copied YAML into the profile, keeping existing providers and placing the AdShield routing rule first.

  If the profile already has a custom override, merge the YAML into the existing configuration. Select **Rule** mode. Open AdShield until it shows **Current rules fetched** to confirm the first sync. The VPN caches domain rules on the device and routes allowed connections according to your profile. Edits, list updates and pauses take effect on the next successful refresh. While AdShield is suspended, the VPN uses its cache. This covers domain-based routing. Page elements, URL paths and some DNS-specific conditions require other filtering methods. To unpair, remove the AdShield override from your VPN profile.
- **macOS / Windows / Linux**: AdShield starts its zero-certificate Layer 1 local filtering proxy (`127.0.0.1:17890`, resolving direct targets through its configured encrypted DNS resolver while keeping chained upstream proxies domain pass-through) and standalone local UDP/TCP DNS listener (prefers `127.0.0.1:5353`, automatically falling back to an ephemeral loopback port if `5353` is already in use and displaying the exact bound address). On macOS, AdShield configures an unused system proxy and merges local/private bypass entries. If a VPN already supplies a single static proxy, individual apps can opt into AdShield’s local address to filter before forwarding to that proxy. PAC, automatic discovery, and conflicting proxy endpoints keep their existing routing. Signed macOS releases can additionally bundle the Tier 1 `NETransparentProxyProvider` and `SMAppService.daemon` helper via [`scripts/package-macos-full.sh`](./scripts/package-macos-full.sh). On Windows and Linux, copyable one-line DNS (`nslookup -port=...` on Windows since `Resolve-DnsName` only queries port 53; `dig` / `resolvectl` on Linux) and `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` setup commands are available in **Settings -> Advanced**.
- **Opt-In Layer 2 HTTPS Filtering & Anti-DPI Scope**:
  - Enabling optional Layer 2 HTTPS filtering generates and persists a unique local personal Root CA (`0600` private key in the app data directory, reused across restarts, wiped on **Clear All Local Data**) and serves its public DER certificate live at `http://local.adshield.internal/cert.cer`. In zero-privilege local proxy mode, AdShield does **not** silently alter your OS trust store — you must explicitly install and trust the exported certificate in your OS/browser before HTTPS sites will accept locally signed certificates.
  - **Anti-DPI limitations**: Desktop Anti-DPI performs outbound TCP TLS `ClientHello` SNI record splitting and plain-HTTP first-packet obfuscation. It is strictly a stateless packet-inspection mitigation and **cannot** bypass IP/port blocks, stateful TCP stream-reassembling DPI, or UDP/QUIC blocking; on DNS-poisoned networks, pair it with an encrypted DNS upstream (DoH/DoT/DoQ/DNSCrypt).
- **iOS (`NEPacketTunnelProvider` & Safari Content Blocker)**: Virtual DNS-only routing (only DNS queries sent to virtual tunnel IPs enter the extension; non-DNS traffic stays native) supporting **DoH, DoT, and DNSCrypt v2** (plus synced custom `sdns://` stamps; DoQ/`quinn` is excluded to preserve the 15 MiB extension RAM budget). Building the Packet Tunnel Extension for physical iOS devices requires an Apple Developer account with the `Network Extensions` (`packet-tunnel-provider`) entitlement. All app and extension targets ship Apple `PrivacyInfo.xcprivacy` manifests and exclude App Group config/rules from iCloud backups (`isExcludedFromBackup = true`) using `NSFileProtectionCompleteUntilFirstUserAuthentication`. You can also export an **iOS Encrypted DNS Profile (`.mobileconfig`)** + **Safari JSON** from **Filters -> Export**.
- **Android**: Embeds non-root `AdShieldVpnService` (`adshield-vpn.jar`) directly inside per-ABI APKs (`arm64-v8a`, `armeabi-v7a`) with virtual DNS-only IPv4/IPv6 TUN routing, **DoH / DoT / DNSCrypt v2** + synced `sdns://` stamp support (no DoQ/`quinn`), `android:allowBackup="false"`, and `VISIBILITY_SECRET` notifications; Android prompts once on first activation to authorize the local loopback DNS VPN tunnel.
- **Diagnostics & Logs**: Release builds do **not** write persistent disk log files by default (opt-in only via `ADSHIELD_FILE_LOG=1`, written with `0o600` permissions) and redact Apple Unified Logging (`%{private}s`). You can wipe all local logs, DNS cache, persisted local Root CA files, and mobile VPN state at any time from **Settings**.

---

## Keyboard Shortcuts & Deep Links

All state-mutating `adshield://`, `abp:`, and `sdns://` deep links require explicit in-app user confirmation before taking effect.

| Action | Desktop Shortcut | Deep Link (`adshield://` · `abp:` · `sdns://`) |
| :--- | :--- | :--- |
| Toggle Protection | `Cmd/Ctrl + Shift + P` (in-app) · `Cmd/Ctrl + Shift + A` (global) | `adshield://toggle` (`pause` / `resume`, confirmed in-app) |
| Refresh Filter Lists | `Cmd/Ctrl + R` | — |
| Switch Views | `Cmd/Ctrl + 1..4` (Protection · Filters · Activity · Settings) | `adshield://filters` · `activity` · `settings` |
| Inspect Domain Verdict | — | `adshield://check?domain=tracker.example` |
| Subscribe to HTTPS Filter List | — | `adshield://add-list?name=MyList&url=https://...` or `abp:subscribe?location=https://...&title=MyList` (confirmed in-app) |
| Apply Encrypted DNS Stamp | — | `sdns://...` (validated & confirmed in-app) |

---

## Security & Privacy Guarantees

- **Zero Telemetry, Zero Cloud Accounts, Zero Unexpected Startup Traffic**: Every DNS packet, HTTP/SOCKS5 proxy connection, custom rule, and optional activity log stays strictly on-device. Mobile and App Store builds contain no external binary auto-updater or startup phone-home checks.
- **Explicit Pre-VPN Consent & Ephemeral Query Logs**: Before enabling local VPN or system proxy protection, AdShield presents a clear on-device data-handling disclosure. The Activity query log is strictly in-RAM, user-toggleable, never written to disk, and disabled inside headless mobile tunnel extensions.
- **Zero-Certificate Default (Opt-In Layer 2 Only)**: By default (Layer 1), AdShield inspects only connection hostnames (`CONNECT` / SNI target / SOCKS5 domain) and unencrypted HTTP paths without installing any root certificate. Optional Layer 2 HTTPS filtering (`adshield-tls`) is strictly opt-in behind an explicit user wizard and never activates silently.
- **Encrypted Upstreams & Hardened Parsers**:
  - Pure-Rust TLS (`rustls` + `webpki-roots`) with zero OpenSSL C surface, defaulting to global encrypted DoH (`cloudflare-doh`).
  - Remote subscriptions require `https://` strictly, keep query/token/Gist URLs Direct HTTPS only, redact mirror logs to host-only, and reject HTML captive portals, JSON error bodies, invalid WebKit CSS selectors, and oversized payloads (`> 8 MiB`).
  - RFC 1035 DNS parser defends against compression-pointer loops, `> 255`-octet label amplification, RDATA bounds overflow, and UDP transaction-ID spoofing.
  - C-ABI and JNI entrypoints catch Rust panics at the FFI boundary (`ADSHIELD_ERR_PANIC`) and support atomic directory/snapshot reloads so malformed rules never disrupt an active tunnel.

---

## Contributing

Contributions, bug reports, filter-compatibility test cases, and translations are welcome!

1. Fork the repository and create a feature branch (`git checkout -b feat/amazing-improvement`).
2. Keep code formatted, warning-free, and compliant with [`tests/architecture_guards.rs`](./tests/architecture_guards.rs):
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   ```
3. If modifying UI components or localization (`src/i18n/`), ensure all 5 locales compile cleanly and run `./dev.sh` or `nsh test` to verify both wide desktop (`>= 760pt`) and compact mobile (`< 760pt`) layouts.
4. Open a Pull Request with a clear summary of the motivation and verification steps.

---

## Acknowledgements

- **[Native Shell (NSH)](https://nsh.dev)** for the pure-Rust multi-platform native UI & system integration runtime.
- Open-source Rust crate authors whose permissive libraries power AdShield's DNS, TLS, proxy, and native shell layers (see [`NOTICE`](./NOTICE) and [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)).

---

## License

Licensed under the **[Apache License, Version 2.0](./LICENSE)**. Third-party attributions and dependency licenses are documented in [`NOTICE`](./NOTICE) and [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md).
