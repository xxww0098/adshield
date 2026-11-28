# AdShield Architecture Map & Governance Boundaries

> **Status**: Wave 1 Baseline Architecture Map  
> **Scope**: Workspace `adshield` (`/Users/xxww/Code/REPO/adshield-arch-refactor`, branch `refactor/arch-de-entropy`)  
> **Reference Design**: [doc/architecture-redesign.md](../architecture-redesign.md)  
> **Non-Negotiable Contracts**: Pure BYOL (`0` built-in ad/tracker blocklists), Layer 1 zero-CA privacy baseline, Layer 2 explicit HTTPS MITM consent, zero closed-source telemetry, [App.test.tsx](../../App.test.tsx) E2E stability, iOS `< 15 MiB` RAM, single-ABI Android APK budget, and `wasm32-unknown-unknown` zero native deps.

---

## 1. Workspace Crate DAG

```mermaid
flowchart BT
    PROTO["adshield-proto<br/>(all platforms / WASM)"]
    FILTER["adshield-filter<br/>default: slim | opt-in: full-http"]
    DNS["adshield-dns<br/>default: ring | opt-in: doh-h2, doq, dnscrypt, full-http"]
    TLS["adshield-tls<br/>desktop/SysExt | opt-in: ech-aws-lc"]
    PROXY["adshield-proxy<br/>desktop/SysExt | opt-in: ech-aws-lc"]
    FLM["adshield-flm<br/>desktop native (SQLite WAL)"]
    FFI["adshield-ffi<br/>iOS C-ABI + Android JNI (slim)"]
    NETEXT["adshield-netext-ffi<br/>macOS SysExt staticlib"]
    HELPER["adshield-macos-helper<br/>macOS SMAppService daemon"]
    NM["adshield-nm<br/>Browser Native Messaging host"]
    APP["adshield (root crate)<br/>NSH UI + state + control_plane + platform bridges"]

    FILTER -->|"full-http (optional)"| PROTO
    DNS --> FILTER
    PROXY --> PROTO
    PROXY --> DNS
    PROXY --> TLS
    PROXY -->|"full-http"| FILTER
    FLM --> PROTO
    FLM -->|"full-http"| FILTER
    FFI --> FILTER
    FFI --> DNS
    HELPER --> PROTO
    HELPER --> TLS
    NM --> PROTO
    NETEXT --> PROTO
    NETEXT --> TLS
    NETEXT --> PROXY
    NETEXT -->|"doh-h2, doq, dnscrypt, full-http"| DNS
    NETEXT -->|"full-http"| FILTER

    APP -->|"all targets"| PROTO
    APP -->|"all targets (slim)"| FILTER
    APP -->|"all targets"| DNS
    APP -->|"cfg(desktop: macos/windows/linux)"| FLM
    APP -->|"cfg(desktop: macos/windows/linux)"| PROXY
    APP -->|"cfg(desktop: macos/windows/linux)"| TLS
```

### Dependency & Manifest Hygiene Observations (Wave 1 Audit)
1. **Version skew**: Root [Cargo.toml](../../Cargo.toml#L119) specifies `jni = "0.21"` for Android, whereas [crates/adshield-ffi/Cargo.toml](../../crates/adshield-ffi/Cargo.toml) specifies `jni = "0.22"` (both optional `jni` feature and `target_os = "android"`); `cargo tree` also shows transitive/direct skew for `base64` (`0.22` vs `0.23`) and `x509-parser` (`0.16` vs `0.17`).
2. **Un-workspaced duplicated crates**: `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` are declared with direct versions in leaf crates instead of `[workspace.dependencies]`; `adshield-dns/src/stamp.rs` also hand-rolls `decode_base64url_nopad`.
3. **Internal path dependencies**: `adshield-proxy` and `adshield-netext-ffi` reference `adshield-dns` and `adshield-filter` via `{ path = "../..." }` instead of `.workspace = true`.
4. **Dual `tokio` declaration**: `crates/adshield-dns/Cargo.toml` declares `tokio` both in `[dependencies]` (`sync`-only) and in `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` (`.workspace = true`).
5. **Workspace feature unification**: Single-crate `cargo tree --target wasm32-unknown-unknown -p adshield` and `cargo tree -p adshield-ffi` are clean, whereas `--workspace` builds unify `adshield-filter/full-http`, `adshield-dns/full-http`, and `adshield-dns/{doh-h2,doq,dnscrypt}` via `adshield-flm`/`adshield-proxy`/`adshield-netext-ffi`. Isolated per-crate `-p` checks MUST be preserved in CI and architecture guards.

---

## 2. Feature & Platform Isolation Invariants

| Build Target / Profile | Allowed Crate Graph | Strictly Forbidden | Enforcement Mechanism |
|---|---|---|---|
| **Web (`wasm32-unknown-unknown`)** | `adshield` (`--lib`), `adshield-proto`, `adshield-filter` (slim), `adshield-dns` (WASM stubs) | `tokio` full net/rt, `rustls`, `memmap2`, `rusqlite`, `adshield-proxy`, `adshield-tls`, `adshield-flm`, OS bridges | `cfg(not(target_arch = "wasm32"))` + CI `cargo check --target wasm32-unknown-unknown -p adshield --lib` |
| **iOS (`aarch64-apple-ios*`)** | `adshield` (no `desktop-bin`), `adshield-ffi`, `adshield-filter` (slim), `adshield-dns` (no `full-http`/`doq`) | `adshield-flm`, `adshield-proxy`, `adshield-tls`, `full-http` (`memmap2`, `blake3`, `ipnet`), `lol_html`, `quinn`, `rusqlite` | `[target.'cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))'.dependencies]` in root `Cargo.toml` + physical split `adshield-ffi` vs `adshield-netext-ffi` |
| **Android (`*-linux-android`)** | `adshield` (`android` JNI via `src/mobile_platform.rs`), `adshield-ffi`, `adshield-filter` (slim), `adshield-dns` | Desktop proxy/TLS/FLM/HTML deps; bloated `nsh-platform-android` features outside release profile | Same desktop target gate + `./scripts/build-android-vpn-jar.sh` + `doc/error.md` LTO/single-ABI release settings |
| **NSH `.nsh/rust/describe` probe** | `adshield` default features (`[]`) | `nsh-platform-{macos,linux,windows}` (`desktop-bin` feature), `desktop-updater` | `desktop-bin` kept out of `default` features in [Cargo.toml](../../Cargo.toml#L69-L90) |
| **Desktop (`macos`/`windows`/`linux`)** | Full desktop stack (`adshield-flm`, `adshield-proxy`, `adshield-tls`, `full-http`) + optional `desktop-bin` / `desktop-updater` | Setuid binaries, hardcoded telemetry, implicit Root CA generation without Layer 2 wizard | Compile-time `cfg` + runtime Layer 1/2 consent gates |
| **macOS SysExt (`adshield-netext-ffi`)** | `adshield-proto`, `adshield-filter/full-http`, `adshield-dns` (`doh-h2,doq,dnscrypt,full-http`), `adshield-tls`, `adshield-proxy` | Reading `/Library/Application Support/com.adshield.app/ca` Root CA key, `nsh-core`/UI crates | App Sandbox + root container `SnapshotContainer` + 24h ephemeral Intermediate CA via XPC |

> **Current Leak Identified**: `adshield-dns/src/lib.rs:9,54-56` unconditionally exposes `http_proxy` (`HttpFilterProxy`) on all non-WASM targets including iOS and Android (`adshield-ffi`), even though `HttpFilterProxy` has **0 production callers** anywhere in the workspace (`DesktopProxyServer` in `adshield-proxy` replaced it).

---

## 3. Module Boundaries & Ownership Map

### 3.1 Core Crates (`crates/*` — Owner: `@core-eng`)
| Crate | Responsibility | Key Files & Current Seams |
|---|---|---|
| `adshield-proto` | Zero-heavy-dep SSOT contracts: `ServiceConfig`, `FilteringEvent`, `RuleTypeFlags` (23), `ResourceTypeFlags` (12), `ControlCommand`/`ControlError`/`RuntimeStatus`/`RuntimeTier` | `config.rs`, `event.rs`, `flags.rs`, `ipc.rs`, `lib.rs` |
| `adshield-filter` | Compact DNS `DomainTrie` (slim) + opt-in `full-http` parser (`23` rule bits, `12` resource bits, `$network` IP/CIDR, `ADSHSNAP` mmap snapshot, GitHub Smart Mirror, Safari/mobileconfig export) | `rule.rs`, `full_rule.rs`, `network_rule.rs`, `engine.rs`, `snapshot.rs`, `trie.rs`, `mirror.rs`, `export.rs`, `presets.rs` |
| `adshield-flm` | Desktop SQLite WAL pure-BYOL filter store, diff updates, `rules.stage.bin` snapshot compiler | `lib.rs` (910 LOC), `diff.rs` (227 LOC) |
| `adshield-dns` | RFC 1035 wire codec, IPv4/IPv6 TUN UDP packet processor, cache, log store, DoH/DoT/DoQ/DNSCrypt/`sdns://`/SystemDefault upstreams, SVCB/ECH rewrite, `LocalDnsServer` | `wire.rs`, `packet.rs`, `cache.rs`, `log_store.rs`, `stamp.rs`, `svcb.rs`, `dnscrypt.rs`, `resolver.rs` (1147 LOC), `upstream.rs` (1893 LOC), `server.rs`, **dead `http_proxy.rs` (1143 LOC)** |
| `adshield-tls` | `LazyConfigAcceptor` TLS 1.3 MITM, two-stage async verifier (OCSP/CT/CRLite/EV), 3-layer CA isolation, optional `ech-aws-lc`, bounded RFC 9001 PQ QUIC Initial pre-reassembler | `ca.rs`, `acceptor.rs`, `verifier.rs`, `quic_initial.rs` |
| `adshield-proxy` | Two-pass `Peel -> Filter -> Wrap` pipeline, `ProxyPeelStage`, `AntiDpiWriter`, in-process DoH intercept, 10-stage HTTP/HTML/CSS/Scriptlet filter chain, LocalAPI, dynamic NE rule calculator | `lib.rs`, `peel.rs`, `pipeline.rs` (1111 LOC), `filters.rs` (1418 LOC), `rules_index.rs` (821 LOC), `content_transform.rs`, `antidpi.rs`, `scriptlets.rs`, `doh_intercept.rs`, `ne_rules.rs` |
| `adshield-ffi` | Mobile-only C-ABI + Android JNI bridge (`rlib`, `staticlib`, `cdylib`) | `lib.rs` (1735 LOC — includes JNI bridge + 629 LOC inline tests) |
| `adshield-netext-ffi` | macOS `NETransparentProxyProvider` staticlib: `FlowGate`, `SnapshotContainer`, `ReconfigStateMachine`, `quinn`+`h3` HTTP/3 MITM, panic-safe C-ABI | `c_abi.rs`, `flow_gate.rs`, `snapshot_container.rs`, `reconfig.rs`, `h3_mitm.rs` |
| `adshield-macos-helper` | Minimal-privilege `SMAppService.daemon` root helper (zero setuid, zero telemetry): `0600` Root CA, 24h Intermediate CA minting, `pcblist_n` PID lookup, optional TCP RST reset, local uninstall cleanup | `ipc_server.rs`, `ca_store.rs`, `proc_resolver.rs`, `conn_reset.rs` |
| `adshield-nm` | Pure-Rust browser Native Messaging host (~1 MB) for isolated-world Chrome/Firefox/Edge MV3 extensions | `protocol.rs`, `framing.rs`, `manifest.rs` |

### 3.2 App, Control Plane & Platform (`src/*` excl. UI/i18n, `platform/*`, `scripts/*` — Owner: `@app-eng`)
| Area | Responsibility | Current Architectural Debt |
|---|---|---|
| `src/lib.rs` | `#[native_module]` registration, `App()` root component, window visibility & layout binding | Lines `238..1507` (84%) are inline unit tests |
| `src/control_plane/` | Unified `ControlPlaneBackend` trait + 4 implementations (`DesktopProxyBackend`, `DesktopTunBackend`, `MacOsNetExtBackend`, `HeadlessControlPlaneFake`) | **Bypassed**: `AppController` only calls `detect_preferred_tier` and `query_macos_system_dns_servers`; backends are sync status stubs owning no live server handles |
| `src/state/` | Reactive `AppController` (`mod.rs`), `protection.rs`, `filters.rs`, `settings.rs`, `activity_feedback.rs`, `persistence.rs`, `helpers.rs` | `helpers.rs` (928 LOC) acts as a cross-domain grab-bag; `persistence.rs:4` leaks `HashSet` import on `wasm32`; `protection.rs` directly owns/mutates `http_proxy_server`, `local_server`, `system_proxy`, and `tls_mitm_engine` |
| `src/system_proxy.rs` | Crash-safe macOS `networksetup` proxy takeover, backup/restore, `HeadlessSystemProxyFake` | Duplicates `is_loopback_host` (`L399`); `restore_macos_system_proxy` repeats protocol restore blocks 3x |
| `src/mobile_platform.rs` | In-process Android `AdShieldVpnService` JNI bridge + system settings intents + iOS no-op fallbacks | 1692 LOC monolith; repeats JNI Intent boilerplate 7x; duplicates `safe_subscription_cache_stem` |
| `src/desktop_shell.rs` & `src/logging.rs` | Tray, app menu, global hotkey, deep links (`adshield://`, `abp:`, `sdns:`), `tracing` + `os_log` | Cohesive (`logging.rs` `macos_os_log` can stay or isolate cleanly) |
| `platform/android/` | Active `AdShieldVpnService.java` (703 LOC, compiled by `build-android-vpn-jar.sh` -> `libnsh.so`) vs dormant Kotlin files (`AdShieldVpnService.kt` + `AdShieldHostBridge.kt` + `AdShieldNative.kt`, 977 LOC -> `libadshield_ffi.so`) | Colliding `com.adshield.app.vpn.AdShieldVpnService` class name; pending confirmation for deletion |
| `platform/macos/` | `AppBridge/` ObjC ARC, `NetworkExtension/` Swift shell, `LaunchDaemons/`, `SafariExtension/`, `BrowserExtension/` | `AdShieldTransparentProxyProvider.swift:314-355` hardcodes placeholder NE rules instead of calling `adshield_proxy::ne_rules`/FFI |

### 3.3 UI & Localization (`src/ui/*`, `src/i18n*` — Owner: `@ui-eng`)
| Area | Responsibility | Current Architectural Debt |
|---|---|---|
| `src/ui/theme.rs`, `icons.rs`, `motion.rs` | Design System SSOT: tonal `Palette`, `Space`, card/button/switch/input builders, SVG glyphs, adaptive motion | Inline `MODAL_SCRIM` in `feedback.rs` (4x), inline `#FFFFFF` in `protection.rs:509`, raw Tailwind hex in `theme.rs:635`, un-tokenized radii/font sizes, 4 dead symbols (`ICON_CHEVRON_UP`, `status_echo_scale`, `Space::TIGHT`, `format_count_u64`) |
| `src/ui/{protection,filters,activity,settings,feedback,nav}.rs` | Pure declarative NSH views + progressive disclosure | 4 duplicated modals in `feedback.rs`; 5 duplicated pill/chip builders; swapped `badge(fg, bg)` bug in `settings.rs:2088-2110`; business logic leaks (`RECOMMENDED_LIST_CATALOG`, `local://`, rule syntax classification, `adshield_dns`/`adshield_proto` imports, `on_press` permission logic) |
| `src/i18n.rs` (6037 LOC) | Compile-time exhaustive `Lang::{En, ZhHans, ZhHant, Ja, Ko}` translations (`405` methods) | Single giant file; 19 dead methods + 2 obsolete `preset_*` no-op stubs |

---

## 4. State Ownership & Dataflow Map

```mermaid
flowchart LR
    UI["src/ui/* (Pure Views)<br/>reads Signals, invokes AppController actions"]
    CTRL["AppController (src/state/*)<br/>Reactive Signals + Domain Actions"]
    CP["ControlPlaneBackend (src/control_plane/*)<br/>Target Canonical Lifecycle Boundary"]
    CORE_D["Desktop Data Plane<br/>DesktopProxyServer + LocalDnsServer + TlsMitmEngine + system_proxy"]
    CORE_NE["macOS Tier 1 SysExt<br/>adshield-netext-ffi + adshield-macos-helper"]
    CORE_M["Mobile Data Plane<br/>mobile_platform.rs (Android JNI) / iOS HostBridge"]
    STORE["Persistence<br/>NSH Storage (UI prefs) + adshield-flm (SQLite WAL) + Mobile Cache"]

    UI -->|"events"| CTRL
    CTRL -->|"Signals"| UI
    CTRL -->|"persist/restore"| STORE
    CTRL -->|"target canonical path"| CP
    CP --> CORE_D
    CP --> CORE_NE
    CP --> CORE_M
    CTRL -. "CURRENT BYPASS (to fix in Wave 3)" .-> CORE_D
```

**Target State Ownership Invariants**:
1. **UI (`src/ui/*`)** owns zero domain logic, zero URL/rule parsing, zero persistence, and zero raw crate imports from `adshield-filter` / `adshield-dns` / `adshield-proto` (consume view-models or `AppController` methods instead).
2. **State (`src/state/*`)** owns reactive NSH `Signal`s, persistence orchestration, and user-facing consent/validation workflows; each domain submodule (`protection`, `filters`, `settings`, `activity_feedback`, `persistence`) owns its pure helpers (no `helpers.rs` dumping ground).
3. **Control Plane (`src/control_plane/*`)** owns live runtime backend lifecycle (`DesktopProxyServer`, `LocalDnsServer`, `system_proxy`, macOS Tier 1 XPC/snapshot staging, TUN Fake-DNS, mobile/headless adapters) behind a single canonical `ControlPlaneBackend` contract.
4. **Core Crates (`crates/*`)** own pure domain engines with `adshield-proto` as the single schema SSOT; no duplicate config enums or parallel proxy servers.

---

## 5. Twelve-Dimension Governance Audit Summary

| # | Dimension | Key Findings (Wave 1) | Canonical Target |
|---|---|---|---|
| 1 | **UI / Design System** | Inline scrims/colors, un-tokenized radii/type, 4x modal duplication, 5x pill/chip duplication, swapped `badge` args (`settings.rs:2088-2110`), 4 dead UI items | SSOT in `theme.rs` (`Radius`, `Type`, `Palette::MODAL_SCRIM`, `modal_shell`, `pill_choice_button`, `toggle_row`), fix `badge` bug, preserve 100% `App.test.tsx` selectors |
| 2 | **Domain Logic** | UI leaks rule/URL/catalog checks; `adshield-dns::http_proxy` (1143 LOC) dead parallel proxy; duplicated glob/domain/token matchers | Isolate domain logic in `crates/*` & `src/state/*`; delete `http_proxy.rs`; unify rule/glob helpers |
| 3 | **API / Contracts** | `BlockMode` vs `DnsBlockModeConfig`, `ResolverConfig` vs `DnsServiceConfig`, `UpstreamProtocol` vs `IosDnsProtocol`; `c_abi.rs` drops `block_mode` | `adshield-proto` + canonical `From`/`apply_to_resolver_config` adapters |
| 4 | **State / Dataflow** | `AppController` (~140 fields) bypasses `ControlPlaneBackend` and mutates servers in `protection.rs`/`filters.rs`; `helpers.rs` (928 LOC) scatters domain functions | Route lifecycle through `ControlPlaneBackend`; dissolve `helpers.rs` into domain modules |
| 5 | **Storage / Cache** | `stage_desktop_snapshot` (`persistence.rs:366`) uncalled; `safe_subscription_cache_stem` duplicated (`persistence.rs:14` vs `mobile_platform.rs:521` vs Swift/Kotlin) | Connect FLM snapshot staging to `ControlPlaneBackend`; unify cache-stem helper |
| 6 | **Config / Env** | `Cargo.toml` `jni` skew (`0.21` vs `0.22`); un-workspaced deps; dual `tokio` in `adshield-dns`; `persistence.rs:4` wasm32 unused import | Pin deps in `[workspace.dependencies]`; `.workspace = true`; clean `cfg` gates |
| 7 | **Error / Retry** | Non-test `.unwrap()` in `h3_mitm.rs:320,384`; duplicated `sdns` parse+error + GitHub sync retry/hedge loops in `state/{filters,settings,protection}.rs` | Zero non-test `.unwrap()`; shared `sdns` + GitHub candidate retry helpers |
| 8 | **Logging / Observability** | `logging.rs` (802 LOC) & `FilteringEvent` well-structured; `apply_remove_params_to_uri` (`filters.rs:1240`) compiles `Regex::new` per request | Keep `tracing`+`os_log` pipeline; precompile/cache stealth regexes |
| 9 | **Auth / Permissions** | Layer 1/2 consent gates, `audit_token` XPC, `0700`/`0600` CA boundary verified intact; `protection.rs:1138` mixes notification permission check into UI | Move permission branching into `AppController` |
| 10 | **Naming / Boundaries** | Monoliths >1k LOC (`i18n.rs`, `settings.rs`, `upstream.rs`, `adshield-ffi/lib.rs`, `filters.rs`, `mobile_platform.rs`); `lib.rs` 84% inline tests | Cohesive submodules per crate/domain; extract tests out of root `lib.rs` files |
| 11 | **Shared Utils** | `is_loopback_*` (3x), `parse_authority_host_port` (4x), `wildcard_match`/`path_glob_matches` (4x), `hex_encode` (3x), `sanitize_domain` (2x) | Single canonical utility per concern in lowest shared layer (`adshield-proto` / `adshield-filter`) |
| 12 | **Tests / Build / CI** | Active `AdShieldVpnService.java` vs dormant `.kt` split-brain; `AdShieldTransparentProxyProvider.swift` hardcoded NE rules; no automated arch guards | Resolve Android `.kt` per ADR; wire Swift NE rules; add Wave 5 `scripts/check-architecture.py` / `tests/architecture_guards.rs` |
