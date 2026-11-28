# AdShield Architecture Map & Governance Boundaries

> **Status**: Post-Wave 5 Architecture Map (Waves 1–5 Completed & Enforced)  
> **Scope**: Workspace `adshield` (`/Users/xxww/Code/REPO/adshield-arch-refactor`, branch `refactor/arch-de-entropy`)  
> **Reference Design**: [doc/architecture-redesign.md](../architecture-redesign.md)  
> **Non-Negotiable Contracts**: Pure BYOL (`0` built-in ad/tracker blocklists), Layer 1 zero-CA privacy baseline, Layer 2 explicit HTTPS MITM consent, zero closed-source telemetry, [App.test.tsx](../../App.test.tsx) E2E stability, iOS `< 15 MiB` RAM, single-ABI Android APK budget, and `wasm32-unknown-unknown` zero native deps.

---

## 1. Workspace Crate DAG

```mermaid
flowchart BT
    PROTO["adshield-proto<br/>(all platforms / WASM)<br/>contracts + util + UpstreamProxy"]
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

    FILTER --> PROTO
    DNS --> PROTO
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

### Dependency & Manifest Hygiene Status
1. **Workspace SSOT (Resolved in W2-A)**: `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` and all internal crate dependencies use `[workspace.dependencies]` / `.workspace = true`; duplicate `tokio` in `crates/adshield-dns/Cargo.toml` was eliminated, and `tracing` in `adshield-dns` is gated to `cfg(not(target_arch = "wasm32"))`.
2. **Workspace feature unification**: Single-crate `cargo tree --target wasm32-unknown-unknown -p adshield` and `cargo tree -p adshield-ffi` are clean, whereas `--workspace` builds unify `adshield-filter/full-http`, `adshield-dns/full-http`, and `adshield-dns/{doh-h2,doq,dnscrypt}` via `adshield-flm`/`adshield-proxy`/`adshield-netext-ffi`. Isolated per-crate `-p` checks MUST be preserved in CI and Wave 5 architecture guards.
3. **Tracked Remaining Skew (Pending Confirmation #2)**: `jni` remains `"0.21"` in root `Cargo.toml` (`src/mobile_platform/`) vs `"0.22"` in `crates/adshield-ffi/Cargo.toml` until Android `.kt` / FFI alignment is confirmed.

---

## 2. Feature & Platform Isolation Invariants

| Build Target / Profile | Allowed Crate Graph | Strictly Forbidden | Enforcement Mechanism |
|---|---|---|---|
| **Web (`wasm32-unknown-unknown`)** | `adshield` (`--lib`), `adshield-proto`, `adshield-filter` (slim), `adshield-dns` (WASM stubs) | `tokio` full net/rt, `rustls`, `memmap2`, `rusqlite`, `adshield-proxy`, `adshield-tls`, `adshield-flm`, OS bridges | `cfg(not(target_arch = "wasm32"))` + CI `RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib` |
| **iOS (`aarch64-apple-ios*`)** | `adshield` (no `desktop-bin`), `adshield-ffi`, `adshield-filter` (slim), `adshield-dns` (no `full-http`/`doq`) | `adshield-flm`, `adshield-proxy`, `adshield-tls`, `full-http` (`memmap2`, `blake3`, `ipnet`), `lol_html`, `quinn`, `rusqlite`, `http_proxy` | `[target.'cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))'.dependencies]` + physical split `adshield-ffi` vs `adshield-netext-ffi` + W2-B deletion of `http_proxy.rs` |
| **Android (`*-linux-android`)** | `adshield` (`android` JNI via `src/mobile_platform/`), `adshield-ffi`, `adshield-filter` (slim), `adshield-dns` | Desktop proxy/TLS/FLM/HTML deps; bloated `nsh-platform-android` features outside release profile | Same desktop target gate + `./scripts/build-android-vpn-jar.sh` + `doc/error.md` LTO/single-ABI release settings |
| **NSH `.nsh/rust/describe` probe** | `adshield` default features (`[]`) | `nsh-platform-{macos,linux,windows}` (`desktop-bin` feature), `desktop-updater` | `desktop-bin` kept out of `default` features in [Cargo.toml](../../Cargo.toml) |
| **Desktop (`macos`/`windows`/`linux`)** | Full desktop stack (`adshield-flm`, `adshield-proxy`, `adshield-tls`, `full-http`) + optional `desktop-bin` / `desktop-updater` | Setuid binaries, hardcoded telemetry, implicit Root CA generation without Layer 2 wizard | Compile-time `cfg` + runtime Layer 1/2 consent gates |
| **macOS SysExt (`adshield-netext-ffi`)** | `adshield-proto`, `adshield-filter/full-http`, `adshield-dns` (`doh-h2,doq,dnscrypt,full-http`), `adshield-tls`, `adshield-proxy` | Reading `/Library/Application Support/com.adshield.app/ca` Root CA key, `nsh-core`/UI crates | App Sandbox + root container `SnapshotContainer` + 24h ephemeral Intermediate CA via XPC |

---

## 3. Module Boundaries & Ownership Map

### 3.1 Core Crates (`crates/*` — Owner: `@core-eng`)
| Crate | Responsibility | Post-Wave 2 Module Layout |
|---|---|---|
| `adshield-proto` | Zero-heavy-dep SSOT contracts & canonical pure utilities | `lib.rs`, `config.rs` (incl. `UpstreamProxy`, `DEFAULT_SYSTEM_PROXY_PORT`), `event.rs`, `flags.rs` (23 rule / 12 resource bits), `ipc.rs`, `util.rs` (`is_loopback_host`, `is_private_or_link_local`, `is_local_or_private_host`, `parse_authority_host_port`, `parse_socket_with_default_port`, `wildcard_glob_matches`, `wildcard_star_matches`, `hex_encode`, `hex_encode_upper`, `fnv1a_64`) |
| `adshield-filter` | Compact DNS `DomainTrie` (slim) + opt-in `full-http` parser, `ADSHSNAP` mmap snapshot, Smart Mirror, Safari/mobileconfig export | `lib.rs` (62 LOC façade), `rule.rs`, `full_rule.rs`, `network_rule.rs`, `engine.rs`, `snapshot.rs`, `trie.rs`, `mirror.rs`, `export.rs`, `presets.rs`, `error.rs`, `tests.rs` |
| `adshield-flm` | Desktop SQLite WAL pure-BYOL filter store, diff updates, `rules.stage.bin` snapshot compiler | `lib.rs`, `diff.rs` |
| `adshield-dns` | RFC 1035 wire codec (with `From<DnsBlockModeConfig>` SSOT), IPv4/IPv6 TUN UDP processor, cache, log store, DoH/DoT/DoQ/DNSCrypt/`sdns://`/SystemDefault upstreams, SVCB/ECH rewrite, `LocalDnsServer` | `lib.rs` (58 LOC façade), `wire.rs`, `packet.rs`, `cache.rs`, `log_store.rs`, `stamp.rs`, `svcb.rs`, `dnscrypt.rs`, `resolver.rs` (with `from_service_config`/`apply_service_config`), `upstream/{mod.rs, presets.rs, multi.rs, transport.rs, http_framing.rs}`, `server.rs`, `error.rs`, `tests.rs` *(dead `http_proxy.rs` deleted)* |
| `adshield-tls` | `LazyConfigAcceptor` TLS 1.3 MITM, two-stage async verifier (OCSP/CT/CRLite/EV), 3-layer CA isolation, optional `ech-aws-lc`, bounded RFC 9001 PQ QUIC Initial pre-reassembler | `lib.rs`, `ca.rs`, `acceptor.rs`, `verifier.rs`, `quic_initial.rs` |
| `adshield-proxy` | Two-pass `Peel -> Filter -> Wrap` pipeline, `ProxyPeelStage`, `AntiDpiWriter`, in-process DoH intercept, 10-stage HTTP/HTML/CSS/Scriptlet filter chain, LocalAPI, dynamic NE rule calculator | `lib.rs`, `peel.rs`, `pipeline/{mod.rs, tls_mitm.rs, http_session.rs}`, `filters/{mod.rs, stores.rs, stealth.rs}` (bounded `REMOVE_PARAM_REGEX_CACHE`), `rules_index.rs`, `content_transform.rs`, `antidpi.rs`, `scriptlets.rs`, `doh_intercept.rs`, `ne_rules.rs` |
| `adshield-ffi` | Mobile-only C-ABI + Android JNI bridge (`rlib`, `staticlib`, `cdylib`) | `lib.rs` (784 LOC C-ABI), `jni_bridge.rs` (324 LOC), `tests.rs` (627 LOC), `tests/ffi_privacy_integration.rs` |
| `adshield-netext-ffi` | macOS `NETransparentProxyProvider` staticlib: `FlowGate`, `SnapshotContainer`, `ReconfigStateMachine`, `quinn`+`h3` HTTP/3 MITM, panic-safe C-ABI | `lib.rs`, `c_abi.rs` (uses `ResolverConfig::from_service_config`/`apply_service_config`), `flow_gate.rs`, `snapshot_container.rs`, `reconfig.rs`, `h3_mitm.rs` (zero `.unwrap()`) |
| `adshield-macos-helper` | Minimal-privilege `SMAppService.daemon` root helper (zero setuid, zero telemetry) | `lib.rs`, `main.rs`, `ipc_server.rs`, `ca_store.rs`, `proc_resolver.rs`, `conn_reset.rs` |
| `adshield-nm` | Pure-Rust browser Native Messaging host (~1 MB) for isolated-world Chrome/Firefox/Edge MV3 extensions | `lib.rs`, `main.rs`, `protocol.rs`, `framing.rs`, `manifest.rs` |

### 3.2 App, Control Plane & Platform (`src/*` excl. UI/i18n, `platform/*`, `scripts/*` — Owner: `@app-eng`)
| Area | Responsibility | Post-Wave 3/4 Module Layout |
|---|---|---|
| `src/lib.rs` & `src/app_tests.rs` | `#[native_module]` registration, `App()` root component, window visibility & layout binding | `src/lib.rs` (239 LOC crisp root composition); unit tests extracted to `src/app_tests.rs` (1,269 LOC) |
| `src/control_plane/` | Authoritative `ControlPlaneBackend` lifecycle seam + shared `LocalDnsSlot` | `mod.rs` (`ControlPlaneBackend`, `LocalDnsSlot`, `create_backend`, `detect_preferred_tier`), `desktop_proxy.rs` (owns `DesktopProxyServer`, `LocalDnsSlot`, `system_proxy` activation/restore), `desktop_tun.rs`, `macos_netext.rs`, `headless_fake.rs` |
| `src/state/` | Reactive `AppController`, domain actions, UI view-models, persistence & FLM WAL | `mod.rs`, `protection.rs`, `filters.rs`, `settings.rs`, `activity_feedback.rs`, `persistence.rs` *(old `helpers.rs` deleted; `safe_subscription_cache_stem` shared across `persistence.rs` & `mobile_platform`; UI view-models `recommended_catalog_entries`, `classify_custom_rule`, `format_query_log_detail`, `is_tier1_netext`, `mobile_notif_permission_status`, `lockscreen_notif_guide_status`, `trigger_lockscreen_status_action` exposed)* |
| `src/system_proxy.rs` | Crash-safe macOS `networksetup` proxy takeover, backup/restore, `HeadlessSystemProxyFake` | Uses `adshield_proto::{UpstreamProxy, is_loopback_host}` and unified `restore_macos_protocol_proxy` |
| `src/mobile_platform/` | In-process Android `AdShieldVpnService` JNI bridge + system settings intents + iOS no-op fallbacks | `mod.rs` (352 LOC), `android/{mod.rs, vpn.rs, system_ui.rs}` (unified `dispatch_vpn_service_intent` & `launch_settings_detached`) |
| `src/desktop_shell.rs` & `src/logging.rs` | Tray, app menu, global hotkey, deep links (`adshield://`, `abp:`, `sdns:`), `tracing` + `os_log` | Cohesive single-purpose modules |
| `platform/android/` | Active `AdShieldVpnService.java` (703 LOC -> `libnsh.so`) vs dormant `.kt` files (977 LOC -> `libadshield_ffi.so`) | Pending Confirmation #1 in [ADR.md](ADR.md) |
| `platform/macos/` | `AppBridge/` ObjC ARC, `NetworkExtension/` Swift shell, `LaunchDaemons/`, `SafariExtension/`, `BrowserExtension/` | `AdShieldTransparentProxyProvider.swift:314-355` scheduled for Phase 4 NE rule C-ABI wiring |

### 3.3 UI & Localization (`src/ui/*`, `src/i18n/` — Owner: `@ui-eng`)
| Area | Responsibility | Post-Wave 4 Module Layout |
|---|---|---|
| `src/ui/{theme,icons,motion}.rs` | Design System SSOT: tonal `Palette` (incl. `MODAL_SCRIM`, `ON_NEUTRAL`, `SWITCH_TRACK_OFF`), `Space`, `Radius`, `Type`, `modal_shell`, `pill_choice_button`, `chip_button`, `toggle_row`, `action_button_busy`, SVG glyphs, adaptive motion | Zero Tailwind hex strings (`bg-[#...]`), dead UI symbols deleted |
| `src/ui/{protection,filters,activity,feedback,nav}.rs` & `src/ui/settings/` | Pure declarative NSH views + progressive disclosure | `settings.rs` split into `src/ui/settings/{mod,general,dns,desktop,mobile_privacy}.rs` (236–534 LOC each); 4 modals share `theme::modal_shell`; `updates_card` swapped `badge` bug fixed; `"ON"`/`"OFF"` localized; zero `adshield_dns`/`adshield_filter`/`adshield_proto`/`NotificationPermission`/`local://` or inline colors outside `theme.rs`/`icons.rs` |
| `src/i18n/` | Compile-time exhaustive `Lang::{En, ZhHans, ZhHant, Ja, Ko}` translations (`384` surviving methods) | `src/i18n/{mod,protection,filters,activity,settings,desktop,notices,modals_mobile}.rs` (split inherent `impl Lang` blocks; 19 dead methods + 2 obsolete `preset_*` stubs deleted) |

---

## 4. State Ownership & Dataflow Map

```mermaid
flowchart LR
    UI["src/ui/* (Pure Views)<br/>consumes Signals & AppController view-models"]
    CTRL["AppController (src/state/*)<br/>Reactive Signals + Domain Actions + Consent Gates"]
    CP["ControlPlaneBackend (src/control_plane/*)<br/>Canonical Lifecycle Boundary + LocalDnsSlot"]
    CORE_D["Desktop Data Plane<br/>DesktopProxyServer + LocalDnsServer + system_proxy"]
    CORE_NE["macOS Tier 1 SysExt<br/>adshield-netext-ffi + adshield-macos-helper"]
    CORE_M["Mobile Data Plane<br/>mobile_platform/ (Android JNI) / iOS HostBridge"]
    STORE["Persistence<br/>NSH Storage (UI prefs) + adshield-flm (SQLite WAL) + Mobile Cache"]

    UI -->|"actions"| CTRL
    CTRL -->|"Signals + view-models"| UI
    CTRL -->|"persist / restore / stage_desktop_snapshot"| STORE
    CTRL -->|"apply_config / reload_snapshot / prepare_proxy_sync / prepare_local_dns_toggle / stop"| CP
    CP --> CORE_D
    CP --> CORE_NE
    CP --> CORE_M
```

**Enforced State Ownership Invariants**:
1. **UI (`src/ui/*`)** owns zero domain logic, zero URL/rule parsing, zero persistence, and zero raw crate imports from `adshield-filter` / `adshield-dns` / `adshield-proto` (aside from `theme.rs`/`icons.rs` design tokens).
2. **State (`src/state/*`)** owns reactive NSH `Signal`s, persistence orchestration, consent/validation workflows, and UI view-models; every domain submodule owns its own pure helpers (no `helpers.rs` grab-bag).
3. **Control Plane (`src/control_plane/*`)** owns live runtime lifecycle (`DesktopProxyServer`, `LocalDnsSlot`, `system_proxy`, macOS Tier 1 adapter, TUN Fake-DNS, headless fake) behind `ControlPlaneBackend`.
4. **Core Crates (`crates/*`)** own pure domain engines with `adshield-proto` as single schema and shared utility SSOT.

---

## 5. Twelve-Dimension Governance Matrix (Post-Wave 4)

| # | Dimension | Post-Wave 4 Status |
|---|---|---|
| 1 | **UI / Design System** | SSOT unified in `theme.rs` (`Radius`, `Type`, `Palette::MODAL_SCRIM`, `ON_NEUTRAL`, `SWITCH_TRACK_OFF`, `modal_shell`, `pill_choice_button`, `chip_button`, `toggle_row`, `action_button_busy`); `updates_card` swapped `badge` bug fixed; 100% `App.test.tsx` selectors preserved |
| 2 | **Domain Logic** | UI domain leaks moved to `src/state/*` view-models; dead `adshield-dns::http_proxy` deleted; modifier splitting unified in `adshield-filter` |
| 3 | **API / Contracts** | `BlockMode` <-> `DnsBlockModeConfig` and `ResolverConfig::from_service_config`/`apply_service_config` unified (`c_abi.rs` dropped `block_mode` bug fixed) |
| 4 | **State / Dataflow** | `AppController` drives runtime lifecycle through `ControlPlaneBackend` + `LocalDnsSlot`; `src/state/helpers.rs` dissolved |
| 5 | **Storage / Cache** | `stage_desktop_snapshot` wired into `recompile_local_engine` + `reload_snapshot`; `safe_subscription_cache_stem` shared across desktop/mobile |
| 6 | **Config / Env** | Workspace deps hoisted (`Cargo.toml`); `.workspace = true` enforced; `persistence.rs` `wasm32` warning fixed (`0` warnings) |
| 7 | **Error / Retry** | Zero non-test `.unwrap()` in `h3_mitm.rs`; unified `parse_validated_sdns_stamp`, `fetch_subscription_for_url`, and `apply_vpn_status_update` |
| 8 | **Logging / Observability** | `tracing` + `os_log` pipeline intact; `apply_remove_params_to_uri` hot-path regex compilation fixed via bounded `REMOVE_PARAM_REGEX_CACHE` |
| 9 | **Auth / Permissions** | Layer 1/2 consent gates, `audit_token` XPC, `0700`/`0600` CA boundary intact; `NotificationPermission` branching moved out of UI into `AppController` |
| 10 | **Naming / Boundaries** | Monoliths cleanly split: `upstream/`, `filters/`, `pipeline/`, `adshield-ffi/{lib,jni_bridge,tests}`, `src/app_tests.rs`, `src/mobile_platform/`, `src/i18n/`, `src/ui/settings/` |
| 11 | **Shared Utils** | `adshield-proto::util` provides single canonical `is_loopback_host`, `is_private_or_link_local`, `parse_authority_host_port`, `wildcard_*`, `hex_encode*`, `fnv1a_64` |
| 12 | **Tests / Build / CI** | Enforced via `tests/architecture_guards.rs` (6 guards) and hardened `.github/workflows/ci.yml` (`wasm32 -D warnings`, `adshield-filter --no-default-features`, `adshield-ffi`); Pending Confirmation items tracked in `ADR.md` |
