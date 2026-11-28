# AdShield Architecture Refactoring Task Pool

> **Execution Rule**: Every batch must form a **closed loop** (implement canonical replacement -> migrate 100% of callers -> delete legacy code -> verify tests/clippy/wasm/E2E). No batch may leave parallel paths or unowned helper files behind.

---

## Priority Overview

- **P0 (Structural SSOT & Dead/Broken Path Elimination)**: Workspace dep skew, delete dead `adshield-dns::http_proxy`, unify `BlockMode`/`ResolverConfig` SSOT (fixes `c_abi.rs` dropped `block_mode`), fix `persistence.rs:4` wasm32 warning, route `AppController` through `ControlPlaneBackend`, fix `filters.rs:1240` per-request regex compile, fix `settings.rs:2088-2110` swapped `badge` colors.
- **P1 (Deep Modules, Cohesion & De-Duplication)**: Dissolve `src/state/helpers.rs`, unify duplicated host/loopback/glob/hex/`sdns`/GitHub/JNI helpers, split core & app monoliths (`upstream.rs`, `adshield-ffi`, `adshield-proxy/{filters,pipeline}.rs`, `mobile_platform.rs`, `src/lib.rs` inline tests), modularize `src/i18n.rs` -> `src/i18n/`, unify `src/ui/*` design tokens & modal/pill/row components while preserving 100% of `App.test.tsx`.
- **P2 (Platform Cleanup & Enforceable Architecture Guards)**: Resolve Pending Confirmation Android `.kt` split-brain, wire macOS `AdShieldTransparentProxyProvider.swift` NE rules to `adshield_proxy::ne_rules`, add automated architecture guards (`tests/architecture_guards.rs` / `scripts/check-architecture.py`).

---

## Wave 2 — Core Crates & Workspace Hygiene (`@core-eng`, coordinated with `@app-eng` for import flips)

### Batch W2-A [P0]: Workspace Cargo.toml & Dependency/Feature SSOT
- **Owner**: `@core-eng`
- **Targets**:
  - `Cargo.toml`
  - `crates/adshield-{dns,proxy,tls,netext-ffi,macos-helper,ffi,filter,flm,nm,proto}/Cargo.toml`
- **Actions**:
  1. Pin `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` in `[workspace.dependencies]`.
  2. Align `jni` version (`0.21` vs `0.22`) per ADR-004 / Pending Confirmation #2.
  3. Switch `{ path = "../adshield-dns" }` and `{ path = "../adshield-filter" }` in `adshield-proxy` & `adshield-netext-ffi` to `.workspace = true`.
  4. Deduplicate `tokio` in `crates/adshield-dns/Cargo.toml`.
- **Deletion Targets**: Redundant inline dependency version specs and duplicate `tokio` declaration.
- **Verify**: `cargo check --workspace --all-features && cargo check -p adshield-filter --no-default-features && cargo check -p adshield-ffi`.

### Batch W2-B [P0]: Delete `adshield-dns::http_proxy` & Canonicalize Host/Authority/Glob/Hex Utils
- **Owner**: `@core-eng` (coordinate caller import update in `src/` with `@app-eng`)
- **Targets**:
  - **Delete**: `crates/adshield-dns/src/http_proxy.rs` (`1,143` LOC)
  - Update `crates/adshield-dns/src/lib.rs`, `crates/adshield-proxy/src/{lib,peel,rules_index}.rs`, `crates/adshield-dns/src/{resolver,upstream,stamp}.rs`, `crates/adshield-tls/src/ca.rs`, `crates/adshield-netext-ffi/src/flow_gate.rs`, `crates/adshield-macos-helper/src/ca_store.rs`, `crates/adshield-filter/src/{rule,snapshot}.rs`
- **Actions**:
  1. Migrate `UpstreamProxy` (or unify with `adshield_proto::OutboundProxyConfig`) and `DEFAULT_SYSTEM_PROXY_PORT` out of `adshield-dns::http_proxy`.
  2. Delete `crates/adshield-dns/src/http_proxy.rs` and its `pub mod http_proxy` / `pub use` in `adshield-dns/src/lib.rs` (removes proxy leakage from mobile `adshield-ffi`).
  3. Centralize `is_loopback_host` / `is_private_or_link_local` / `parse_authority_host_port` / `wildcard_glob_matches` / `hex_encode` into canonical lowest-layer helpers (respecting IPv6 brackets and `.localhost`).
- **Deletion Targets**: `crates/adshield-dns/src/http_proxy.rs`, 3x duplicate loopback checks, 4x duplicate host:port parsers, duplicate `path_glob_matches` (`flow_gate.rs:309-334`), 3x duplicate hex encoders, hand-rolled base64url if `base64` workspace dep is available in `adshield-dns` (or keep zero-dep where needed for WASM).
- **Verify**: `cargo test -p adshield-dns -p adshield-proxy -p adshield-tls -p adshield-netext-ffi --all-features && cargo check -p adshield-ffi`.

### Batch W2-C [P0]: Config & Enum SSOT (`adshield-proto` <-> `adshield-dns`)
- **Owner**: `@core-eng`
- **Targets**:
  - `crates/adshield-proto/src/config.rs`
  - `crates/adshield-dns/Cargo.toml`, `crates/adshield-dns/src/{wire,resolver,upstream}.rs`
  - `crates/adshield-netext-ffi/src/c_abi.rs` (`L90-103, 164-176`)
- **Actions**:
  1. Unify `DnsBlockModeConfig` <-> `BlockMode` conversion (`From` / `TryFrom` or single canonical type).
  2. Add canonical `ResolverConfig::from_service_config(&ServiceConfig)` / `apply_service_config(&mut self, &ServiceConfig)` so every field (`adblock_block_mode`, `hosts_block_mode`, `blocked_response_ttl_secs`, `optimistic_cache`, `strip_ech_param`, etc.) maps in one place.
  3. Replace manual field copying in `crates/adshield-netext-ffi/src/c_abi.rs` (fixing the bug where `block_mode` was silently dropped).
- **Deletion Targets**: Ad-hoc field-by-field `ResolverConfig` struct literals in `c_abi.rs` and manual `BlockMode` match arms in callers.
- **Verify**: Add/run test verifying `block_mode` propagates through `NetExtEngine::apply_config` in `adshield-netext-ffi`.

### Batch W2-D [P1]: Core Monolith Splits, Hot-Path Regex Fix & `.unwrap()` Removal
- **Owner**: `@core-eng`
- **Targets**:
  - `crates/adshield-proxy/src/filters.rs` (`1,418` LOC -> fix `L1240` per-request `Regex::new`, split `har.rs`, `local_stores.rs`, `stealth.rs`)
  - `crates/adshield-proxy/src/pipeline.rs` (`1,111` LOC -> split TLS MITM vs HTTP session handling)
  - `crates/adshield-dns/src/upstream.rs` (`1,893` LOC -> `upstream/{mod,protocol,presets,multi,transport,http_framing}.rs`)
  - `crates/adshield-dns/src/lib.rs` (`1,522` LOC -> move `L62-1522` tests to `tests/` or `lib_tests.rs`)
  - `crates/adshield-dns/src/resolver.rs` (`1,147` LOC -> decompose `resolve_wire_with_origin` and extract host/fallback helpers)
  - `crates/adshield-ffi/src/lib.rs` (`1,735` LOC -> split `jni_bridge.rs` and tests)
  - `crates/adshield-filter/src/{lib,rule,full_rule,snapshot}.rs` (move `lib.rs` `623` LOC inline tests, unify modifier splitting & HTTP token extraction)
  - `crates/adshield-netext-ffi/src/h3_mitm.rs:320,384` (replace `.unwrap()` with error propagation)
- **Verify**: `cargo test --workspace --all-features && cargo clippy --workspace --all-targets --all-features -- -D warnings`.

---

## Wave 3 — App, State, Control Plane & Platform (`@app-eng`)

### Batch W3-A [P0]: `src/state/` Cleanup, `wasm32` Warning Fix & `helpers.rs` Dissolution
- **Owner**: `@app-eng`
- **Targets**:
  - `src/state/persistence.rs:4` (gate `HashSet` import cleanly for `wasm32` + desktop)
  - **Delete**: `src/state/helpers.rs` (`928` LOC) after migrating functions to owning modules:
    - `persistence.rs`: `parse_persisted_state`, `load_persisted_state`
    - `settings.rs`: `summarize_dns_stamp`, `default_upstream_id_for_lang`, `default_upstream_id_for_locale` + shared `apply_sdns_stamp` parser
    - `filters.rs`: subscription URL/name/fetch/mirror/compile/export/conflict helpers + unified GitHub mirror candidate fetch loop (replacing 3x+5x duplication)
    - `activity_feedback.rs`: `status_toast_duration_ms` + desktop updater helpers
    - `protection.rs`: `percent_decode_simple` (only used by `protection.rs:476,514`)
    - `mod.rs`: `detect_platform`, `clear_error_on_edit`, `fnv1a_64` + unified `vpn.status` transition handler (replacing `L1244-1276` vs `L1302-1332`)
- **Deletion Targets**: `src/state/helpers.rs`, duplicated `sdns` parsing, duplicated GitHub candidate loops, duplicated `vpn.status` handlers.
- **Verify**: `RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib` (0 warnings!) + `cargo test --lib`.

### Batch W3-B [P0]: Route Runtime Lifecycle Through `ControlPlaneBackend` & Proxy Cleanup
- **Owner**: `@app-eng`
- **Targets**:
  - `src/control_plane/{mod,desktop_proxy,macos_netext,desktop_tun,headless_fake}.rs`
  - `src/state/{mod,protection,filters,persistence}.rs`
  - `src/system_proxy.rs` (`1,013` LOC)
- **Actions**:
  1. Refactor `ControlPlaneBackend` so `DesktopProxyBackend` owns `DesktopProxyServer`, `LocalDnsServer`, and `system_proxy` activation/restore coordination (preserving `Registry::fake("system_proxy", ...)` contract for `App.test.tsx`).
  2. Wire `AppController` (`protection.rs`, `filters.rs`, `persistence::stage_desktop_snapshot`) to drive runtime start/stop/reconfig/reload via `ControlPlaneBackend` instead of holding parallel raw server refs.
  3. Remove `system_proxy.rs:399` `is_loopback_host` duplicate (reuse core helper from W2-B) and deduplicate `restore_macos_system_proxy` (`L804-849`).
  4. Update `UpstreamProxy` / `DEFAULT_SYSTEM_PROXY_PORT` imports after W2-B deletes `adshield-dns::http_proxy`.
- **Deletion Targets**: Bypassed server management fields in `AppController`, duplicate `is_loopback_host`, 3x repeated `networksetup` restore blocks.

### Batch W3-C [P1]: `mobile_platform.rs` Deduplication, `src/lib.rs` Test Extraction & Platform Cleanup
- **Owner**: `@app-eng`
- **Targets**:
  - `src/mobile_platform.rs` (`1,692` LOC -> split `android/{mod,vpn,system_ui}.rs`, deduplicate 7x `Intent`/`startService` JNI helpers, reuse canonical `safe_subscription_cache_stem`)
  - `src/lib.rs` (`1,507` LOC -> extract `L238-1507` inline tests into `tests/` or `src/app_tests.rs`)
  - `platform/android/` (execute Pending Confirmation #1 decision on `.kt` files)
  - `platform/macos/NetworkExtension/AdShieldTransparentProxyProvider.swift` (`L314-355`: wire dynamic NE rules from `adshield-netext-ffi` instead of hardcoded `0.0.0.0:0` / `0.0.0.0:443`)

---

## Wave 4 — UI Design System, Logic Isolation & i18n Modularization (`@ui-eng`)

### Batch W4-A [P1]: `src/i18n/` Modularization & Dead Key Deletion
- **Owner**: `@ui-eng`
- **Targets**:
  - **Replace** `src/i18n.rs` (`6,037` LOC) -> `src/i18n/{mod,protection,filters,activity,settings,notices,modals_mobile,desktop}.rs`
  - Update `src/ui/filters.rs:643,672` to use `row.name` / `row.description` directly instead of `preset_title` / `preset_description`
- **Deletion Targets**: 19 unused `pub [const] fn` methods + 2 obsolete `preset_title` / `preset_description` pass-through stubs.
- **Invariant**: Preserve `crate::i18n::{AppLanguage, Lang, detect_system_lang, resolve_locale_tag}`, compile-time exhaustive `match self` on all 5 locales, and 100% of `App.test.tsx` text assertions.

### Batch W4-B [P0/P1]: Design System SSOT (`theme.rs`, `icons.rs`, `motion.rs`)
- **Owner**: `@ui-eng`
- **Targets**:
  - `src/ui/{theme,icons,motion}.rs`
- **Actions**:
  1. Add `Palette::MODAL_SCRIM`, `Palette::ON_NEUTRAL` (replacing `protection.rs:509`), `Radius`, `Type` tokens, `modal_shell`, `pill_choice_button` / `chip_button`, `toggle_row`, and `action_button_busy` (or `.busy()` support on `icon_action_button`).
  2. Replace Tailwind magic hex strings in `theme.rs:635` with `Palette` tokens.
- **Deletion Targets**: `icons.rs:158` (`ICON_CHEVRON_UP`), `motion.rs:523` (`status_echo_scale`), `theme.rs:27` (`Space::TIGHT`), `theme.rs:928` (`format_count_u64`).

### Batch W4-C [P0/P1]: UI Screen Deduplication, Bug Fix & Domain Logic Isolation
- **Owner**: `@ui-eng` (coordinate thin `AppController` view-model helpers with `@app-eng` if needed)
- **Targets**:
  - `src/ui/{feedback,settings,filters,protection,activity,nav}.rs`
- **Actions**:
  1. **Bug Fix [P0]**: `src/ui/settings.rs:2088-2110` (`updates_card`) — fix swapped `fg` and `bg` passed to `badge(...)`.
  2. Localize `"ON"` / `"OFF"` in `settings.rs:1514-1518`.
  3. Migrate 4 duplicated modals in `feedback.rs` (`L100-712`) to `theme::modal_shell(...)`.
  4. Migrate 5 inline pill/chip builders (`settings.rs` 4x, `protection.rs` 1x) and duplicated `desktop_integration_card` toggle rows + reset/danger rows to canonical `theme.rs` builders; break `settings.rs` (`2,187` LOC) into coherent sub-modules or sections if helpful without churn.
  5. Remove domain logic leaks from `src/ui/*`: `RECOMMENDED_LIST_CATALOG` filtering (`filters.rs:494`), `r.url.starts_with("local://")` (`filters.rs:723`), custom-rule syntax classification (`filters.rs:876`), `NotificationPermission` branching (`protection.rs:1138`), and direct `adshield_dns`/`adshield_filter`/`adshield_proto` formatting in `activity.rs` / `settings.rs`.
- **Invariant**: Preserve 100% of `App.test.tsx` `id:` selectors, `label:` selectors, layout breakpoints (`760pt`, `900pt`, `1440pt`), and copy.

---

## Wave 5 — Enforceable Architecture & Final Full Verification (`@verifier`)

### Batch W5-A [P2]: Automated Architecture Guards & Full Matrix Gate
- **Owner**: `@verifier`
- **Targets**:
  - `tests/architecture_guards.rs` and/or `scripts/check-architecture.py` (wired into `.github/workflows/ci.yml`)
- **Guards to Enforce**:
  1. `adshield-ffi` / `wasm32` / `iOS` / `Android` dependency graph must NEVER pull `adshield-proxy`, `adshield-tls`, `adshield-flm`, `lol_html`, `rusqlite`, or `quinn`.
  2. `src/ui/*` must not import `adshield_filter::RECOMMENDED_LIST_CATALOG` or call `starts_with("local://")`, and must contain zero non-token `hsla(...)` / `AdaptiveColor::rgb(...)` literals outside `theme.rs`.
  3. Zero non-test `.unwrap()` in `crates/adshield-netext-ffi`, `crates/adshield-macos-helper`, `crates/adshield-proxy`.
  4. Deleted parallel artifacts (`crates/adshield-dns/src/http_proxy.rs`, `src/state/helpers.rs`) stay absent.
- **Final Verification Gate**:
  - `cargo test --workspace --all-features`
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib`
  - `cargo check -p adshield-filter --no-default-features && cargo check -p adshield-ffi`
  - `./scripts/build-android-vpn-jar.sh`
  - `nsh test` (`App.test.tsx`)
