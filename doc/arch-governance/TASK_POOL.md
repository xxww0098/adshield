# AdShield Architecture Refactoring Task Pool

## Current cycle

| Work item | Evidence and acceptance condition | State |
|---|---|---|
| NSH measurement fixtures | Ten Rust app fixtures implemented the same text engine with two measurement policies. All callers now select their original policy on one test engine. | Verified |
| Test data isolation | Cargo tests opened the app storage path; NSH registration initialized file logging before installing its fake. The data owner now isolates FLM, CA and logs for both test entry points. | Verified |
| Rule compilation ownership | One module installs revisions. Filter forms report their own validation failures and preserve pending user input. | Verified |
| Durable rule edits | FLM and the app used different input revisions. All edit, undo and refresh paths now publish committed inputs, with crash recovery for the NSH preference mirror. | Verified |
| FLM snapshot concurrency | One SQLite write transaction serializes source reads, allocation and stage replacement for each database. Concurrent connections and forced rename/commit failures are covered. | Verified |
| Signed extension reload | Cold startup and edits pass a pinned, verified file. Validate readability and responsiveness on a signed installation, including login without a visible window. If sandbox access fails, select read-only descriptor transfer or an entitled shared location with mixed-version coverage. | Signed deployment decision |
| Local DNS lifecycle | Three backends share a pending start; stopping or abandoning the request must release its reservation and keep stale callbacks from installing a listener. | Verified |
| DNS cache FIFO | Insert and prune rebuild the eviction queue independently; test expired entries and repeated reinsertion through the public cache. | Verified |
| DNS response synthesis | Blocking and rewrite build headers, records and negative SOA separately. Both public functions use one encoder. Golden bytes and equivalent policies across QTYPE, RCODE and TTL pass. | Verified |
| Verdict projection | URL, domain, proxy and rule-override paths reconstruct matched rule text and list IDs. One DNS projection now serves all four callers. Exception, unmatched, paused and silent inspection behavior is covered. | Verified |
| Subscription deep links | ABP and native routes repeat decoding, consent, list naming and error presentation. Verified per-scheme precedence, consent and missing inputs. | Verified |
| Architecture checks | Rust tests mirror Cargo membership/dependencies and hand-parse manifests. Cargo metadata enumerates all members. Typed manifests check inheritance and seven resolved product graphs check native-only dependencies and features. | Verified |

### Open acceptance and product decisions

| Item | Evidence needed to close |
|---|---|
| Signed macOS file transport | Verify actual installation from the app's stage directory using a signed app and extension. The legacy selector returns a Boolean. The app pins and verifies the current artifact, and a normally completed handoff unlinks its temporary name. A killed sender can leave that name on disk. Include sandbox read access, cleanup after interruption and launch latency in the release test before choosing a shared-container or read-only file-descriptor protocol. |
| Native host compatibility | Run the arm64 iOS simulator and Android NDK builds on SDK-equipped hosts. Exercise VPN lifecycle on a device and the privileged macOS commit branch in private preferences. Build and launch the signed macOS package on its minimum supported OS and resolve the local NEON deployment-target warning. |
| Existing public compatibility | The standalone Android bridge, both JNI major versions, old on-disk subscription IDs and the empty BYOL preset sentinel have real consumers. A future removal needs a consumer migration and compatibility decision. |

The earlier waves below remain as the decision history.

> **Execution Rule**: Every batch must form a **closed loop** (implement canonical replacement -> migrate 100% of callers -> delete legacy code -> verify tests/clippy/wasm/E2E). No batch may leave parallel paths or unowned helper files behind.

---

## Status Legend

- `[x]` **Completed & Verified** (`@verifier` passed full workspace + clippy + wasm32 + `nsh test`)
- `[ ]` **Pending / Blocked on Confirmation**

---

## Wave 2 — Core Crates & Workspace Hygiene (**Completed**)

### Batch W2-A [P0] `[x]`: Workspace Cargo.toml & Dependency/Feature SSOT
- **Owner**: `@core-eng` (Commit `5184dfa`, Verified `#15`)
- **Result**: Hoisted `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` to `[workspace.dependencies]`; switched `adshield-{dns,proxy,netext-ffi,tls,macos-helper}` and internal path deps to `.workspace = true`; deduplicated `tokio` and gated `tracing` to `not(wasm32)` in `crates/adshield-dns/Cargo.toml`. (`jni` `0.21` vs `0.22` deferred per Pending Confirmation #2.)

### Batch W2-B [P0] `[x]`: Delete `adshield-dns::http_proxy` & Canonicalize Shared Utils
- **Owner**: `@core-eng` + `@app-eng` import flip (Commit `5184dfa`, Verified `#15`)
- **Deleted**: `crates/adshield-dns/src/http_proxy.rs` (`1,143` LOC) and its `mod`/`pub use` exports; removed duplicated `is_loopback_*`, `parse_authority_host_port`, `wildcard_match`/`path_glob_matches`, and `hex_encode` copies across crates and `src/system_proxy.rs`.
- **Canonical Replacements**: Moved `UpstreamProxy` + `DEFAULT_SYSTEM_PROXY_PORT` into `adshield-proto::config`; created `crates/adshield-proto/src/util.rs`.

### Batch W2-C [P0] `[x]`: Config & Enum SSOT (`adshield-proto` <-> `adshield-dns`)
- **Owner**: `@core-eng` (Commit `5184dfa`, Verified `#15`)
- **Result**: Implemented `From<DnsBlockModeConfig>` / `From<BlockMode>` in `adshield-dns/src/wire.rs` and `ResolverConfig::{from_service_config, apply_service_config}` in `adshield-dns/src/resolver.rs`; migrated `crates/adshield-netext-ffi/src/c_abi.rs` (fixing dropped `adblock_block_mode`, `hosts_block_mode`, `blocked_response_ttl_secs`) + added regression test `netext_apply_config_propagates_dns_block_modes_and_ttl`.

### Batch W2-D [P1] `[x]`: Core Monolith Splits, Hot-Path Regex Fix & `.unwrap()` Removal
- **Owner**: `@core-eng` (Commit `d7eb9a3`, Verified `#18`)
- **Result**:
  - Eliminated per-request `Regex::new` in `crates/adshield-proxy/src/filters/stealth.rs` via bounded `REMOVE_PARAM_REGEX_CACHE` (`256` FIFO entries, `256 KiB` size limit) + unit test.
  - Replaced both non-test `.unwrap()` calls in `crates/adshield-netext-ffi/src/h3_mitm.rs` with error-safe `Result` / `if let Ok(...)` handling.
  - Deleted 1-line delegates `peel::is_loopback_name` and `rule::wildcard_matches`; unified `split_pattern_and_modifiers_unescaped`.
  - Split `adshield-dns/src/{lib.rs -> tests.rs, upstream.rs -> upstream/}`, `adshield-filter/src/{lib.rs -> tests.rs}`, `adshield-ffi/src/{lib,jni_bridge,tests}.rs`, and `adshield-proxy/src/{filters/,pipeline/}`.

---

## Wave 3 — App, State, Control Plane & Platform (**Completed**)

### Batch W3-A [P0] `[x]`: `src/state/` Cohesion, `wasm32` Fix & `helpers.rs` Dissolution
- **Owner**: `@app-eng` (Commit `516e0e5`, Verified `#22`)
- **Deleted**: `src/state/helpers.rs` (`928` LOC), duplicate `safe_subscription_cache_stem` in `mobile_platform.rs`, duplicate `fnv1a_64`, duplicate `sdns` & `vpn.status` & GitHub mirror candidate loops.
- **Result**: Fixed `src/state/persistence.rs:4` `wasm32` unused `HashSet` import (`0` warnings under `RUSTFLAGS="-D warnings"`); relocated all functions into owning domain modules (`persistence.rs`, `settings.rs`, `filters.rs`, `activity_feedback.rs`, `protection.rs`, `mod.rs`); extracted `parse_validated_sdns_stamp`, `fetch_subscription_for_url`, and `apply_vpn_status_update`.

### Batch W3-B [P0] `[x]`: Route Runtime Lifecycle Through `ControlPlaneBackend` & Proxy Cleanup
- **Owner**: `@app-eng` (Commit `a58d8fe`, Verified `#29`)
- **Result**:
  - `DesktopProxyBackend` now owns `DesktopProxyServer`, `LocalDnsSlot`, and `system_proxy` activation/restore coordination (preserving `Registry::fake("system_proxy", ...)`).
  - Extracted shared `LocalDnsSlot` in `src/control_plane/mod.rs` used by `DesktopProxyBackend`, `HeadlessControlPlaneFake`, and `MacOsNetExtBackend`.
  - Removed bypassed server fields from `AppController`; wired `apply_config`, `set_http_rules`, `stage_desktop_snapshot` + `reload_snapshot`, `prepare_proxy_sync`, `prepare_local_dns_toggle`, `install_exit_hooks`, and `stop` through `ControlPlaneBackend`.
  - Deleted dead `has_desktop_tun_device` in `desktop_tun.rs`; deduplicated `restore_macos_protocol_proxy` in `src/system_proxy.rs`.

### Batch W3-C [P1] `[x]`: `src/lib.rs` Test Extraction & `src/mobile_platform/` Cohesion
- **Owner**: `@app-eng` (Commit `a58d8fe`, Verified `#29`)
- **Result**: Extracted `src/lib.rs` inline tests (`238..1507`) into `src/app_tests.rs` (`src/lib.rs` now `239` LOC); replaced `src/mobile_platform.rs` (`1,692` LOC) with `src/mobile_platform/{mod.rs, android/{mod.rs, vpn.rs, system_ui.rs}}` and unified 5x VPN `Intent` JNI boilerplate into `dispatch_vpn_service_intent` + `launch_settings_detached`.

---

## Wave 4 — UI Design System, Logic Isolation & i18n Modularization (**Completed**)

### Batch W4-A [P1] `[x]`: `src/i18n/` Modularization & Dead Key Deletion
- **Owner**: `@ui-eng` (Commit `fedc489`, Verified `#32`)
- **Result**: Replaced `src/i18n.rs` (`6,037` LOC) with `src/i18n/{mod,protection,filters,activity,settings,desktop,notices,modals_mobile}.rs` (`5,681` LOC, `384` compile-time checked methods across all 5 locales); deleted 19 unused methods and 2 obsolete `preset_title`/`preset_description` stubs.

### Batch W4-B [P0/P1] `[x]`: Design System SSOT (`src/ui/theme.rs`, `icons.rs`, `motion.rs`)
- **Owner**: `@ui-eng` (Commit `fedc489`, Verified `#32`)
- **Result**: Added `Radius`, `Type`, `Palette::{MODAL_SCRIM, ON_NEUTRAL, SWITCH_TRACK_OFF}`, `modal_shell`, `pill_choice_button`, `chip_button`, `toggle_row`, and `action_button_busy`; removed Tailwind hex literals (`bg-[#...]`); deleted `Space::TIGHT`, `format_count_u64`, `ICON_CHEVRON_UP`, `status_echo_scale`.

### Batch W4-C [P0/P1] `[x]`: UI Screen Deduplication, Bug Fix & Domain Logic Isolation
- **Owner**: `@ui-eng` + `@app-eng` view-model helpers (Commit `b0ac12b`, Verified `#38`)
- **Result**:
  - Fixed swapped `(fg, bg)` passed to `badge(...)` in `src/ui/settings/general.rs` (`updates_card`); localized `"ON"`/`"OFF"` via `Lang::toggle_on_off`.
  - Migrated all 4 modals in `src/ui/feedback.rs` onto `theme::modal_shell` + `Palette::MODAL_SCRIM`.
  - Replaced monolithic `src/ui/settings.rs` (`2,187` LOC) with `src/ui/settings/{mod,general,dns,desktop,mobile_privacy}.rs` (`236`–`534` LOC each); migrated pills, chips, toggle rows, and `action_button_busy` onto `theme.rs` builders.
  - Added view-model helpers in `src/state/*` (`recommended_catalog_entries`, `SubscriptionRow::is_local_import`, `classify_custom_rule`, `format_query_log_detail`, `is_tier1_netext`, `mobile_notif_permission_status`, `lockscreen_notif_guide_status`, `trigger_lockscreen_status_action`) and removed all `adshield_dns`, `adshield_filter`, `adshield_proto`, `NotificationPermission`, `local://`, and inline color literals from `src/ui/*` (outside `theme.rs`/`icons.rs`), preserving 100% of `App.test.tsx`.

---

## Wave 5 — Enforceable Architecture & Final Full Verification (**Completed**)

### Batch W5-A [P2] `[x]`: Automated Architecture Guards, CI Hardening & Full Verification Matrix
- **Owner**: `@verifier` (Verified `#41`)
- **Targets**: `tests/architecture_guards.rs` (`414` LOC), `.github/workflows/ci.yml` (`49` LOC)
- **Result**: Implemented 6 fast structural guards enforcing crate/feature isolation, `.workspace = true` usage, anti-regression deletion checks, UI SSOT & layer separation, zero non-test `Regex::new` in `adshield-proxy`, zero non-test `.unwrap(` in `adshield-netext-ffi` & `adshield-macos-helper`, and pure-BYOL cold-start invariants; hardened `.github/workflows/ci.yml` with `RUSTFLAGS="-D warnings"` WASM check and isolated `adshield-filter --no-default-features` / `adshield-ffi` checks; verified full matrix (`137` workspace tests, `clippy`, `wasm32`, `53` `nsh test` checks).

---

## Resolved Decisions & Future Phase Scope (Tracked in [ADR.md](ADR.md))

- `[x]` **Pending #1 (Resolved — Retained)**: Retain Android Kotlin bridge (`AdShieldVpnService.kt` + `AdShieldHostBridge.kt` + `AdShieldNative.kt`, `977` LOC) as the standalone `libadshield_ffi.so` client matching `crates/adshield-ffi/src/jni_bridge.rs`, alongside active `AdShieldVpnService.java` (`703` LOC) for NSH APK builds.
- `[x]` **Pending #2 (Resolved — Retained)**: Keep `jni 0.21.1` (required by `nsh-platform-android 0.7.1`) and `jni 0.22.4` (`crates/adshield-ffi` `with_env` API) until `nsh-platform-android` upgrades to `jni 0.22`.
- `[x]` **Pending #3 (Resolved — Retained)**: Retain `BUILTIN_PRESETS` / `FilterPreset` / `preset_by_id` in `crates/adshield-filter/src/presets.rs` as the public pure-BYOL empty sentinel asserted by `filter_compliance.rs`, `src/app_tests.rs`, and `tests/architecture_guards.rs`.
- `[ ]` **Phase 4 Scope**: Wire `platform/macos/NetworkExtension/AdShieldTransparentProxyProvider.swift:314-355` dynamic NE rules via `adshield-netext-ffi` C-ABI.
