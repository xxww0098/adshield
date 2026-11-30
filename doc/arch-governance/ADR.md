# Architectural Decision Records (ADR) & Canonical Standards

## Review of the existing contracts

The current map covers the working snapshot above v0.0.5. The older wave records below document decisions at the time they were made. The Java and Kotlin services target separate libraries, the two JNI majors support those consumers, and the empty preset symbol is a public BYOL contract. The current cycle uses those decisions as its baseline.

### Local DNS listener ownership

A pending future holds a weak reference to the slot for its own start. Backend stop drops the slot and dropping the future releases the reservation. The running listener supplies its address. A generation counter and separate flags would still need cancellation cleanup. Existing backend action and status interfaces are preserved.

### DNS cache eviction

The response map owns freshness. FIFO compaction retains exactly the current insertion generation for every resident key, including stale answers that can still be served. Explicit pruning removes expired entries from the map first. The smaller ECH cache preserves insertion order on a fresh overwrite and releases its position on expiry. Sharing a cache implementation would mix these different lookup policies.

### Test host storage

Rust unit tests and the NSH headless host use in-memory FLM, ephemeral certificate handling and no application log directory. Explicit file tests operate on fixture directories. Module registration installs the log bridge without I/O; the mounted app configures logging after its host is known. This keeps metadata probes and reset actions out of user storage.

### Subscription link consent

Each scheme selects its own URL and display-name aliases. Both pass the decoded values to the same validator and consent prompt. A confirmed prompt invokes the existing subscription command.

### Rule edits and durable publication

A rule edit owns a proposed list selection, user rules and cheap references to source bodies. Compilation and storage succeed before the controller swaps its active inputs. Desktop FLM commits membership, changed bodies, user rules and a pending preference projection together. The existing NSH JSON stays readable. A revision receipt lets startup finish an interrupted cross-store save and lets a later acknowledgment clear only its own revision. This also preserves a reset followed by another edit during a host storage failure. Ordinary preference saves leave rule bodies untouched.

The native mobile VPN reads one atomic text file per ID. Mobile refresh keeps the successful files from a partially failed download batch and compiles that subset once. Newly created remote IDs include the source URL digest, while stored IDs and filenames remain valid. A request is current only while its subscription owns its token. A full reset commits an empty membership before removing mobile cache files.

### Desktop snapshot handoff

Cold startup on the selected macOS extension republishes the existing FLM contents. It does not reconstruct or delete a list on startup. FLM owns the default stage path. The app pins its atomically replaced file with a short-lived hard link, verifies its length, header, generation, count and digest, and sends that same file through the existing authenticated XPC selector. Failure preserves the prior status counters. The signed system extension must have read access to the file. Changing this boundary to transfer a file descriptor requires coordinated deployment and device acceptance.

### Snapshot generation and recovery

Connections targeting one FLM database reserve its write transaction before reading sources and keep it until publication completes. Memory and file compilation share verification and metadata registration. Competing writers can reach the existing SQLite busy timeout. The staged file is rebuildable. A failure between rename and SQLite commit can leave the file ahead of committed history. Readers publish only a returned, verified descriptor. Independent databases should have separate output paths.

> **Scope**: `adshield-arch-refactor` (branch `refactor/arch-de-entropy`)  
> **Principles**: SSOT · Canonical Implementation · Deep Modules · High Cohesion / Low Coupling · Locality of Change · Deletion over Accumulation · Enforceable Architecture.

---

## ADR-001: Single Canonical Desktop Proxy (`adshield-proxy`) — Delete `adshield-dns::http_proxy`

- **Status**: Implemented & Verified (Wave 2, Commit `5184dfa`, `#15`)
- **Context**:
  - `crates/adshield-dns/src/http_proxy.rs` (`1,143` LOC) defines `HttpFilterProxy` (single-request plain HTTP + `Connection: close`) and `UpstreamProxy` / `DEFAULT_SYSTEM_PROXY_PORT`.
  - `HttpFilterProxy::start` has **zero production callers**; `src/state/` already migrated to `adshield_proxy::DesktopProxyServer` (`crates/adshield-proxy/src/lib.rs`).
  - `crates/adshield-dns/src/lib.rs:9,54-56` still compiles `http_proxy` on all non-WASM targets, leaking dead proxy code into mobile `adshield-ffi` builds.
- **Decision**:
  1. Promote `OutboundProxyConfig` (in `adshield-proto`) or move `UpstreamProxy` + `DEFAULT_SYSTEM_PROXY_PORT` to a single canonical home (`adshield-proto` / `adshield-proxy` + `system_proxy`), eliminating cross-crate leakage into `adshield-dns`.
  2. **Delete** `crates/adshield-dns/src/http_proxy.rs` and its re-exports in `crates/adshield-dns/src/lib.rs`.
- **Consequences**: Removes >1,100 LOC of dead parallel proxy code and shrinks mobile `adshield-dns` / `adshield-ffi` compile surfaces.

---

## ADR-002: `ControlPlaneBackend` as the Canonical Runtime Lifecycle Boundary

- **Status**: Implemented & Verified (Wave 3, Commit `a58d8fe`, `#29`)
- **Context**:
  - `src/control_plane/` defines `ControlPlaneBackend` and 4 implementations (`DesktopProxyBackend`, `DesktopTunBackend`, `MacOsNetExtBackend`, `HeadlessControlPlaneFake`), plus `detect_preferred_tier`.
  - Currently `AppController` (`src/state/protection.rs`, `src/state/filters.rs`) completely bypasses `ControlPlaneBackend`, directly managing `http_proxy_server`, `local_server`, `tls_mitm_engine`, and `system_proxy`, while `ControlPlaneBackend` implementations are unused sync status stubs.
  - Note: NSH UI (`AppController`) runs on the reactive UI thread with `spawn(...)` async tasks, so blocking `#[async_trait]` across UI signals is unnecessary; the trait seam must support non-blocking command/apply semantics cleanly while preserving `Registry::fake("system_proxy", ...)` for `App.test.tsx`.
- **Decision**:
  1. Make `ControlPlaneBackend` (wrapped in an interior handle inside `AppController`) own the live runtime lifecycle for `DesktopSystemProxy` (`DesktopProxyServer` + `LocalDnsServer` + `system_proxy` activation/restore), `MacOsNetExt` (XPC / container staging), `DesktopTun`, and `HeadlessFake`.
  2. Route `AppController` start/stop/reconfigure/reload_snapshot calls (`protection.rs`, `filters.rs`, `persistence::stage_desktop_snapshot`) exclusively through the active `ControlPlaneBackend`, removing parallel lifecycle state from `AppController`.
- **Consequences**: Eliminates split-brain state between `AppController` fields and `ControlPlaneBackend`, wires `stage_desktop_snapshot` into active flow, and prepares Tier 1 macOS SysExt switching cleanly.

---

## ADR-003: Configuration & Enum SSOT (`adshield-proto` <-> `adshield-dns`)

- **Status**: Implemented & Verified (Wave 2, Commit `5184dfa`, `#15`)
- **Context**:
  - `BlockMode` (`adshield-dns/src/wire.rs:31-46`) duplicates `DnsBlockModeConfig` (`adshield-proto/src/config.rs:111-120`), requiring manual mapping in `src/state/mod.rs:1407-1415`.
  - `ResolverConfig` (`adshield-dns/src/resolver.rs:92-128`) duplicates ~12 fields of `DnsServiceConfig` (`adshield-proto/src/config.rs:125-156`). As a result, `crates/adshield-netext-ffi/src/c_abi.rs:90-103,164-176` manually copies fields and **silently omits** `adblock_block_mode` / `hosts_block_mode`.
  - `UpstreamProtocol` (`adshield-dns/src/upstream.rs`) and `IosDnsProtocol` (`adshield-filter/src/export.rs`) represent overlapping DNS transport metadata.
- **Decision**:
  1. Standardize conversion between `adshield_proto::{DnsBlockModeConfig, DnsServiceConfig, ServiceConfig}` and `adshield_dns::{BlockMode, ResolverConfig}` in a single canonical helper (`From` / `apply_service_config`), respecting `adshield-dns`'s optional dependency on `adshield-proto` (either `adshield-dns` depends on lightweight `adshield-proto` or provides a single feature-gated/trait conversion). *Note*: `adshield-proto` has zero heavy deps (`serde`, `thiserror`), so depending on `adshield-proto` from `adshield-dns` preserves WASM and mobile `<15 MiB` budgets cleanly!
  2. Update `c_abi.rs` and `src/state/` to use the canonical conversion so `adblock_block_mode` / `hosts_block_mode` and future fields cannot drift.
- **Consequences**: Fixes a real config propagation bug in macOS NetExt and removes manual field-by-field mapping boilerplate.

---

## ADR-004: Workspace Dependency & Feature Graph Hygiene

- **Status**: Implemented & Verified (Wave 2, Commit `5184dfa`, `#15`)
- **Context**:
  - `jni` has version skew (`"0.21"` in root `Cargo.toml:119` vs `"0.22"` in `crates/adshield-ffi/Cargo.toml`).
  - `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` are un-workspaced; `adshield-proxy` and `adshield-netext-ffi` use `{ path = ... }` instead of `.workspace = true`; `adshield-dns/Cargo.toml` declares `tokio` twice.
- **Decision**:
  1. Pin `base64`, `bytes`, `http`, `quinn`, `ring`, `zeroize` (and canonical `jni` once confirmed) in `[workspace.dependencies]` in root `Cargo.toml`.
  2. Convert all internal crate path dependencies to `<crate>.workspace = true`.
  3. Collapse duplicate `tokio` declarations and remove `http_proxy` from `adshield-dns`.
- **Consequences**: Eliminates duplicate crate compilation and version drift across workspace members.

---

## ADR-005: `src/state/` Domain Cohesion & `helpers.rs` Dissolution

- **Status**: Implemented & Verified (Wave 3, Commit `516e0e5`, `#22`)
- **Context**:
  - `src/state/helpers.rs` (`928` LOC) is a non-cohesive grab-bag spanning persistence, DNS stamp formatting, subscription fetching, rule compilation, export text, toast timing, and GitHub updater semver logic.
  - `src/state/` also repeats `sdns` parsing (`mod.rs`, `settings.rs`, `protection.rs`), GitHub mirror candidate loops (`filters.rs` 3x + `helpers.rs` 5x), and `vpn.status` transition handlers (`mod.rs` 2x).
  - `src/state/persistence.rs:4` has an un-gated `use std::collections::HashSet;` warning on `wasm32`.
- **Decision**:
  1. Dissolve `src/state/helpers.rs`: relocate each function into the owning domain module (`persistence.rs`, `settings.rs`, `filters.rs`, `protection.rs`, `activity_feedback.rs`, `mod.rs`), deleting `helpers.rs` completely.
  2. Extract single shared helpers for `sdns://` validation/application, GitHub Smart Mirror candidate execution, and `vpn.status` transition handling.
  3. Fix `persistence.rs:4` `cfg` gate for zero `wasm32` warnings (`RUSTFLAGS="-D warnings"`).

---

## ADR-006: `src/ui/` Design System SSOT, Logic Isolation & `src/i18n/` Modularization

- **Status**: Implemented & Verified (Wave 4, Commits `fedc489` + `b0ac12b`, `#32` & `#38`)
- **Context**:
  - `src/ui/*` (`8,923` LOC) contains duplicated modal scaffolds (`feedback.rs` 4x), pill/chip builders (`settings.rs` 4x, `protection.rs` 1x), toggle rows (`settings.rs`), inline scrims/colors/radii/typography, 4 dead symbols, a real color-swap bug (`settings.rs:2088-2110` `badge(fg, bg)`), and domain logic leaks (`RECOMMENDED_LIST_CATALOG`, `local://`, rule syntax classification, notification permission branching).
  - `src/i18n.rs` (`6,037` LOC) holds 405 methods in one file including 19 dead methods and 2 obsolete `preset_*` no-op stubs.
- **Decision**:
  1. Expand `src/ui/theme.rs` as strict Design System SSOT (`Palette::MODAL_SCRIM`, `Palette::ON_NEUTRAL`, `Radius`, `Type`, `modal_shell`, `pill_choice_button`, `toggle_row`, `action_button_busy`) and remove Tailwind magic strings (`theme.rs:635`) and dead UI helpers.
  2. Move URL-scheme, rule-type, catalog-filtering, and notification-permission logic out of `src/ui/*` into `src/state/*`.
  3. Fix `updates_card` swapped `badge` arguments (`settings.rs:2088-2110`) and localize `"ON"`/`"OFF"` (`settings.rs:1514-1518`).
  4. Convert `src/i18n.rs` into `src/i18n/{mod,protection,filters,activity,settings,notices,modals_mobile,desktop}.rs` using split `impl Lang` blocks (zero runtime overhead, 100% compile-time exhaustiveness), deleting the 19 unused methods and 2 `preset_*` stubs.
  5. **Hard Constraint**: Preserve 100% of `App.test.tsx` element IDs, accessibility labels, visible copy, navigation tabs, consent gates, and pure-BYOL behavior.

---

## ADR-007: Shared Network, Host, Glob & Cache-Stem Utility Canonicalization

- **Status**: Implemented & Verified (Waves 2–3, Commits `5184dfa` + `d7eb9a3` + `516e0e5`, `#15`, `#18`, `#22`)
- **Context**:
  - `is_loopback_*` is implemented 3 times (`http_proxy.rs:852`, `peel.rs:832`, `system_proxy.rs:399`) plus ad-hoc `.ip().is_loopback()` checks; `is_private_or_link_local` vs `is_local_or_private_host` diverge on `[]`/`.localhost`.
  - `parse_authority_host_port` is implemented 4 times (`http_proxy.rs`, `upstream.rs`, `stamp.rs`, `peel.rs`).
  - Glob/wildcard matching is duplicated 4 times (`adshield-filter/rule.rs`, `adshield-proxy/rules_index.rs`, `adshield-tls/ca.rs`, `adshield-netext-ffi/flow_gate.rs` — exact copy of `ca.rs`).
  - Hex encoding is duplicated 3 times (`ca.rs`, `ca_store.rs`, `snapshot.rs`).
  - `safe_subscription_cache_stem` is duplicated in `persistence.rs:14` and `mobile_platform.rs:521`.
- **Decision**: Consolidate each family into a single canonical utility in the lowest shared crate (`adshield-proto` for lightweight net/host/hex/glob helpers if zero-dep, or `adshield-filter`/`adshield-proxy` according to crate DAG) and delete all duplicates.

---

## ADR-008: Hot-Path Performance & Safety Hygiene

- **Status**: Implemented & Verified (Wave 2, Commit `d7eb9a3`, `#18`)
- **Context**:
  - `crates/adshield-proxy/src/filters.rs:1240` compiles `regex::Regex::new` inside per-request `apply_remove_params_to_uri`.
  - `crates/adshield-netext-ffi/src/h3_mitm.rs:320,384` uses `.unwrap()` in non-test production code.
- **Decision**:
  1. Cache/precompile regexes in `adshield-proxy` (e.g., `OnceLock`/compiled `HttpRuleIndex` or bounded cache) so zero regex compilation occurs per HTTP request.
  2. Replace `.unwrap()` in `h3_mitm.rs:320,384` with explicit error propagation (`H3MitmError`).

---

## Resolved Pending Decisions (Retained with Verified Constraints)

1. **Android Kotlin VPN Bridge (`platform/android/java/com/adshield/app/vpn/{AdShieldVpnService,AdShieldHostBridge,AdShieldNative}.kt`, `977` LOC)**:
   - **Status**: Resolved — **Retained**.
   - **Verified Constraint**: `crates/adshield-ffi/src/jni_bridge.rs` exports `Java_com_adshield_app_vpn_AdShieldNative_*` symbols specifically for `AdShieldNative.kt` + `AdShieldVpnService.kt` (`libadshield_ffi.so`), while `AdShieldVpnService.java` (`703` LOC) remains the active NSH APK embedded service (`libnsh.so`). Both target distinct integration surfaces and remain cleanly separated.
2. **`jni` Crate Version Alignment (`0.21` vs `0.22`)**:
   - **Status**: Resolved — **Retained dual versions (`0.21.1` / `0.22.4`)**.
   - **Verified Constraint**: `Cargo.lock` confirms `nsh-platform-android 0.7.1` pins `jni 0.21.1`, whereas `crates/adshield-ffi/src/jni_bridge.rs` uses the `jni 0.22.4` (`with_env`) API. Keep both until `nsh-platform-android` upgrades to `jni 0.22`.
3. **Pure-BYOL Empty Sentinel `BUILTIN_PRESETS` in `crates/adshield-filter/src/presets.rs`**:
   - **Status**: Resolved — **Retained**.
   - **Verified Constraint**: `BUILTIN_PRESETS` (`&[]`), `FilterPreset`, and `preset_by_id` serve as the public pure-BYOL empty sentinel asserted by `crates/adshield-filter/tests/filter_compliance.rs`, `src/app_tests.rs`, and `tests/architecture_guards.rs`.
