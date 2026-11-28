# AdShield Architecture Refactoring Progress & Baseline Metrics

> **Branch**: `refactor/arch-de-entropy`  
> **Working Directory**: `/Users/xxww/Code/REPO/adshield-arch-refactor`  
> **Last Updated**: Wave 1 Complete (Read-Only Audit + Baseline Verification)

---

## 1. Baseline Codebase Metrics (Wave 1)

### 1.1 Rust Workspace Breakdown (`65,217` total Rust LOC across `102` `.rs` files)

| Crate / Module Group | Files | Total LOC | Max File LOC | Largest File |
|---|---:|---:|---:|---|
| `src/i18n.rs` | 1 | 6,037 | 6,037 | `src/i18n.rs` |
| `src/ui/*` | 10 | 8,923 | 2,187 | `src/ui/settings.rs` |
| `src/state/*` | 7 | 6,854 | 1,495 | `src/state/mod.rs` |
| `src/control_plane/*` | 5 | 681 | 321 | `src/control_plane/desktop_tun.rs` |
| `src/*.rs` (excl. `i18n.rs`, `ui`, `state`, `control_plane`) | 6 | 5,655 | 1,692 | `src/mobile_platform.rs` |
| `crates/adshield-dns` | 15 | 10,853 | 1,893 | `crates/adshield-dns/src/upstream.rs` |
| `crates/adshield-filter` | 12 | 7,657 | 1,314 | `crates/adshield-filter/src/snapshot.rs` |
| `crates/adshield-proxy` | 11 | 6,941 | 1,418 | `crates/adshield-proxy/src/filters.rs` |
| `crates/adshield-tls` | 6 | 2,800 | 713 | `crates/adshield-tls/src/verifier.rs` |
| `crates/adshield-netext-ffi` | 7 | 2,291 | 644 | `crates/adshield-netext-ffi/src/c_abi.rs` |
| `crates/adshield-ffi` | 2 | 2,116 | 1,735 | `crates/adshield-ffi/src/lib.rs` |
| `crates/adshield-macos-helper` | 6 | 1,284 | 453 | `crates/adshield-macos-helper/src/ipc_server.rs` |
| `crates/adshield-flm` | 2 | 1,137 | 910 | `crates/adshield-flm/src/lib.rs` |
| `crates/adshield-nm` | 5 | 1,034 | 674 | `crates/adshield-nm/src/protocol.rs` |
| `crates/adshield-proto` | 5 | 954 | 452 | `crates/adshield-proto/src/config.rs` |
| **Rust Total** | **102** | **65,217** | **6,037** | `src/i18n.rs` |

### 1.2 E2E Tests, Platform Bridges & Scripts (`4,931` LOC across `20` measured files)

| Area | Files | Total LOC | Max File LOC | Notes |
|---|---:|---:|---:|---|
| `App.test.tsx` | 1 | 1,119 | 1,119 | 11 NSH E2E test cases (iOS/Android/Desktop/Web) |
| `platform/macos/*` | 9 | 1,021 | 389 | `AdShieldTransparentProxyProvider.swift`, `AppBridge`, `SafariExtension`, `BrowserExtension` |
| `platform/ios/*` | 3 | 787 | 390 | `PacketTunnelProvider.swift`, `AdShieldHostBridge.swift`, `ContentBlockerRequestHandler.swift` |
| `platform/android/java/...` | 4 | 1,680 | 703 | Active `AdShieldVpnService.java` (`703`) + dormant `.kt` (`977`, Pending Confirmation #1) |
| `scripts/*.sh` | 4 | 324 | 150 | `package-macos-full.sh` (`150`), `build-all.sh` (`115`), `build-android-vpn-jar.sh` (`52`), `build-mobile.sh` (`7`) |

---

## 2. Verification Baseline (Wave 1, Verified by `@verifier` #10)

| Check | Status | Timing | Exact Result / Notes |
|---|---|---|---|
| `cargo test --workspace --all-features` | **PASS** | `13.72s` | 32 suites (21 unit/integration + 11 doc-test), **128 passed, 0 failed, 0 ignored** |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **PASS** | `2.50s` | 0 warnings |
| `RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib` | **FAIL** | `20.35s` | 1 error (`-D unused-imports`): `src/state/persistence.rs:4:5` (`use std::collections::HashSet;`) |
| `cargo check -p adshield-filter --no-default-features` | **PASS** | `0.49s` | Slim mobile/WASM graph clean |
| `cargo check -p adshield-ffi` | **PASS** | `1.30s` | Mobile FFI graph clean (currently still compiles dead `adshield-dns::http_proxy` module) |
| `./scripts/build-android-vpn-jar.sh` | **FAIL (Env)** | `0.30s` | Local host lacks `javac` and `ANDROID_HOME`/`ANDROID_SDK_ROOT`; covered on CI `ubuntu-24.04` |
| `nsh test` (headless) | **PASS** | `97.60s` (warm) | **46 passed, 0 failed** (35 `src/lib.rs` unit tests + 11 `App.test.tsx` specs) |

---

## 3. Structural Debt Snapshot (Targets for Waves 2–5)

| Debt Metric | Wave 1 Baseline | Target |
|---|---:|---|
| Dead parallel proxy module (`crates/adshield-dns/src/http_proxy.rs`) | `1,143` LOC (`0` prod callers) | `0` LOC (deleted in W2-B) |
| Grab-bag state helper (`src/state/helpers.rs`) | `928` LOC | `0` LOC (dissolved in W3-A) |
| `ControlPlaneBackend` active callers in `src/state/*` | `0` (bypassed) | 100% lifecycle routed via `ControlPlaneBackend` (W3-B) |
| Duplicated `is_loopback_*` / host:port / glob / hex utils | `3x` / `4x` / `4x` / `3x` | `1x` canonical each |
| `wasm32 -D warnings` errors | `1` (`persistence.rs:4`) | `0` (W3-A) |
| Config propagation bugs (`c_abi.rs` dropped `block_mode`) | `1` | `0` (W2-C) |
| Hot-path per-request `Regex::new` (`filters.rs:1240`) | `1` | `0` (W2-D) |
| Non-test `.unwrap()` in `h3_mitm.rs` | `2` (`L320, L384`) | `0` (W2-D) |
| UI `badge` swapped `(fg, bg)` bug (`settings.rs:2088-2110`) | `1` | `0` (W4-C) |
| Unused `src/i18n.rs` methods + obsolete `preset_*` stubs | `19` + `2` | `0` (W4-A) |
| Automated architecture guard suite | None | `tests/architecture_guards.rs` / `scripts/check-architecture.py` (W5-A) |

---

## 4. Wave Log

| Wave | Scope | Status | Key Outputs / Notes |
|---|---|---|---|
| **Wave 1** | Governance & 12-dimension baseline audit (`@architect`, `@verifier` #10, `@core-eng` #9, `@app-eng` #7, `@ui-eng` #8) | **Completed** | Created [ARCHITECTURE_MAP.md](ARCHITECTURE_MAP.md), [TASK_POOL.md](TASK_POOL.md), [ADR.md](ADR.md), [PROGRESS.md](PROGRESS.md); surfaced 3 Pending Confirmation items in `ADR.md`. |
| **Wave 2** | Core crates & `Cargo.toml` SSOT (`@core-eng`) | Pending | Batches `W2-A`..`W2-D` |
| **Wave 3** | `src/state/`, `control_plane/`, `system_proxy.rs`, `mobile_platform.rs` (`@app-eng`) | Pending | Batches `W3-A`..`W3-C` |
| **Wave 4** | `src/i18n/`, `src/ui/` design system & logic isolation (`@ui-eng`) | Pending | Batches `W4-A`..`W4-C` |
| **Wave 5** | Enforceable architecture guards & full verification matrix (`@verifier`) | Pending | Batch `W5-A` |
