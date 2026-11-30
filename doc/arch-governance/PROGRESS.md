# AdShield Architecture Refactoring Progress & Baseline Metrics

## Current governance cycle

Branch `architecture/governance` starts with `a7d2429`, a local snapshot of the 110 modified tracked files and 13 new files above release `c579f68`. The snapshot is the comparison point for governance commits. The original checkout and its index remain available to its owner.

The baseline has 249 tracked files, 131 Rust source files and 11 workspace packages. `cargo fmt --all -- --check` and `cargo test --locked --workspace --all-features` passed (195 tests). The dependency map uses Cargo metadata across targets. Symbol traces were checked against source, including the partially indexed Android native test macro. Historical figures below apply to their original waves.

- Local listener lifecycle. The backend now owns the server and its address together. The abandoned-start regression failed on the baseline and passed for cancellation, replacement and stop after the change. Independent review traced all three backend adapters.

- Cache eviction. Two deterministic tests failed on the original implementations and pass after the fix. Independent review checked explicit expiry, optimistic stale reads, replacement and capacity for both caches.

- Test storage. A read-only path check failed on the baseline. It passes with the isolated store. Independent review traced NSH registry initialization through fake installation and app mount. The first workspace baseline was taken before this fix and its effect on pre-existing application data cannot be reconstructed.

- NSH app fixtures. One test engine covers all twelve constructions. Independent review checked the resize case and intrinsic sizing. All 24 app tests passed.

- Subscription links. Native and ABP entry points share validation and confirmation. The mounted app test covers alias precedence, empty and invalid inputs, and cancellation. Independent review checked that unknown ABP actions return before query decoding.

- DNS wire. Both public synthesis functions share one encoder. A fixed A response and a matrix of address families, empty answers, negative SOA, recursion flags and TTLs match the baseline. Independent review checked malformed input and packet sizing.

- Architecture guards. Cargo supplies workspace membership and resolved package identities. Typed TOML checks shared dependency declarations across root, target, build and development tables. Seven mobile and WASM product trees verify the slim feature boundary in the existing CI test job. Independent review also covered renamed crates, the exact Tokio exception and Android ARMv7.

- Rule edits. The first-import generation test failed on the baseline. Import, toggle, user override, deletion, undo and reset now publish their current generation. In-memory SQL rejection, a genuine NSH quota refusal, an explicitly read-only NSH backend, and a failed file rename exercise rollback and recovery. Independent review also identified same-URL download races, delayed reset callbacks and a lost reset when the next edit followed a failed preference save. These now have ownership checks or regression coverage.

- macOS snapshot handoff. A real staged-file test rotates the stage during delivery and verifies which generation the recipient opens. A stale descriptor and a rejected delivery preserve the prior counters. Independent review found that cold startup must avoid rewriting source membership. Signed sandbox reachability and extension activation still require a packaged host.

- Verdict projection. The DNS crate maps a filter decision to its log outcome and rule attribution in one place. Domain and proxy queries still record once. Offline URL inspection and quiet reinspection keep their prior telemetry behavior. Independent review verified pause handling, explicit exceptions and unmatched allows.

- Snapshot generation. A forced rename failure demonstrated that the old compiler recorded an undelivered generation. Three independent SQLite connections now publish in generation order. A deferred-constraint test forces failure after rename and confirms that a retry rebuilds from the committed database. The compiler verifies borrowed bytes and reads list bodies one at a time.

- Rule ownership. `src/state/rules.rs` owns the writable rule revision, compilation, resolver installation and desktop HTTP projection. Subscription actions, local imports, user rules and undo all use this owner. A custom rule now compiles once. A mounted form test confirms that an invalid expression preserves its input and its own error while retaining an independent subscription error.

- CI documentation. Four broken Rustdoc links surfaced during the workspace documentation build. CI now checks formatting and denies broken API references. The desktop adapter documentation also resolves on WebAssembly.

### Verification of the integrated worktree

The code through `c2729cc` was checked on Apple Silicon. The worktree has 250 tracked files and 132 Rust files. Cargo metadata confirms all 26 edges in the architecture diagram and an acyclic union of normal and build dependencies across the 11 workspace packages.

| Check | Observed result |
|---|---|
| `cargo test --locked --workspace --all-features` | 205 passed across 34 test and doc-test invocations, zero failed or ignored. The baseline passed 195. |
| `nsh test` | 87 passed, including 18 TypeScript application scenarios. The runner also executes Rust tests included in the workspace count. |
| Formatting, Clippy, API docs | `cargo fmt --all -- --check` and workspace Clippy across all features and targets with `-D warnings` passed. Workspace Rustdoc and the WASM app docs both passed with broken intra-doc links denied. |
| Build and dependency isolation | The strict WASM app check, no-default-features filter build and standalone FFI host build passed. Seven resolved Cargo graphs covered the web app and mobile app/FFI on iOS arm64, Android arm64 and Android ARMv7. |
| Native fixture tests | The Swift VPN command-order test, Android Java/JNI race test and the unprivileged macOS private-preferences rollback test passed. Android JAR compilation used the repository's SDK stubs. |
| macOS release tooling | The NetExt static library with `ech-aws-lc`, helper and native messaging host built in release mode. The Swift provider type-checked and linked to an arm64 Mach-O. With a macOS 13 deployment target, the local SDK linker still reported one BLAKE3 NEON object marked for macOS 27.2. Compatibility on the oldest supported macOS requires a clean release build and a run there. |
| Mobile native cross-builds | The arm64 iOS simulator build stopped in the native dependency build because the iPhone Simulator SDK is absent. The Android build stopped because its NDK clang is absent. The Rust targets themselves are installed. |
| Isolation and test tooling | The original checkout's worktree content matched the baseline tree `8697b14e` and its index matched the original release tree `52269802`. The host toolchain occasionally warned that optional debug stripping via `rust-objcopy` could not locate its LLVM library. The relevant verification commands exited successfully. |

The signed extension activation, its sandbox file access, the privileged macOS preferences commit branch and on-device mobile VPN behavior require their respective host environments. The current results cover isolated fixtures and unsigned compilation. The initial baseline test predates the user-storage isolation change. No prior snapshot exists from which to establish any effect on pre-existing app data.

### Commit index

| Change | Commit |
|---|---|
| Current architecture and baseline | `b69f471` |
| Cancellable DNS listener ownership | `8ffdea8` |
| DNS and ECH cache eviction | `dd93f70` |
| Host and unit-test storage isolation | `85faeba` |
| NSH measurement fixtures | `5cd913b` |
| Subscription link validation and consent | `ba8a1c8` |
| Shared DNS wire encoder | `c081c4c` |
| Cargo and target dependency contracts | `c69b993` |
| Durable rule edits and preference recovery | `de37c7d` |
| Verified file handoff to macOS | `5424023` |
| Verdict attribution | `4097f03` |
| Concurrent snapshot publication | `fb167e6` |
| Rule module ownership and form failure handling | `bdeaf34` |
| Formatting and API link checks in CI | `c2729cc` |

### Earlier waves

> **Branch**: `refactor/arch-de-entropy`  
> **Working Directory**: `/Users/xxww/Code/REPO/adshield-arch-refactor`  
> **Last Updated**: Wave 5 Finalized (Waves 1–5 Completed & Verified)

---

## 1. Baseline vs. Post-Refactor Rust Codebase Metrics

- **Wave 1 Baseline**: `102` `.rs` files, `65,217` total Rust LOC, largest file `src/i18n.rs` (`6,037` LOC); `5` files exceeded `1,500` LOC (`src/i18n.rs`, `src/ui/settings.rs`, `crates/adshield-dns/src/upstream.rs`, `crates/adshield-ffi/src/lib.rs`, `src/mobile_platform.rs`, `src/ui/protection.rs`, `crates/adshield-dns/src/lib.rs`, `src/lib.rs`).
- **Post-Wave 5**: `127` `.rs` files, `64,567` total Rust LOC (`27,940` `src/` + `36,213` `crates/` + `414` `tests/`), **zero** files `> 2,000` LOC remain (largest: `src/state/filters.rs` at `1,714` LOC).

| Crate / Module Group | Baseline Files / LOC | Post-Refactor Files / LOC | Post-Refactor Max File LOC | Largest File |
|---|---:|---:|---:|---|
| `src/i18n*` | 1 / 6,037 | 8 / 5,681 | 1,296 | `src/i18n/modals_mobile.rs` |
| `src/ui/*` | 10 / 8,923 | 14 / 8,816 | 1,553 | `src/ui/protection.rs` |
| `src/state/*` | 7 / 6,854 | 6 / 6,680 | 1,714 | `src/state/filters.rs` |
| `src/control_plane/*` | 5 / 681 | 5 / 1,190 | 330 | `src/control_plane/desktop_proxy.rs` |
| `src/mobile_platform*` | *(in root `src/`)* | 4 / 1,607 | 588 | `src/mobile_platform/android/system_ui.rs` |
| `src/*.rs` (excl. subdirs) | 6 / 5,655 | 6 / 3,966 | 1,269 | `src/app_tests.rs` |
| `crates/adshield-dns` | 15 / 10,853 | 19 / 9,719 | 1,459 | `crates/adshield-dns/src/tests.rs` |
| `crates/adshield-filter` | 12 / 7,657 | 13 / 7,614 | 1,303 | `crates/adshield-filter/src/snapshot.rs` |
| `crates/adshield-proxy` | 11 / 6,941 | 15 / 7,015 | 821 | `crates/adshield-proxy/src/rules_index.rs` |
| `crates/adshield-tls` | 6 / 2,800 | 6 / 2,765 | 713 | `crates/adshield-tls/src/verifier.rs` |
| `crates/adshield-netext-ffi` | 7 / 2,291 | 7 / 2,288 | 621 | `crates/adshield-netext-ffi/src/c_abi.rs` |
| `crates/adshield-ffi` | 2 / 2,116 | 4 / 2,116 | 784 | `crates/adshield-ffi/src/lib.rs` |
| `crates/adshield-macos-helper` | 6 / 1,284 | 6 / 1,276 | 453 | `crates/adshield-macos-helper/src/ipc_server.rs` |
| `crates/adshield-flm` | 2 / 1,137 | 2 / 1,137 | 910 | `crates/adshield-flm/src/lib.rs` |
| `crates/adshield-nm` | 5 / 1,034 | 5 / 1,034 | 674 | `crates/adshield-nm/src/protocol.rs` |
| `crates/adshield-proto` | 5 / 954 | 6 / 1,249 | 506 | `crates/adshield-proto/src/config.rs` |
| `tests/` (architecture guards) | 0 / 0 | 1 / 414 | 414 | `tests/architecture_guards.rs` |
| **Rust Total** | **102 / 65,217** | **127 / 64,567** | **1,714** | `src/state/filters.rs` |

---

## 2. Final Verification Matrix (Wave 5, Verified by `@verifier` #41)

| Check | Baseline (Wave 1) | Final (Wave 5) | Timing | Exact Result / Notes |
|---|---|---|---|---|
| `cargo test --workspace --all-features` | PASS (`128`) | **PASS** (`137`) | `3.72s` | 33 suites, **137 passed, 0 failed, 0 ignored** (incl. 6/6 in `tests/architecture_guards.rs`) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS (`0` warn) | **PASS** | `0.61s` | 0 warnings |
| `RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib` | **FAIL** (`1` err) | **PASS** | `0.28s` | **0 warnings** (`persistence.rs:4` fixed & enforced in CI) |
| `cargo check -p adshield-filter --no-default-features` | PASS | **PASS** | `0.12s` | Slim mobile/WASM graph clean & enforced in CI |
| `cargo check -p adshield-ffi` | PASS | **PASS** | `0.13s` | Clean & free of `http_proxy`, `adshield-proxy`, `adshield-tls`, `adshield-flm` |
| `nsh test` (headless) | PASS (`46`) | **PASS** (`53`) | `98.56s` | **53 passed, 0 failed** (36 `src/lib.rs` + 6 `tests/architecture_guards.rs` + 11 `App.test.tsx`) |
| `./scripts/build-android-vpn-jar.sh` | FAIL (Env) | **ENV BLOCKER** | `0.06s` | Local host lacks `javac` and `ANDROID_HOME`/`ANDROID_SDK_ROOT`; executed on CI `ubuntu-24.04` (`platform/android/libs` cleaned up) |

---

## 3. Structural Debt Resolution Summary

| Debt Metric | Wave 1 Baseline | Final (Wave 5) |
|---|---:|---:|
| Dead parallel proxy module (`crates/adshield-dns/src/http_proxy.rs`) | `1,143` LOC (`0` prod callers) | `0` LOC (deleted `W2-B`) |
| Grab-bag state helper (`src/state/helpers.rs`) | `928` LOC | `0` LOC (dissolved `W3-A`) |
| `ControlPlaneBackend` integration in `AppController` | `0` callers (bypassed) | Routed through `ControlPlaneBackend` + `LocalDnsSlot` (`W3-B`) |
| Duplicated `is_loopback_*` / host:port / glob / hex utils | `3x` / `4x` / `4x` / `3x` | `1x` canonical in `adshield-proto::util` (`W2-B`) |
| `wasm32 -D warnings` errors | `1` (`persistence.rs:4`) | `0` (`W3-A` + CI enforced `W5-A`) |
| Config propagation bugs (`c_abi.rs` dropped `block_mode`) | `1` | `0` (`W2-C` + regression test) |
| Hot-path per-request `Regex::new` (`filters.rs:1240`) | `1` | `0` (`W2-D` bounded cache + guard) |
| Non-test `.unwrap()` in `h3_mitm.rs` | `2` (`L320, L384`) | `0` (`W2-D` + guard) |
| UI `badge` swapped `(fg, bg)` bug (`settings.rs:2088-2110`) | `1` | `0` (`W4-C` fixed) |
| Unused `src/i18n.rs` methods + obsolete `preset_*` stubs | `19` + `2` | `0` (`W4-A`) |
| Automated architecture guard suite | None | `tests/architecture_guards.rs` (`6` guards) + `.github/workflows/ci.yml` (`W5-A`) |

---

## 4. Commit Log (`git log --oneline -n 10`)

```text
b0ac12b refactor(ui): migrate screens to theme SSOT, split settings/, isolate domain logic, fix badge colors
fedc489 refactor(ui,i18n): modularize src/i18n/ and establish theme.rs design system SSOT
a58d8fe refactor(control-plane): route runtime lifecycle via ControlPlaneBackend and split mobile_platform & app_tests
516e0e5 refactor(state): dissolve helpers.rs, deduplicate sdns/mirror/vpn handlers, fix wasm32 warning
d7eb9a3 refactor(core): decompose core monoliths, cache removeParam regexes, remove h3_mitm unwraps
5184dfa refactor(core): hoist workspace deps, delete adshield-dns::http_proxy, unify proto config & helpers
b13b7ac docs(arch): establish architecture map, task pool, ADRs, and baseline
3155d64 chore(baseline): snapshot current working tree for architecture de-entropy
949bdb0 fix(ci): verify AdShieldVpnService across all classes*.dex files and skip publish on cancel
aabc554 fix(android): align JNIEnv and JObject lifetimes in mobile_platform
```

*(Wave 5 files `tests/architecture_guards.rs`, `.github/workflows/ci.yml`, and updated `doc/arch-governance/*` are staged/working-tree ready for commit.)*

---

## 5. Resolved Decisions (Tracked in [ADR.md](ADR.md))

1. **Android Kotlin VPN Bridge (`977` LOC)**: Resolved (Retained) — standalone `libadshield_ffi.so` Kotlin client matching `crates/adshield-ffi/src/jni_bridge.rs` alongside active NSH APK `AdShieldVpnService.java` (`703` LOC).
2. **`jni` Crate Version Alignment**: Resolved (Retained dual `0.21.1` / `0.22.4`) — `nsh-platform-android 0.7.1` depends on `jni 0.21.1` while `adshield-ffi` uses `jni 0.22.4` (`with_env`).
3. **`BUILTIN_PRESETS` in `crates/adshield-filter/src/presets.rs`**: Resolved (Retained) — public pure-BYOL empty sentinel asserted by `filter_compliance.rs`, `src/app_tests.rs`, and `tests/architecture_guards.rs`.

---

## 6. Wave Log

| Wave | Scope | Status | Commits / Refs |
|---|---|---|---|
| **Wave 1** | Governance & 12-dimension baseline audit (`@architect`, `@verifier` #10, `@core-eng` #9, `@app-eng` #7, `@ui-eng` #8) | **Completed** | `b13b7ac` |
| **Wave 2** | Core crates & `Cargo.toml` SSOT (`W2-A`..`W2-D` by `@core-eng`, verified `#15`, `#18`) | **Completed** | `5184dfa`, `d7eb9a3` |
| **Wave 3** | `src/state/`, `control_plane/`, `system_proxy.rs`, `mobile_platform/` (`W3-A`..`W3-C` by `@app-eng`, verified `#22`, `#29`) | **Completed** | `516e0e5`, `a58d8fe` |
| **Wave 4** | `src/i18n/`, `src/ui/` design system & logic isolation (`W4-A`..`W4-C` by `@ui-eng` + `@app-eng`, verified `#32`, `#38`) | **Completed** | `fedc489`, `b0ac12b` |
| **Wave 5** | Enforceable architecture guards, CI hardening & governance finalization (`W5-A` by `@verifier` #41, docs by `@architect`) | **Completed** | `f956ff6`, `a6057fe` |
