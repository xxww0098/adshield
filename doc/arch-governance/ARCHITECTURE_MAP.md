# AdShield architecture map

The workspace builds an on-device DNS filter, a desktop proxy, mobile VPN extensions and browser companions. A fresh install has an empty blocklist and protection requires consent. HTTPS inspection has a separate opt-in. The mobile DNS engine, WebAssembly build and privileged desktop processes have different dependency and data budgets.

## Direct workspace dependencies

Arrows point from consumer to dependency. This is the union of target-specific normal dependencies. To inspect a particular product, scope `cargo tree --locked -p PACKAGE --target TARGET -e normal,build` to its package and target. The workspace test build enables features from several products at once.

```mermaid
flowchart BT
    PROTO["adshield-proto<br/>(all platforms / WASM)<br/>contracts + util + UpstreamProxy"]
    FILTER["adshield-filter<br/>default: slim | opt-in: full-http"]
    DNS["adshield-dns<br/>default features: empty | opt-in: doh-h2, doq, dnscrypt, full-http"]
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
    TLS --> PROTO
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

## Ownership and change locations

| Concept or state | Owner and interface | Consumers and durability |
|---|---|---|
| Consent, selected upstream, subscription metadata, user rules, preferences | `src/state/mod.rs` defines `PersistedState`; `persistence.rs` loads, migrates and saves `adshield_state_v1` | NSH storage across launches. Controllers project settings into runtime config. A pending deep link, a permission request or an observed VPN status is session state. |
| Screens, localized strings, component appearance | `src/ui/` renders controller actions and signals. Shared colors, layout primitives, icons and motion live in `theme.rs`, `icons.rs` and `motion.rs`. `src/i18n/` owns five locales. | Desktop, compact mobile and headless hosts use the same Rust views. NSH selectors and accessibility labels are exercised by `App.test.tsx`. |
| Service settings, status, filtering events, IPC and flags | `adshield-proto::{ServiceConfig, RuntimeStatus, FilteringEvent}` and its IPC types | Desktop backends, native messaging and the extension consume versioned or serde-compatible data. Resolver-specific defaults and UI consent defaults have different callers. |
| Filter syntax, evaluation, snapshots and exports | `adshield-filter::{FilterEngine, FilterEngineBuilder}`; optional `full-http` adds full rules and snapshots | DNS/mobile/WASM consume the slim engine. Desktop uses the full feature set. Safari and encrypted DNS profiles are generated exports. |
| Subscription bodies and active rule generation | `src/state/filters.rs` coordinates fetching and mirror selection. `src/state/rules.rs` compiles and installs each rule revision. `adshield-flm::FilterListManager` owns desktop SQLite WAL data and compiled snapshots. | FLM records desktop edits and the pending NSH projection together. Mobile caches retain per-source files. NetExt verifies and swaps its snapshot. Signed sandbox accessibility is tracked in the task pool. |
| DNS answers, TTLs, transport failures and activity | `adshield-dns::DnsResolver`, `wire`, `upstream`, `DnsCache` and `QueryLogStore` | DNS/TUN, proxy and inspector share the resolver. Cache and activity are in memory. An explicit query-log opt-out governs domain retention. |
| Local listeners and desktop system-proxy ownership | `ControlPlaneBackend` selects the desktop/NetExt/TUN or headless implementation. `LocalDnsSlot` owns the optional DNS listener. `system_proxy` owns desktop backup/restore. | The app displays observed status. On macOS the Rust bridge calls `AppBridge/ProxyPreferences.m` for SystemConfiguration preference transactions. Desktop TUN includes the Fake-DNS allocation foundation. |
| HTTP proxy and HTTPS inspection | `adshield-proxy::DesktopProxyServer` and its pipeline; `adshield-tls` owns certificate handling and verification | Desktop backends and NetExt. The privileged macOS helper owns its root key and checks the caller identity. The sandboxed extension consumes staged state and the intermediate certificate. |
| Mobile VPN lifecycle and host messages | `src/mobile_platform/`, the Android service, and iOS `AdShieldHostBridge.swift` / `TunnelCommands.swift` arbitrate native requests and status | Java loads the embedded NSH Android engine. Kotlin and iOS use the standalone FFI engine. iOS App Group files supply Packet Tunnel and Safari Content Blocker extensions. |
| Browser commands and native process boundaries | `adshield-nm` owns message framing and handling. The two browser extension packages target their own host APIs. `adshield-netext-ffi` owns the macOS data-plane C ABI. | Native messaging, XPC and mobile C/JNI are public process boundaries. Keep wire keys, symbols, permission checks and error codes compatible. |
| Logging and platform settings | `src/logging.rs` owns log paths, opt-in disk logging and Apple log routing. `nsh.json` describes app permissions, packaging and host capabilities. | Runtime `ADSHIELD_FILE_LOG` and `ADSHIELD_LOG_DIR` affect diagnostics. System permission prompts, entitlements and signing belong to each host. |
| Toolchain and verification | Root `Cargo.toml` owns workspace versions/features. CI runs Rust, WASM, headless NSH and native bridge checks. Release and `scripts/` build platform packages. | Reproduce an isolated target graph before changing shared features. See [progress](PROGRESS.md) for locally exercised targets and release-only checks. |

## Data flow

```mermaid
flowchart LR
    UI[NSH screens and shell] -->|actions| State[AppController]
    State -->|read and save| Prefs[NSH preferences]
    State -->|sources| Store[FLM or mobile file cache]
    Store -->|compile rules| Engine[FilterEngine]
    State -->|preferences and engine| Resolver[DnsResolver]
    Resolver -->|observed activity| UI
    State -->|config and staged snapshot| CP[Desktop control plane]
    CP --> Desktop[Proxy or macOS extension]
    State -->|config and ordered VPN commands| Host[Mobile platform bridge]
    Host --> Tunnel[Mobile tunnel]
```

## Contracts for parallel changes

- Change rule interpretation in the filter engine and verify both the slim and full builds. DNS transport, wire synthesis and cache eviction belong to the DNS crate.
- Change a preference at its owner, then follow persistence, runtime projection and the consuming host. Distinguish requested mobile protection from the OS-confirmed tunnel state.
- Preserve both JNI generations and the public empty preset sentinel. Separate apps and existing consumers depend on them. The NSH subscription cache drops invalid filename characters and caps IDs at 96; standalone FFI state uses an underscore replacement. A common file mapping would require a storage migration.
- Preserve the desktop-only dependency gates, WebAssembly sync-only Tokio, Layer 2 consent and mobile memory budget. Use platform tests for OS callbacks and host build checks for ABI/linkage.

The [decision records](ADR.md) explain retained alternatives. The [task pool](TASK_POOL.md) lists observed deviations and their disposition.
