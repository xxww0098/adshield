# AdShield (`nsh + rust`) 本地化架构重设计方案

> 本文档基于对 [adguard-for-mac-analysis.md](/Users/xxww/Code/REPO/adshield/doc/adguard-for-mac-analysis.md)（2,587 行，含两轮逆向与运行期实测）及 AdShield 当前仓库源码、打包脚本与 CI 配置的全面审计，提出一套在 **`nsh + rust` 本地化基础上完整对标 AdGuard for Mac 功能、同时根治其安全与工程历史债务** 的目标架构设计。

---

## 1. 设计目标与本地化基线

### 1.1 功能对标范围
在 macOS 正式发行版（Tier 1）下实现与 AdGuard for Mac 等价的端到端能力，并在 macOS 本地开发模式（Tier 3）、Windows/Linux 桌面端与现有 iOS/Android/Web 端共享核心 Rust 引擎：
- **系统级透明流量接管**：`NETransparentProxyProvider` 按进程白名单精准拦截 TCP + UDP，支持 DNS 全进程生效、动态 NE 规则计算、与 FlClash / Surge / 企业代理及局域网路由器无缝共存。
- **全协议加密 DNS 引擎**：支持 `SystemDefault`、UDP/TCP、DoH (H1/H2/H3)、DoT、DoQ、DNSCrypt v2、`sdns://`、CNAME 解封装、SVCB/HTTPS 参数改写（剥离 `ech` / `h3`）、浏览器 DoH 就地代答、`$dnsrewrite`、DNS64、乐观缓存与负缓存。
- **HTTPS (TLS 1.3) 与 QUIC / HTTP/3 MITM**：上游两阶段异步证书校验（信任链 / OCSP / CT / CRLite / EV）、ECH 双腿机制、后量子 `X25519MLKEM768` 分片 QUIC Initial 兼容、本地短期中间 CA 现场签发叶子证书。
- **全语法内容与隐私过滤**：23 个规则类型位、12 个资源类型位、`$network` IP/CIDR、`$app`、10 级 HTTP 流过滤器（URL / 隐身与 AntiDPI / `$replace` / `$jsonprune` / `$xmlprune` / `$hls` / HTML 流式剪枝 / 纯 Rust Scriptlets + 浏览器侧 `ExtendedCss` 注入 / 本地家长控制 / 请求头改写）、百万级规则毫秒级热加载。
- **完整浏览器生态与桌面控制面**：原生 NSH 0.7 AppKit 控制面、Chrome/Firefox/Edge MV3 扩展 + `adshield-nm`、macOS Safari Web Extension & Content Blocker、实时富事件活动流与可选 HAR 抓包诊断。

### 1.2 必须坚守的 AdShield 既有本地化与合规契约
重设计不得破坏仓库现有 E2E（[App.test.tsx](/Users/xxww/Code/REPO/adshield/App.test.tsx)）与平台构建护栏：
1. **纯 BYOL（0 内置广告/追踪黑名单）**：首次启动内置拦截规则数严格为 `0`，由用户自行添加 HTTPS 订阅 URL（兼容 Smart GitHub Mirror）或导入本地文件/自定义规则；SSL 兼容性例外表与 DNS 本地回退域名表属于**兼容性放行名单**，内置为明文可查看、可编辑 JSON，不违背纯 BYOL 承诺。
2. **分层显式同意门禁**：
   - **Layer 1（默认零证书）**：任何拦截/代理激活前必须经过现有隐私披露同意弹窗；默认不安装 Root CA，仅启用全系统加密 DNS + `$network` IP + SNI/明文 HTTP 过滤 + Safari Content Blocker。
   - **Layer 2（显式开启 HTTPS MITM）**：弹出独立的高风险知情确认向导后，才由特权助手生成并安装本机唯一 Root CA。
3. **100% 本地化 & 零闭源遥测**：零 Sentry、零卸载外联上报、零默认云端安全浏览回传、零闭源 NetFilter SDK、零 setuid 二进制。
4. **全平台与 CI 防回归**：
   - 保持 iOS Network Extension `< 15 MiB` RAM 与 Android 单 ABI APK 体积护栏（[doc/error.md](/Users/xxww/Code/REPO/adshield/doc/error.md)）；
   - 保持 `wasm32-unknown-unknown` 零原生依赖编译通过；
   - 保持 [ci.yml](/Users/xxww/Code/REPO/adshield/.github/workflows/ci.yml) 在 `ubuntu-24.04` 上运行 `cargo test --workspace --all-features` 与 `cargo clippy --workspace --all-targets --all-features -- -D warnings` 全绿；
   - 避免桌面重型依赖进入 `.nsh/rust/describe` 元数据探测编译图，守住多平台 CI 耗时优化成果。

---

## 2. AdGuard for Mac 全组件 → AdShield (`nsh + rust`) 对照映射

| AdGuard for Mac 组件（[分析文档 Ch 2–3, 16](/Users/xxww/Code/REPO/adshield/doc/adguard-for-mac-analysis.md)） | AdShield (`nsh + rust`) 本地化替代 | 架构改进点 |
|---|---|---|
| `Adguard` 主应用（Swift UI，20 MB） | 根 crate `adshield`（NSH 0.7 Rust-root AppKit，无 JS VM） | 单套 Rust 响应式 UI 跨 8 平台，复用现有 `nsh test` E2E |
| `AdGuardFLM.framework`（Rust + SQLite） | `crates/adshield-flm`（Rust + `rusqlite` WAL，macOS 链系统 `libsqlite3`） | 根治 NSH `Storage` 5 MB 上限与重启丢失已拉取规则，坚守纯 BYOL |
| `network-extension.systemextension` + 双份 `AdguardCore`/`AGDnsProxy`/`Sentry` | `platform/macos/NetworkExtension`（极薄 Swift 壳）静态链接 `libadshield_netext.a` | 单静态库、零框架双份拷贝、零闭源 NetFilter SDK、零 Sentry |
| `AGDnsProxy.framework`（C++/ObjC++） | `crates/adshield-dns`（演进现有 RFC 1035 / DoH / DoT，补齐 DoQ / DNSCrypt / `sdns://` / SVCB / SystemDefault） | 进程内直派，消除回环自重定向套接字与 TCP `TIME_WAIT` 堆积 |
| `BoringSSL` + `ProtocolFilters` + `ngtcp2`/`nghttp3`/`nghttp2` + `libevent` | `crates/adshield-tls`（`rustls` + 可选 `ech-aws-lc` + `rcgen`）+ `crates/adshield-proxy`（`tokio` + `hyper`/`h2` + `quinn`/`h3` + `lol_html`） | 开源可控、内存安全、统一 Tokio 异步运行时 |
| `QuickJS`（`scriptlets.cpp`） | `adshield-scriptlets`（纯 Rust 模板与参数转义生成器）+ 浏览器侧按需注入 `ExtendedCss` 运行时 | root SysExt 零 JS 引擎攻击面，完整支持 Scriptlets 与过程式 CSS 隐藏 |
| `install_adguard` + `helper` + `XPCGate` + 4 个 setuid 工具（`tcpkill`/`connresolver`/`pac`/`tun-helper`） | 单一 `SMAppService.daemon`（`adshield-helper`，`BundleProgram`）+ SysExt 直连 `NEMachServiceName` | **零 setuid 二进制**、零 `XPCGate`、零 `CFBundleVersion` 锁死、零卸载云端上报 |
| `adguard-nm`（5.9 MB + Sentry） | `crates/adshield-nm`（纯 Rust，~1 MB，直连 SysExt `NEMachServiceName`） | UI 关闭时浏览器扩展仍完全可用，零遥测 |
| `AdGuard Assistant.appex` + `adguard_service` | `platform/macos/SafariExtension`（Content Blocker + Safari Web Extension，经 `nsh.json` `macos.extensions` 打包） | 经 App Group + SysExt XPC 同步状态，省去独立 `adguard_service` 进程 |
| `AdGuardLoginHelper.app` | 已有 NSH `launch_at_login`（[desktop_shell.rs](/Users/xxww/Code/REPO/adshield/src/desktop_shell.rs#L72)，底层 `SMAppService.mainApp`） | 已内置，零额外 Helper.app |
| `Sparkle.framework` / `restart_adguard` | 已有可选 `desktop-updater` feature（[Cargo.toml](/Users/xxww/Code/REPO/adshield/Cargo.toml#L66)）+ NSH `Application.restart()` | 零外部 ObjC 更新框架，移动/商店构建自动裁剪 |

---

## 3. 总体进程、权限、Entitlements 与 IPC 拓扑

```mermaid
flowchart TB
    subgraph CLIENTS["本机应用与浏览器"]
        ALLOW_APP["白名单过滤应用<br/>Safari / Chrome / Firefox / Electron 等"]
        OTHER_APP["非白名单应用<br/>curl / git / ssh / 系统服务"]
        MV3["Chrome / Firefox / Edge 扩展<br/>(Manifest V3 隔离世界)"]
        SAFARI["macOS Safari Web Extension<br/>& Content Blocker (.appex)"]
    end

    subgraph USER["用户态 · 登录会话（非特权）"]
        MAIN["AdShield 主应用 (NSH 0.7 AppKit + Rust)<br/>• 原生 UI / Tray / 菜单 / DeepLink (adshield:/abp:/sdns:)<br/>• adshield-flm (SQLite WAL 规则库 + 差异更新 + rules.stage.bin 编译)<br/>• AppBridge (.m, ARC): OSSystemExtensionManager / NETransparentProxyManager / SMAppService / NSXPCConnection"]
        NM["adshield-nm (纯 Rust ~1 MB)<br/>Browser Native Messaging Host"]
        USER_DATA[("~/Library/Application Support/com.adshield.app/<br/>flm.sqlite · rules.stage.bin · userscripts")]
        MAIN --- USER_DATA
    end

    NE["macOS NetworkExtension / sysextd / SCDynamicStore"]

    subgraph ROOT_SANDBOX["root · App Sandbox（面向网络数据面）"]
        SYSEXT["com.adshield.app.network-extension.systemextension<br/>• 极薄 Swift NETransparentProxyProvider:<br/>  handleNewFlow (TCP) + handleNewUDPFlow (UDP)<br/>• 静态链接 libadshield_netext.a:<br/>  - FlowGate (三道闸 + Fail-Closed + Per-Datagram UDP 分流)<br/>  - ProxyPeelStage (剥离 HTTP CONNECT / SOCKS5 入站代理封装)<br/>  - adshield-dns (进程内直派 UDP/TCP/DoH/ECH，零强制监听端口)<br/>  - adshield-proxy (Peel→Filter→Wrap 管线 + 10 级流过滤器 + 虚拟域 LocalAPI)<br/>  - adshield-tls (rustls + 可选 ech-aws-lc + 两阶段异步验签 + PQ QUIC Initial 重组)<br/>• 导出 NEMachServiceName: $(TeamID).com.adshield.app.netext"]
        SE_ROOT[("/var/root/.../SysExt Container/ (root 独占)<br/>rules.&lt;gen&gt;.bin (不可变只读 mmap) + config.bin<br/>→ 开机无主应用独立自启，零 SIGBUS / TOCTOU")]
        SYSEXT --- SE_ROOT
    end

    subgraph ROOT_HELPER["root · 非沙盒最小特权守护进程 (SMAppService.daemon, 零 setuid)"]
        HELPER["adshield-helper (纯 Rust)<br/>Contents/Library/LaunchDaemons/com.adshield.app.helper.plist<br/>(BundleProgram = Contents/MacOS/adshield-helper)<br/>MachService: $(TeamID).com.adshield.app.helper<br/>• Root CA 生成 / System.keychain 安装与移除<br/>• 签发纯内存 24h Intermediate CA (退出 zeroize)<br/>• sysctl pcblist_n PID 解析 + 可选受限 /dev/bpf 连接重置<br/>• 纯本地应用卸载清理 (零网络外联)"]
        CA_DIR[("/Library/Application Support/com.adshield.app/ca/<br/>目录 0700 · 私钥 0600 root:wheel<br/>SysExt 沙盒与所有非 root 用户物理不可读")]
        KC(["/Library/Keychains/System.keychain<br/>AdShield Local Personal CA"])
        HELPER --- CA_DIR
        HELPER --- KC
    end

    ALLOW_APP --> NE
    OTHER_APP -->|"非 DNS：FlowGate 返回 false 直接放行<br/>DNS 53：按 DNS 策略直派过滤"| NE
    NE -->|"NEAppProxyTCPFlow / NEAppProxyUDPFlow"| SYSEXT

    MAIN -. "NSXPCConnection(.privileged)<br/>audit_token 验签 (TeamID+BundleID+CS_RUNTIME)<br/>• 下发 ServiceConfig + 只读 FD 传 rules.stage.bin<br/>• 订阅实时 FilteringEvent 流" .-> SYSEXT
    NM -. "NSXPCConnection(.privileged)<br/>audit_token 验签 (TeamID+adshield-nm)<br/>• 状态查询 / 加白 / 规则 / 原始证书<br/>(UI 关闭时依然可用)" .-> SYSEXT
    SAFARI -. "App Group + XPC 状态" .-> SYSEXT
    MAIN -. "NSXPCConnection(.privileged)<br/>• 显式开启 HTTPS 时装/卸 Root CA" .-> HELPER
    SYSEXT -. "Root-to-Root XPC (audit_token 验签)<br/>• 申领 24h 内存 Intermediate CA<br/>• 按需连接重置" .-> HELPER
```

### 3.1 Apple 强制前置条件与 Entitlements 矩阵

| 目标产物 | 必需 Entitlements / Info.plist 键 | 关键约束说明 |
|---|---|---|
| **主应用** `AdShield.app` | `com.apple.developer.system-extension.install = true`<br/>`com.apple.developer.networking.networkextension = ["app-proxy-provider-systemextension"]`<br/>`com.apple.security.application-groups = ["$(TeamIdentifierPrefix)com.adshield.app"]`<br/>Hardened Runtime | 必须位于 `/Applications/AdShield.app`（否则 `sysextd` 报 `unsupportedParentBundleLocation`）；仅限 Developer ID + Apple 审批 Provisioning Profile + 公证，不可上架 Mac App Store；主应用启动时先用 `SecCodeCopySelf` 与 bundle 路径探测是否满足 Tier 1，否则静默降级至 Tier 3。 |
| **系统扩展** `.systemextension` | `com.apple.security.app-sandbox = true`<br/>`com.apple.security.network.client = true`<br/>`com.apple.security.network.server = true`<br/>`com.apple.developer.networking.networkextension = ["app-proxy-provider-systemextension"]`<br/>`com.apple.security.application-groups = ["$(TeamIdentifierPrefix)com.adshield.app"]`<br/>`Info.plist`: `NetworkExtension.NEMachServiceName = "$(TeamIdentifierPrefix)com.adshield.app.netext"` | macOS App Group 必须带 `$(TeamIdentifierPrefix)`（注意区别于现有 [nsh.json](/Users/xxww/Code/REPO/adshield/nsh.json#L47) 中 iOS 端的 `group.com.adshield.app`）。共享该前缀的 `MachServices` 允许沙盒 SysExt 连接 `adshield-helper`（如真机测试受限则仅加最小 `temporary-exception.mach-lookup.global-name`），**绝不申请 `/Library/...` 文件系统临时读写例外**。 |
| **特权助手** `adshield-helper` | `Contents/Library/LaunchDaemons/com.adshield.app.helper.plist`：<br/>`BundleProgram = "Contents/MacOS/adshield-helper"`<br/>`MachServices = { "$(TeamIdentifierPrefix)com.adshield.app.helper": true }`<br/>Hardened Runtime | 使用 `SMAppService.daemon` 注册，禁止绝对路径 `ProgramArguments`；零 setuid 位。 |
| **XPC 双向鉴权** | 主应用 / `adshield-nm` 连 SysExt 与 Helper 均传 `NSXPCConnectionOptions.privileged` | 服务端按 `audit_token_t` → `SecCodeCopyGuestWithAttributes` 校验 **Team ID + 精确允许列表的 Signing ID + `CS_RUNTIME` (`0x10000`)** + IPC 语义协议版本握手，彻底告别 AdGuard 锁死 `CFBundleVersion` 导致升级失配的问题。 |

---

## 4. Workspace Crate 分层与跨平台 / CI 隔离设计

为同时守住 **iOS `< 15 MiB` RAM**、**Android 单 ABI APK 体积**、**WASM 零原生依赖**、**`.nsh/rust/describe` 二次编译时长** 及 **`ubuntu-24.04` `cargo test/clippy --workspace --all-features` 全绿**，将工作区拆分为清晰层次：

```text
adshield/
├── Cargo.toml                           # Workspace (Rust 2024)
│                                        #   根 crate `adshield`:
│                                        #   - 全平台: adshield-proto, adshield-filter(default=slim), adshield-dns(default=ring)
│                                        #   - 仅桌面 cfg(any(target_os="macos",target_os="windows",target_os="linux")):
│                                        #     adshield-flm, adshield-proxy(供 Tier 3 本地开发/桌面复用)
│                                        #   ※ 严禁在 cfg(not(target_arch="wasm32")) 下引入桌面重型依赖，避免污染 iOS/Android！
├── nsh.json                             # schemes: ["adshield", "abp", "sdns"]
│                                        # macos: { infoPlist, entitlements, extensions: [SafariExtension.appex] }
├── build.rs                             # 仅 CARGO_CFG_TARGET_OS=="macos" 编译 src/os_log.c + platform/macos/AppBridge/*.m
├── src/
│   ├── state/                           # 拆分现 5,176 行 src/state.rs（见第 8.2 节）
│   └── control_plane/                   # trait ControlPlaneBackend
│       ├── macos_netext.rs              # macOS Tier 1: NETransparentProxyProvider + SMAppService Helper
│       ├── desktop_proxy.rs             # macOS/Win/Linux Tier 3: 零特权 System Proxy + Local DNS (./dev.sh 默认)
│       ├── desktop_tun.rs               # Linux/Windows Tier 2 (+ macOS 高级可选): TUN + smoltcp
│       ├── mobile_bridge.rs             # 保留现有 iOS HostBridge + Android JNI
│       └── headless_fake.rs             # `nsh test` 桩（保持现有 App.test.tsx 100% 绿色）
│
├── crates/
│   ├── adshield-proto/                  # [全平台/WASM] ServiceConfig / FilteringEvent / XPC & IPC Schema（零重依赖）
│   ├── adshield-filter/                 # [全平台/WASM]
│   │                                    #   default (slim): 保留紧凑 DomainTrie，iOS/Android/WASM 零膨胀
│   │                                    #   feature="full-http": 23 规则位、12 资源位、$network IP/CIDR、$app、
│   │                                    #   cosmetic/procedural/HTML/scriptlet、只读 mmap 平坦快照 (snapshot.rs)
│   ├── adshield-flm/                    # [桌面 native] SQLite WAL 规则库管理器（macOS 链系统 libsqlite3，Linux/Win bundled）
│   │                                    #   纯 BYOL、ETag/Expires/Diff Updates/Checksum、Smart GitHub Mirror、
│   │                                    #   增量编译只读平坦快照 rules.stage.bin
│   ├── adshield-dns/                    # [全平台]
│   │                                    #   default (slim/WASM): ring + RFC 1035/DoH(H1)/DoT/UDP/TCP/SystemDefault/sdns://
│   │                                    #   feature="doh-h2": HTTP/2 多路复用 DoH（桌面/SysExt）
│   │                                    #   feature="doq": quinn DoQ（仅桌面/SysExt，移动端不启用）
│   │                                    #   feature="dnscrypt": DNSCrypt v2（纯 Rust 复用 ring，桌面与移动端 `adshield-ffi` 均启用）
│   │                                    #   feature="ech-aws-lc": aws-lc-rs ECH/PQ（桌面/SysExt）
│   ├── adshield-tls/                    # [桌面/SysExt] rustls (+ 可选 ech-aws-lc) + rcgen + 两阶段异步验签 + PQ QUIC Initial 重组
│   ├── adshield-proxy/                  # [桌面/SysExt] ProxyPeelStage、Peel→Filter→Wrap 管线、AntiDpiWriter、DoH 代答、
│   │                                    #   10 级流过滤器 (lol_html + adshield-scriptlets + ExtendedCss 注入)、
│   │                                    #   虚拟 HTTPS 拦截域 LocalAPI、NE 规则计算器、可选 smoltcp TUN
│   ├── adshield-ffi/                    # [仅移动端 C-ABI + JNI] 仅启用 `adshield-dns/dnscrypt`（复用 ring，严禁引入 quinn/代理/TLS）
│   │                                    #   支持 DoH / DoT / DNSCrypt v2 与 `custom_sdns_stamp` 同步（移动 TUN 仅路由虚拟 DNS 流量）
│   ├── adshield-netext-ffi/             # [独立 crate: macOS SysExt 静态库] 异步 Flow C-ABI + 非 macOS 编译桩保 Linux CI 全绿
│   ├── adshield-macos-helper/           # [独立 bin crate] SMAppService.daemon（非 macOS 下空壳桩保 Linux CI 全绿）
│   └── adshield-nm/                     # [独立 bin crate] 跨平台浏览器 Native Messaging Host (~1 MB)
│
└── platform/
    ├── macos/
    │   ├── AppBridge/                   # ObjC .m (ARC): SysExt / NE / SMAppService / XPC / SCDynamicStore / SecCodeCopySelf
    │   ├── NetworkExtension/            # 极薄 Swift NETransparentProxyProvider（handleNewFlow + handleNewUDPFlow）
    │   ├── LaunchDaemons/               # com.adshield.app.helper.plist (BundleProgram)
    │   ├── SafariExtension/             # Safari Content Blocker + Safari Web Extension (.appex，接入 nsh.json macos.extensions)
    │   └── BrowserExtension/            # Chrome / Firefox / Edge Manifest V3 扩展
    ├── ios/                             # 保留不动
    └── android/                         # 保留不动
```

> **加密后端与构建策略说明**：`aws-lc-rs` 底层 `aws-lc-sys` 是 AWS 维护的 C/汇编 BoringSSL 分支（在 Windows x86_64 上构建需 NASM）。因此 workspace 默认加密提供者保持 `ring`（保障移动端 APK 体积与轻量构建），仅在桌面/SysExt 通过 `ech-aws-lc` 特性门控引入 `aws-lc-rs` 以获得生产级 ECH 与后量子密钥交换支持。同时将 `adshield-netext-ffi` 与移动端 `adshield-ffi` 物理拆分，避免移动端脚本 [scripts/build-all.sh](/Users/xxww/Code/REPO/adshield/scripts/build-all.sh) 拉入任何代理或 HTML 依赖。

---

## 5. 七大核心子系统深度设计

### 5.1 流量接管与动态 NE 规则（`FlowGate` + `ne_rules`）

1. **动态 NE 规则计算（`adshield-proxy::ne_rules`，对齐 Ch 5.1 / 6.1）**：
   - **A 组（Included）**：TCP 全端口（减去端口排除列表）+ UDP 443（或 `force_udp` 开启时全 UDP）+ IPv6 `2000::/3`、`64:ff9b::/96`（及允许过滤局域网时 `fc00::/7`）；支持 `CidrRange::exclude` 强制拆分隧道模式。
   - **B 组（`catchMoreTraffic`, proto=any）**：监听 `SCDynamicStore` `State:/Network/Global/DNS` 实时注入所有非回环系统 DNS 服务器 IP（绕开 macOS 拒绝 port 53 通配规则的限制）；注入探测到的系统代理端点（如 FlClash `127.0.0.1:7890`）及用户显式配置的出站代理端点。
   - **回环接管边界与防御性降级**：接管发往 `127.0.0.1:7890`（本地代理）或 `127.0.0.1:53`（本地 DNS）的 flow 需在 `NENetworkRule` 上设置私有 ivar `_appliesToLoopback`（仅 Developer ID 发行版使用，运行时通过 `class_getInstanceVariable` 防御性检测）。若未来 macOS 版本移除该私有 ivar，则自动回退到现有 [system_proxy.rs](/Users/xxww/Code/REPO/adshield/src/system_proxy.rs#L649-L770) 的链式代理共存模式。
   - **C 组（Excluded）**：`0.0.0.0/8`、`::/16`、`224.0.0.0/3`、`ff00::/8`、`fe80::/10`、活动物理网卡 IPv4 子网（`getifaddrs`，局域网过滤关闭时）、用户路由/端口/域名排除（默认 `apple.com`、`icloud.com`）。
2. **Swift 壳双入口与进程识别**：
   - 同时覆写 **`handleNewFlow(_ flow: NEAppProxyFlow)`**（处理 `NEAppProxyTCPFlow`）与 **`handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteEndpoint:)`**（macOS 15+ 使用 `initialRemoteFlowEndpoint:`），避免漏接无 `remoteEndpoint` 属性的未连接 UDP flow。
   - 同步读取 `metaData.sourceAppSigningIdentifier`、`sourceAppAuditToken` 与 macOS 13+ `sourceProcessAuditToken`（精确识别 `com.apple.WebKit.Networking` 等 XPC 网络子进程）→ `audit_token_to_pid` → `proc_pidpath`。
3. **三道闸同步无锁判定（`ArcSwap<MmapSnapshot>`）与背压**：
   - **闸 0（Fail-Closed & Null-IP 拦截）**：若目标地址为 `0.0.0.0` 或 `::`（DNS `NullIp` 阻断产物），直接接管并立刻 `close(ECONNREFUSED)`，根治流量误打入本机开发服务器 `:80`/`:443` 泄露 Host/SNI 的副作用（Ch 13.6 / 17.4）；若引擎尚未就绪，按 fail-closed 拒绝（因 SysExt 容器内持久化了 last-known-good 快照，开机即就绪）。
   - **闸 1（全进程 DNS 特例）**：目标端口 `== 53` 且 DNS 启用且进程不在 `dns_exclude_apps`（默认排除 Cisco AnyConnect / Cloudflare WARP / Tunnelblick）→ **对所有进程生效**（含 `dig`/`curl`），直接进入进程内 DNS 直派。
   - **闸 2（应用白名单 + `$network`/`$app` 规则）**：非 DNS 流量仅当命中用户可编辑的"要过滤的应用"白名单（预置常见浏览器/主流客户端目录，Tor Browser / LibreWolf 默认关闭，支持 Bundle ID + 路径 glob）才继续，其余返回 `false` 零拷贝原样放行；命中后再匹配 `$network` IP/CIDR/端口与 `$app` 规则（例外返回 `false`、拦截返回 `true` 并立刻 `ECONNREFUSED` + 上报事件、否则接管进入处理链）。
   - **UDP 每数据报复核与 TCP 背压**：未连接 `NEAppProxyUDPFlow` 后续数据报可发往任意不同 `(ip, port)`，必须按**每数据报**重做端口 53 / `$network` / gQUIC / IQUIC / 透传路由；TCP flow 通过单流有界 credit 窗口（默认 256 KiB）反压驱动 `flow.readData`，防止高速下载 OOM。

---

### 5.2 代理协议剥离与双趟数据处理链（`ProxyPeelStage` + `Peel → Filter → Wrap` + QUIC/HTTP3）

#### 5.2.1 关键补齐：被接管 NE Flow 内的代理协议剥离（`ProxyPeelStage`，对齐 Ch 14.1 L1215 & Ch 18.4 L1487）
当 macOS 用户同时运行 FlClash / ClashX / Surge / 企业 HTTP·SOCKS5 代理（如系统代理指向 `127.0.0.1:7890`）时，浏览器发往 `127.0.0.1:7890` 的被接管 TCP flow **首包并不是裸 TLS ClientHello，而是 HTTP `CONNECT example.com:443`、绝对 URI HTTP 请求或 SOCKS5 (`0x05`) 握手**。若无剥离层，HTTPS MITM 与内容过滤将在代理共存场景下完全失效。

```mermaid
flowchart LR
    FLOW["NEAppProxyTCPFlow<br/>(例: Chrome → 127.0.0.1:7890)"] --> DETECT{"目标是已探测系统代理<br/>或首包嗅探到 CONNECT / SOCKS5?"}
    DETECT -->|"否 (直连)"| DIRECT["真实目标 = flow.remoteEndpoint<br/>上游拨号 = 直连 或 用户 OutboundProxy"]
    DETECT -->|"是 (代理流量)"| PEEL["ProxyPeelStage 剥离客户端代理握手<br/>• HTTP CONNECT → 解析真实 host:port<br/>• HTTP 绝对 URI → 提取真实 host + 明文请求<br/>• SOCKS5 (0x05) → 解析 ATYP/DST.ADDR/PORT"]
    PEEL --> DIAL["向上游代理 (127.0.0.1:7890 或 OutboundProxy)<br/>发起对称的 CONNECT / SOCKS5 隧道握手<br/>(支持 Basic/SOCKS5 认证 + TCP Keepalive)"]
    DIAL -->|"上游隧道就绪"| INNER["内层明文/TLS 字节流<br/>进入标准 Peel → Filter → Wrap 管线"]
    DIRECT --> INNER
```

- **Tier 1 vs Tier 3 分工明确、零冲突**：
  - **Tier 1（NE SysExt 模式）**：**绝不修改 macOS 系统代理设置**，也不启动现有 `system_proxy.rs` 改写 `networksetup`；仅在 `macos_netext::is_tier1_eligible()` 确认已签名安装且扩展可用时激活，否则强制安全回落至 Tier 3。浏览器继续直连用户的 FlClash (`127.0.0.1:7890`)，由 SysExt 透明接管并在 `ProxyPeelStage` 完成内外双侧代理隧道对接；SysExt 自身出站拨号 `127.0.0.1:7890` 由 NE 内核天然排除，永不成环。
  - **Tier 3（零特权开发/降级模式）**：复用并升级 [system_proxy.rs](/Users/xxww/Code/REPO/adshield/src/system_proxy.rs)（快照备份 + 崩溃恢复 + 合并保留用户原有 `networksetup` 绕过域与本地/私网绕过段并在停用时精准还原 + 链式上游 `127.0.0.1:7890`）；代理直连目标通过已配置的加密 `DnsResolver` 解析（串联上游代理时保持域名透传），本地 UDP/TCP DNS 优先绑定 `127.0.0.1:5353` 并在端口冲突时回退到 `:0` 动态端口，Windows/Linux 在设置页提供可复制的 DNS（`nslookup -port=...` / `dig` / `resolvectl`）与 `HTTP_PROXY`/`NO_PROXY` 配置命令；Layer 2 根证书在应用数据目录以 `0600` 私钥持久化并实时同步至 `/cert.cer`（需用户手动在系统/浏览器中信任，并在「清除所有本地数据」时彻底销毁）。
- **Anti-DPI 物理边界说明**：`AntiDpiWriter` 仅针对出站 TCP TLS `ClientHello` SNI 做记录分片与明文 HTTP 首包混淆，仅可对抗无状态浅层报文检测，**无法**绕过 IP/端口封锁、有状态 TCP 流重组 DPI 或 UDP/QUIC 阻断；在 DNS 污染网络中必须配合加密 DNS 上游（DoH/DoT/DoQ/DNSCrypt）使用。
- **用户显式 OutboundProxy 支持**：完整支持 HTTP / HTTPS / SOCKS4 / SOCKS5（含用户名密码认证）及可配 TCP Keepalive（`interval_secs` / `timeout_secs`，对齐 Ch 12.1 L1029）。

#### 5.2.2 修正后的 TCP 双趟管线（Peel → Filter → Wrap）
针对 [Ch 11.1](/Users/xxww/Code/REPO/adshield/doc/adguard-for-mac-analysis.md#L888-L918) 的两个正交维度（流向 `outgoing`/`incoming` × 趟次 `forward`/`backward`），Rust 显式建模为**客户端侧剥离 → 核心过滤 → 上游侧封装**，避免"单向一趟"导致 `AntiDPI` 切不到上游 `ClientHello` 的逻辑错误：

```mermaid
flowchart LR
    subgraph CLIENT_SIDE["客户端侧 (Local Peel / Wrap)"]
        C_IN["NE Flow / ProxyPeel 内层流"] --> SNIFF["协议嗅探<br/>(Port53 / TLS / HTTP / ICY)"]
        SNIFF -->|"TLS 且非 SSL 例外"| L_TLS["tokio_rustls::LazyConfigAcceptor<br/>暂停于 ClientHello 提取 SNI/ALPN"]
        L_TLS -->|"等上游验签通过后签叶证"| L_H["hyper / h2 解码 HTTP/1.1 & H2<br/>(CONNECT/WS/ICY 自动降级透传)"]
    end

    subgraph CORE["核心过滤 (双向共享)"]
        DOH["DohInterceptUnit<br/>POST application/dns-message<br/>GET ?dns= → 进程内 DnsResolver 代答"]
        HF["HttpFilteringUnit<br/>解压(gzip/br/zstd) → 10 级流过滤器 → 重压<br/>并写入会话级 AtomicBool anti_dpi_exempt"]
        DOH --> HF
    end

    subgraph UPSTREAM_SIDE["上游侧 (Remote Wrap / Peel)"]
        R_H["hyper / h2 序列化上游请求"] --> R_TLS["上游 rustls<br/>(ech-aws-lc 注入 ECHConfigList + PQ)"]
        R_TLS --> ADPI["AntiDpiWriter&lt;TcpStream&gt;<br/>若 !anti_dpi_exempt：<br/>• TLS 首个 ClientHello 按 SNI 策略拆 2 条记录<br/>  (插 5B 记录头 + 延迟 splitDelayMs)<br/>• 明文 HTTP 首包空格/随机 Cookie 混淆"]
        ADPI --> NET["上游服务器 / 上游代理隧道"]
    end

    L_H -->|"请求"| DOH
    HF -->|"改写后请求"| R_H
    NET -. "响应沿逆向剥离 → 经同一 HttpFilteringUnit → 本地 TLS 封装写回客户端" .-> C_IN
```

#### 5.2.3 UDP / QUIC / HTTP/3 管线（兼容后量子分片 Initial）
1. **端口 53** → 进程内直派 `DnsResolver`，不进入 QUIC。
2. **gQUIC 阻断**：首包长度 ≥ 13、首字节 `0x09`/`0x0D` 且 `b[9..13]` 匹配 `Q0[2-9][0-9]` → 强制丢弃/关闭，迫使浏览器回退 IQUIC 或 TCP（同步在 `FlowGate`、UDP 管线与 Tier 2 TUN 三处生效）。
3. **有界 RFC 9001 QUIC Initial 预重组器**：
   - 现代浏览器启用 `X25519MLKEM768` 后量子密钥交换时，ClientHello 常超 1,500 B 并跨 2+ 个 QUIC Initial 包分片。
   - 在送入 `quinn` 前，对每个新 DCID 维护轻量预重组缓冲区（硬上限 **8 个数据报 / 16 KiB / 3 秒 TTL**），使用 RFC 9001 固定盐推导 Initial 密钥去头保护并重组 `CRYPTO` 帧，提取完整 SNI 与 ALPN。
4. **例外直通 vs 双向 MITM**：
   - 若命中 `ssl_exclusions` 或用户关闭 HTTP/3 过滤 → 将已缓冲的原始 Initial 数据报与后续包零终结透传为原始 UDP 转发（同时 DNS 层在关闭 HTTP/3 过滤时剥离 HTTPS 记录中的 `h3` ALPN）。
   - 需要 MITM 时 → 先异步建立上游 `quinn` 连接 + 两阶段验签（失败则直接向客户端发送 QUIC `CONNECTION_CLOSE` / Stateless Reset）→ 用内存 Intermediate CA 签发本地叶子证书构建该连接专用 `quinn::ServerConfig` → 经自定义 `quinn::AsyncUdpSocket` 适配器将已缓冲 Initial 包重放进本地 `quinn` 服务端 → 两侧各挂 `h3` 会话，将 HTTP/3 请求/响应送入与 TCP 完全共享的 `HttpFilteringUnit`。

---

### 5.3 TLS MITM、两阶段异步验签、ECH 与三层密钥模型

1. **为什么必须拆分两阶段验签**：`rustls::client::danger::ServerCertVerifier::verify_server_cert` 是严格同步回调。在 Tokio worker 线程中同步阻塞发起 OCSP 网络请求会导致 panic 或线程饥饿。
   - **Stage 1（同步回调）**：执行 WebPKI / 系统信任根校验 + 内存 OCSP/CRLite 缓存查询，将完整上游证书链、Stapled OCSP、SCTs 与 EV OID 写入每连接 `Arc<Mutex<PeerCertEvidence>>`。
   - **Stage 2（`TlsConnector::connect` 返回后、向客户端发任何 ServerHello/叶子证书与发送任何 HTTP 请求之前）**：在 `async` 上下文中完成缓存未命中站点的异步 OCSP 拉取、CT 校验、本地 CRLite 数据库查询及 EV 策略检查（若用户选择跳过 EV 站点，则记录例外并通知回退或直通）；任一强校验失败立即中止两侧连接。
2. **三层密钥隔离模型（根治 Ch 17.1 & 17.2）**：
   - **Layer 1（默认零 CA）**：不生成任何证书，完全保留现有零证书隐私模式。
   - **Layer 2（用户显式确认开启 HTTPS 过滤）**：由 root `adshield-helper` 生成自签名 Root CA（ECDSA P-256 或 RSA-2048，CN=`AdShield Local Personal CA`），写入 `/Library/Keychains/System.keychain` 并以 `SecTrustSettingsSetTrustSettings(cert, kSecTrustSettingsDomainAdmin, NULL)` 设为信任；Root CA 私钥存放于 `0700 root:wheel` 目录下 `0600 root:wheel` 文件（或 `System.keychain` `kSecClassKey`），**彻底拒绝硬编码 MD5 `.enckey`，永不离开 root Helper，用户态进程与沙盒 SysExt 均无法读取**。
   - **短期内存 Intermediate CA**：SysExt 启动时经 root-to-root 验签 XPC 向 `adshield-helper` 申请有效期 24h 的 Intermediate CA（`CA:TRUE, pathlen:0`），仅驻留内存（每 12h 无感轮换，退出时 `zeroize` 覆写），用于 `rcgen` 现场签发叶子证书并向客户端下发 `[leaf, intermediate]` 链。
3. **ECH 双腿机制**：开启 HTTPS MITM 时，`adshield-dns` 在返回给客户端的 Type 65 HTTPS 记录中剥离 `ech`（SvcParam key=5），同时进程内直接把缓存的真实 `ECHConfigList` 注入上游 `rustls`（`ech-aws-lc`），使外网链路观察者仍看到标准 ECH 行为。

---

### 5.4 全功能进程内 DNS 引擎（逐条修补现有 `adshield-dns` 源码缺口）

1. **进程内直派，消除回环自重定向**：Tier 1 SysExt 拦截的 UDP/53 与 TCP/53 直接调用 `DnsResolver::resolve_wire_with_origin(wire, orig_dst)`，零强制本地监听端口；Tier 3 或用户显式开启"本地 DNS 服务器"时，`LocalDnsServer` 同时提供 **UDP + TCP** 双栈监听（修补现 [server.rs](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/server.rs#L50) 仅支持 UDP 的限制）。
2. **现有 `adshield-dns` 代码缺口逐条修补表**：

| 现有文件与位置 | 现状缺口 | 重设计修补方案 |
|---|---|---|
| [wire.rs:20](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/wire.rs#L20) | 阻断 TTL 写死 `60s` | 升级为可配置 `blocked_response_ttl_secs`（默认 3600s 或 60s 可配） |
| [wire.rs:295](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/wire.rs#L295) | `BlockMode::NxDomain` 缺少 Authority 段 SOA | 附加 RFC 2308 合成 SOA（TTL 900），防止部分客户端无负缓存反复重查；并分离 `adblock_block_mode` 与 `hosts_block_mode` |
| [resolver.rs:431](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/resolver.rs#L431) | 无条件放行所有公网 IP 字面量 | 改为先查 `$network` IP/CIDR 规则再放行，确保 Tier 3 代理同样支持 684+ 条 IP 规则 |
| [resolver.rs:633](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/resolver.rs#L633) | 仅缓存 `rcode == 0`，不缓存 NXDOMAIN/NODATA | 新增 RFC 2308 负缓存与可选乐观缓存（`stale-while-revalidate`） |
| [upstream.rs:404](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/upstream.rs#L404) | DoH 写死 `http/1.1` ALPN | 支持 `h2` + `http/1.1`（`doq` 特性下支持 `h3`）；新增 `SystemDefault`（`SCDynamicStore` 排除自身与回环）、`DoQ` (`quinn`)、`DNSCrypt v2`、`sdns://` 解析、并行竞速、Bootstrap IPs、经 `OutboundProxy` 转发 |
| [http_proxy.rs](/Users/xxww/Code/REPO/adshield/crates/adshield-dns/src/http_proxy.rs#L459-L555) | 明文 HTTP 只检首个请求并强制 `Connection: close` | 演进为调用共享 `adshield-proxy` 的 `hyper`/`h2` 管线，完整支持 Keep-Alive 与多请求过滤 |

3. **高级 DNS 能力补齐**：
   - **SVCB/HTTPS 记录改写**：按配置执行 `RemoveEch`（删除 key=5）与 `RemoveH3Alpn`（删除 key=1 中 `"h3"`），并向 `adshield-tls` 暴露原始 `ECHConfigList`。
   - **macOS Sequoia iCloud Private Relay 兼容**（对齐 Ch 12.4 L1083 `private.relay.sequoia.workaround`）：当开启系统级过滤且检测到 Private Relay 探测域（`mask.icloud.com`、`mask-h2.icloud.com`）时，返回 `NXDOMAIN` 而非 `0.0.0.0`，让 Safari 按 Apple 官方规范优雅回退而非卡顿超时。
   - **规则扩展与协议细节**：支持 `$dnsrewrite`、EDNS0/DNSSEC `DO` 位、DNS64、IPv6 阻断、系统搜索域检测，以及**用户可查看、可编辑的 44+ 回退域名 JSON 表**（默认覆盖路由器管理页、局域网 `*.local`/`*.lan`、运营商 VoWiFi，消除 Ch 17.13 的硬编码黑盒问题）。

---

### 5.5 10 级流过滤器、规则引擎与百万级不可变 `mmap` 快照

1. **10 级流过滤器顺序（严格对齐 Ch 5.4 / 11.5）**：
   - `#0 HarWriter`：默认关闭；用户显式开启诊断录包时写入 `0600` 权限轮转 HAR 文件。
   - `#1 SafebrowsingFilter`：**纯 BYOL**——默认空且零云端上报；用户可自选订阅开源哈希前缀库或恶意域名列表，本地离线查询。
   - `#2 UrlFilter`：在 `adshield-filter` 的 `full-http` 特性中完整支持全部 **23 个规则类型位**（含 `Whitelist`, `GenericBlock`, `Popup`, `Replace`, `GenericHide`, `Elemhide`, `JsInject`, `Content`, `UrlBlock`, `Csp`, `Extension`, `Stealth`, `Cookie`, `Redirect`, `RemoveParam`, `SpecificHide`, `RemoveHeader`, `Hls`, `JsonPrune`, `Permissions`, `ReferrerPolicy`, `Xmlprune`, `UrlTransform`）与 **12 个资源类型位**（`other` 到 `subdocument` + 独立 `any` 标志）。
   - `#3 StealthModeFilter`：去追踪参数、隐藏搜索词与第三方 Referer、删 `X-Client-Data`、发送 DNT/GPC、第三方/第一方 Cookie 限期、伪装 UA、注入禁用 WebRTC/Location/Push 脚本，并与会话级 `anti_dpi_exempt` 联动。
   - `#4 ContentFilter`：`$replace`、`$jsonprune`、`$xmlprune`、`$hls` M3U8 广告切片剪枝、汇总待注入的 CSS + 纯 Rust `adshield-scriptlets` 参数安全转义脚本 + 用户脚本 + **浏览器侧 `ExtendedCss` 轻量运行时（仅在页面命中过程式选择器 `:has-text()`/`:upward()`/`:matches-css()` 时按需注入）**。
   - `#5 HtmlFilter`：基于 `lol_html` 的低内存流式 HTML 重写器，执行 `$$` / `##^` 元素移除并在 `<head>` 精准注入样式与脚本（自动兼容 CSP nonce）。
   - `#6 ParentalControlFilter`：纯本地实现（强制 SafeSearch 参数重写 + 用户自选成人列表 + Argon2 本地密码锁，零外部账号/云服务）。
   - `#7 HeadersFilter`：执行 `$removeheader` 双向请求/响应头裁剪。
   - `#8 NetworkFilter`：补充 `$network` 规则记账与事件上报。
   - `#9 BrowserApiFilter`：仅拦截发往内部虚拟域 `local.adshield.internal` 的受限请求。

2. **规则持久化与安全 `mmap` 快照（根治重启丢规则与 `SIGBUS`/TOCTOU）**：
   - **`adshield-flm`（SQLite WAL）**：驻留用户态主应用 `~/Library/Application Support/com.adshield.app/flm.sqlite`，彻底解决现有 [src/state.rs:598](/Users/xxww/Code/REPO/adshield/src/state.rs#L598) 将 `fetched_rules` 仅放内存导致重启清空的问题；支持 `ETag`/`Expires`、`diff_updates` 差异更新、`checksum`/`integrity_signature` 校验与 Smart GitHub Mirror 优选。
   - **不可变容器落盘 `mmap`**：主应用编译出对齐平坦二进制 `rules.stage.bin`（主索引仅含 FST/Token 倒排 + `u32` ID + 位掩码 + 平坦字符串池，原始规则文本留在 SQLite 供 UI 展示，正则采用 token 预筛 + 按需惰性编译 LRU 缓存）→ 经 XPC 传只读 FD 给 SysExt → **SysExt 流式校验魔数、版本与 BLAKE3 摘要并复制到自身 root 独占容器 `rules.<gen>.bin`（`fsync` + 原子切换 symlink）后，再对该 root 不可变文件执行只读 `mmap` + `ArcSwap` 切换**。既彻底杜绝用户态截断/篡改引发的 root `SIGBUS`/TOCTOU，又赋予 SysExt 开机无主应用独立自启能力。

---

### 5.6 `SMAppService.daemon` 助手、浏览器生态与分域安全 Local API

1. **最小特权 `adshield-helper`（零 setuid）**：
   - 仅保留 4 项必须 root 且非沙盒的原子职责：① Root CA 生成、写入 `System.keychain` 信任设置与卸载清理；② 向验签通过的 SysExt 签发 24h 内存 Intermediate CA；③ `sysctl(net.inet.tcp/udp.pcblist_n)` 只读 PID 解析（等价 `adguard-connresolver`）与可选、显式授权的 `/dev/bpf` + `SOCK_RAW` 双向 RST 连接重置（等价 `adguard-tcpkill`，仅用于打断启动前存量连接；SysExt 已接管的流直接由 `NEAppProxyTCPFlow` 关闭，无需 BPF）；④ 监测 `/Applications/AdShield.app` 被移除后仅做**纯本地清理**（移除 LaunchDaemon/Keychain 证书/提示停用 SysExt，**零网络请求**）。
2. **浏览器集成与分域安全 Local API（根治 Ch 17.11 令牌页面泄漏与 Mixed-Content 矛盾）**：
   - **高权限控制面只走隔离世界（Isolated World）**：暂停/恢复过滤、站点加白名单、新增/删除规则、查看原始上游证书信息全部通过 **Chrome/Firefox/Edge MV3 扩展 → `adshield-nm` → `NSXPCConnection(.privileged)` → SysExt `NEMachServiceName`**（以及 **Safari Web Extension `.appex` → App Group + SysExt XPC**）完成，**不向网页 DOM 暴露任何控制接口或令牌**，且关闭主应用窗口/进程后浏览器扩展依旧全程可用。
   - **虚拟 HTTPS 拦截域 `local.adshield.internal`**：在代理链 `#9 BrowserApiFilter` 内就地拦截（无需公网域名与 DNS 解析，自然兼容 HTTPS 页面而无 Mixed Content / Chrome PNA 拦截），仅提供：
     - `/cert`、`/cert.cer`（仅公开根证书 DER 与本地安装指引，无敏感操作）；
     - 阻断页临时放行与家长控制密码校验：使用**单次有效、绑定目标 URL、短 TTL（≤120s）的同源 HMAC 令牌**。
   - **代理注入型 Userscripts `GM_*`**：默认关闭（推荐使用隔离世界扩展）；仅当用户显式开启代理注入用户脚本时启用独立子路径与按脚本作用域隔离的短期令牌，严格禁止跨脚本及控制面越权。

---

### 5.7 运行期热重载状态机与动态网络变化（对齐 Ch 12.5）

```mermaid
stateDiagram-v2
    [*] --> Ready: 加载容器内 last-known-good\nrules.bin + config.bin
    Ready --> RuleHotSwap: 用户改规则/同步订阅\n(仅过滤规则变更)
    RuleHotSwap --> Ready: 校验 BLAKE3 → 写 rules.<gen>.bin\n→ mmap + ArcSwap 原子切换\n(零现有连接中断)

    Ready --> NetReconfig: 修改 NE/DNS/HTTPS/HTTP3/\n应用白名单/出站代理设置
    NetReconfig --> CloseUdp: 关闭活跃 UDP flow\n(迫使 QUIC/HTTP3 按新策略重建)
    CloseUdp --> ApplyNe: 重算 A/B/C NE 规则\nsetTunnelNetworkSettings (≤10s)
    ApplyNe --> ResetOptional: 若启用"断开存量连接"\n则仅对变更应用触发重置
    ResetOptional --> Ready: 刷新 SCDynamicStore 监听

    Ready --> NetChange: SCDynamicStore 通知\nWi-Fi/VPN/系统 DNS/代理变更
    NetChange --> ApplyNe: 增量重算活动接口子网 +\n系统 DNS + 系统代理端点
```

---

## 6. Ch 17 全部 13 项安全观察逐条对照加固矩阵

| # | AdGuard 原状（[Ch 17](/Users/xxww/Code/REPO/adshield/doc/adguard-for-mac-analysis.md#L1417-L1434)） | 风险实质 | AdShield (`nsh + rust`) 根治 / 改进方案 |
|---|---|---|---|
| **17.1** | `.enckey` 用二进制常量口令+salt 单次 MD5 作 AES-128-CBC 密钥且 key=IV | 同版本任何人可瞬间还原 Root CA 私钥 | **彻底废弃 `.enckey`**：Root CA 私钥永不离开 `0700`/`0600 root:wheel` 边界，SysExt 仅持内存 24h Intermediate CA（退出 `zeroize`） |
| **17.2** | `AdguardCore/` 目录权限 `0777`，普通用户可写、私钥文件 `0644` 可读 | 本地低权限进程可读可篡改特权目录文件 | SysExt 与 Helper 数据目录严格 `0700 root:wheel`，无任何全局可写目录或临时文件例外 |
| **17.3** | 代理监听绑在 `[::]:动态端口`（全网卡可达），且 `Host: localhost`/局域网地址会被转发 | 局域网主机可探测端口并触发本机/内网 SSRF | **Tier 1 零 TCP 代理监听端口**；Tier 3 / 手动代理默认严格绑定 `127.0.0.1` / `::1`，且默认拒绝转发至本机及私网目标（显式开启局域网过滤才允许） |
| **17.4** | DNS 阻断返回 `0.0.0.0` / `::`，客户端去连本机 `:80`/`:443` | 向本机开发服务器泄露被拦截域名的 Host/SNI | `FlowGate` 闸 0 直接拦截目标为 `0.0.0.0` / `::` 的连接并返回 `ECONNREFUSED`，同时支持用户一键切换 `NXDOMAIN`+SOA 模式 |
| **17.5** | `_proxyFilter` 为空或 CA 失效时一律 fail-closed（表现为断网） | 故障排查困难、CA 损坏连带拖垮纯 DNS | **职责解耦**：HTTPS CA 故障仅降级/暂停 HTTPS MITM 并弹窗告警，不拖垮系统 DNS 过滤与网络连通；核心快照缺失才按可配策略 fail-closed，且容器内保留 last-known-good 快照 |
| **17.6** | NE 全量交付 TCP，非白名单进程元数据仍过扩展 | 隐私透明度不足 | 延续 OS 机制约束，但在 Layer 1 隐私披露与日志设置中**如实告知**，非白名单流零落盘、不进 Activity 日志，且查询日志遵循现有内存态默认开关 |
| **17.7** | 剥离 `ech`/`h3`、阻断 gQUIC、就地代答 DoH，用户无感知 | 协议行为差异难以排查 | UI 中提供显式可见的开关与实时状态徽章（显示当前是否启用 ECH 改写 / HTTP3 MITM / DoH 代答），不隐瞒改写行为 |
| **17.8** | Helper XPC 校验硬编码 `CFBundleVersion = "2633"` | 主应用升级时稍有步调不一致即 XPC 拒绝 | 校验 `Team ID + Signing ID + CS_RUNTIME` + 显式 IPC 语义版本号协商，向后兼容平滑热升级 |
| **17.9** | 需借 `XPCGate` + 每次随机 UUID 转发 bootstrap 端点 | 链路复杂、多一个特权进程监听面 | 取消 `XPCGate`，由 SysExt 导出固定 `NEMachServiceName`，直接双向 `audit_token` 验签通信 |
| **17.10** | 扩展启动硬依赖主应用推送过滤器，主应用不在则无法启动 | 开机或关掉 UI 后断网/无防护 | SysExt 启动直接 `mmap` 自身容器内的不可变 `rules.<gen>.bin` + `config.bin`，开机无 UI 即可完整防护 |
| **17.11** | Local API 令牌下发到网页注入脚本，缺乏隔离世界保护 | 网页 JS 理论上可窃取令牌篡改规则/加白 | 高权限控制面全部收归隔离世界浏览器扩展（`adshield-nm` / Safari `.appex`），虚拟域仅留单次 URL 绑定短 TTL 令牌 |
| **17.12** | Helper 监测卸载后私自向 `api.adguard.org` 上报卸载 | root 进程无开关静默外联，违背隐私承诺 | **永久删除任何卸载/遥测外联**，仅保留纯本地卸载清理逻辑 |
| **17.13** | 44 个 DNS 回退域名硬编码于二进制，无法查看或修改 | 存在隐蔽绕过过滤名单且难以排错 | 全部迁移为 UI 可视、可增删、可一键重置的明文 JSON 配置 |

---

## 7. `adshield-proto` 核心契约、`src/state.rs` 拆分与 NSH UI 落地映射

### 7.1 核心 Rust 契约骨架（`crates/adshield-proto`）

```rust
/// 运行时控制面后端抽象：统一 macOS Tier 1、跨平台 Tier 3、Linux/Win Tier 2、移动端与 Headless E2E
#[async_trait::async_trait]
pub trait ControlPlaneBackend: Send + Sync {
    fn tier(&self) -> RuntimeTier; // MacOsNetExt | DesktopTun | DesktopSystemProxy | MobileVpn | HeadlessFake
    async fn start(&self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError>;
    async fn stop(&self) -> Result<(), ControlError>;
    /// 轻量规则热更新（零现有连接中断）
    async fn reload_rules(&self, snapshot_path: &std::path::Path, generation: u64) -> Result<(), ControlError>;
    /// 全量网络/DNS/HTTPS 配置重配（关闭 UDP flow + 刷新 NE 规则）
    async fn reconfigure(&self, cfg: &ServiceConfig) -> Result<RuntimeStatus, ControlError>;
    async fn inspect_domain(&self, domain: &str, qtype: u16) -> Result<DomainInspection, ControlError>;
    fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<FilteringEvent>;
}

/// 主应用下发给 SysExt / 本地代理的核心配置（对齐 Ch 12.1–12.4）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub schema_version: u32,
    pub protection_enabled: bool,
    pub dns: DnsServiceConfig,          // 上游/协议/sdns/SystemDefault/阻断模式/TTL/SVCB/回退域/Sequoia Private Relay
    pub https: HttpsServiceConfig,      // 默认 false；启用后含 OCSP/CT/CRLite/EV/ECH/HTTP3/SSL 例外
    pub apps: AppFilterConfig,          // 要过滤的应用白名单 (bundle_id + path globs) + DNS 排除应用
    pub network: NetworkScopeConfig,    // 局域网/回环过滤、路由/端口/域名排除、OutboundProxy、TCP Keepalive、force_udp
    pub stealth: StealthAndAntiDpiConfig, // 隐私选项 + AntiDPI 切分策略与延迟
    pub parental: LocalParentalConfig,  // 纯本地 SafeSearch + Argon2 校验摘要
    pub diagnostics: DiagnosticsConfig, // 查询日志开关 + 可选 HAR 录包 (默认关)
}

/// 实时过滤事件（对齐 Ch 11.8 ANRequestProcessedEvent 全量字段）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilteringEvent {
    pub session_id: u64,
    pub request_id: u64,
    pub timestamp_ms: u64,
    pub app_name: Option<String>,
    pub process_id: Option<u32>,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: EventProtocol,        // DnsUdp | DnsTcp | Doh | Http1 | Http2 | Http3 | Tls | RawTcp | RawUdp
    pub domain: String,
    pub url_path: Option<String>,       // 仅在启用 HTTP 过滤与日志时填充
    pub resource_type: u16,             // 12 资源位掩码
    pub third_party: bool,
    pub action: EventAction,            // Blocked | Allowed | Modified | Redirected | CnameBlocked | Failed
    pub applied_rules: Vec<AppliedRuleRef>, // 规则原文 + list_id + 23 位规则类型
    pub stealth_flags: u32,
    pub outbound_proxy_used: bool,
    pub elapsed_us: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}
```

### 7.2 现有 `src/state.rs`（5,176 行）拆分与 NSH UI 演进边界
保持现有 4 大主导航 Tab（`Protection` / `Filters` / `Activity` / `Settings`，见 [src/state.rs:91-101](/Users/xxww/Code/REPO/adshield/src/state.rs#L91-L101)）与 `App.test.tsx` 全部组件 ID / 文案契约不变，在桌面端以**渐进披露子面板**承接新增能力：
- **`src/state/` 模块拆分**：
  1. `persistence.rs`：NSH `Storage`（轻量 UI 偏好）+ 桌面端 `adshield-flm` SQLite WAL 持久化（替代内存 `fetched_rules`）。
  2. `protection.rs`：总开关、Layer 1 隐私披露同意、Layer 2 HTTPS MITM 风险向导、`ControlPlaneBackend` 生命周期协调。
  3. `filters.rs`：BYOL HTTPS 订阅源、Smart GitHub Mirror、差异更新、自定义规则、用户脚本、Safari/iOS 导出。
  4. `dns_https.rs`：加密 DNS 提供商与 `sdns://`、SVCB/ECH/HTTP3、HTTPS CA 状态与 SSL 例外、回退域名编辑器。
  5. `apps_privacy.rs`：桌面端"要过滤的应用"白名单（扫描 `/Applications`）、DNS 排除应用、隐身模式、AntiDPI、出站代理、本地家长控制。
  6. `activity.rs`：订阅 `FilteringEvent` 实时流，扩展过滤维度（按应用 / 协议 / 规则类型 / 资源类型）、一键加白与可选 HAR 导出。
- **DeepLink 扩展**：在 [nsh.json](/Users/xxww/Code/REPO/adshield/nsh.json#L20) 注册 `schemes: ["adshield", "abp", "sdns"]`，并在 [desktop_shell.rs:214](/Users/xxww/Code/REPO/adshield/src/desktop_shell.rs#L214) 扩展 `sanitize_deep_link_action` 覆盖 `abp:`（订阅规则确认）与 `sdns:`（自定义 DNS 印记确认），所有状态变更一律走现有 `PendingDeepLink` 确认弹窗。

### 7.3 跨平台三档运行时策略、移动端边界与 macOS 发行打包管线
- **macOS Tier 1（正式签名发行版，位于 `/Applications` 且 SysExt 已激活可用）**：`NETransparentProxyProvider` + `SMAppService` Helper，全功能对标 AdGuard for Mac；若未满足资格条件，`detect_preferred_tier` 防御性回退至 Tier 3，绝不落入未激活桩后端。
- **macOS / Windows / Linux Tier 3（`./dev.sh` / 未签名本地开发 / 零特权便携模式）**：复用 `adshield-proxy` 的零特权 System Proxy（直连加密 DNS 解析、macOS 绕过域合并与精准还原、链式上游代理及可选本地持久化 Root CA HTTPS MITM）+ 优先 `:5353`（冲突回退 `:0`）的 UDP/TCP Local DNS；桌面端编译启用 `adshield-dns` 的 `doh-h2` / `doq` / `dnscrypt` 特性。
- **Linux / Windows Tier 2（系统级透明模式）**：基于 `tun`/`Wintun` + `smoltcp` + 可配置 Fake-DNS（默认池 `198.19.0.0/16`，主动避让 Clash `198.18.0.0/15`）。
- **iOS / Android 移动端防火墙边界**：仅通过本地 TUN 路由虚拟 DNS 流量（非 DNS 业务连接直出保持原生性能），编译支持 **DoH / DoT / DNSCrypt v2** 与 `custom_sdns_stamp` 同步（为守住 iOS 15 MiB 扩展内存与 Android 单 ABI APK 体积上限，不包含 DoQ/`quinn` 与 HTTPS MITM）。
- **macOS 全量打包管线（`scripts/package-macos-full.sh`）**：
  1. 编译 Safari `.appex`（利用 `nsh 0.7.0` 原生支持的 `nsh.json` `macos.extensions`、`macos.infoPlist`、`macos.entitlements`），执行 `nsh package --target macos --arch <arm64|x86_64|universal>` 生成主 `AdShield.app`；
  2. 编译 `libadshield_netext.a`、`adshield-helper`、`adshield-nm` 与 Swift `com.adshield.app.network-extension.systemextension`；
  3. 组装进 `Contents/Library/SystemExtensions/`、`Contents/Library/LaunchDaemons/com.adshield.app.helper.plist`、`Contents/MacOS/{adshield-helper,adshield-nm}` 与对应 Developer ID Provisioning Profile；
  4. 严格**由内而外**执行 `codesign --options runtime --timestamp`（禁用 `--deep`）→ `xcrun notarytool submit` 公证 → `xcrun stapler staple`。

---

## 8. AdGuard for Mac 全功能覆盖度核对清单（Ch 5–16）

| 功能域（分析文档章节） | 具体能力 | AdShield 策略 | 说明 |
|---|---|---|---|
| **网络接管**（Ch 5.1–5.2, 6.1） | 动态 A/B/C NE 规则、拆分隧道、端口/路由/域名排除、三道闸、按进程白名单 | **100% 本地化对标** | 补齐 `handleNewUDPFlow` 与每数据报分流，增加 Null-IP 拦截防本机 `:80`/`:443` 副作用 |
| **代理与 VPN 共存**（Ch 12.1, 14.1, 18.4） | FlClash/ClashX 系统代理共存、出站 HTTP/SOCKS 代理、TCP Keepalive | **100% 本地化对标** | 通过 `ProxyPeelStage` 剥离入站代理封装并隧道转发上游 |
| **DNS 引擎**（Ch 7, 12.3, 13） | SystemDefault / DoH / DoT / DoQ / DNSCrypt / `sdns://` / SVCB 改写 / DoH 代答 / `$dnsrewrite` / DNS64 / Sequoia Private Relay | **安全增强替代** | Tier 1 进程内直派零回环端口；44+ 回退域改为明文可编辑 JSON |
| **HTTPS / TLS MITM**（Ch 5.5, 14） | TLS 1.3、OCSP/CT/CRLite/EV 异步验签、ECH 双腿、SSL 例外 | **安全增强替代** | Layer 1 默认零 CA；Layer 2 显式确认后启用；根私钥锁死在 `0600` Helper，SysExt 仅持内存 24h Intermediate CA |
| **QUIC / HTTP3**（Ch 5.6, 11.4） | gQUIC 阻断、IQUIC 双向 MITM、关闭 H3 时剥离 `h3` ALPN | **100% 本地化对标** | 新增有界 RFC 9001 Initial 预重组器，原生兼容后量子 `X25519MLKEM768` 分片 |
| **过滤引擎与 FLM**（Ch 5.4, 11.5, 15.1–15.5） | 10 级流过滤器、23 规则位、12 资源位、`$network` IP、HTML/CSS/Scriptlets/ExtendedCss、SQLite WAL + 差异更新 | **安全增强替代** | 坚守纯 BYOL（0 内置黑名单）；纯 Rust Scriptlets 取代 root QuickJS；容器内不可变 `mmap` 快照消除 `SIGBUS` |
| **隐身模式 & AntiDPI**（Ch 5.8, 11.2, 12.4） | 去追踪参/Referer/`X-Client-Data`、Cookie 限期、DNT/GPC、ClientHello SNI 5 策略切分、HTTP 混淆 | **100% 本地化对标** | `AntiDpiWriter` 挂载于上游 `TcpStream` 外层，完整实现反向切分与例外联动 |
| **安全浏览 & 家长控制**（Ch 11.5, 15.5） | 钓鱼/恶意检查、SafeSearch、成人拦截、密码锁 | **安全增强替代** | 100% 本地化离线模式（用户自选开源列表 + 本地 Argon2 锁），零默认云端回传 |
| **特权助手 & 连接重置**（Ch 5.7, 16.1, 16.4） | 证书管理、PID 解析、存量连接打断、卸载清理 | **安全增强替代** | 单一 `SMAppService.daemon`，**零 setuid 工具**，纯本地清理 |
| **浏览器集成 & Local API**（Ch 15.6, 16.3） | Chrome/Firefox/Edge 扩展 + `adshield-nm` + Safari `.appex` + 证书安装页 + 阻断页临时放行 | **安全增强替代** | 控制面收归隔离世界且 `adshield-nm` 直连 SysExt；网页侧仅留虚拟域 `local.adshield.internal` 单次短 TTL 令牌 |
| **云端遥测 / Sentry / 卸载上报 / 闭源依赖**（Ch 2, 16.1, 17.12） | `Sentry.framework`、`api.adguard.org/uninstall.html`、NetFilter SDK、内置推广/云账号 | **明确裁剪（不做）** | 与 AdShield 开源本地隐私原则冲突，彻底去除 |

---

## 9. 分阶段实施路线图与待实机验证项

### 9.1 五阶段实施路线图

| 阶段 | 核心交付 | 验收门槛 |
|---|---|---|
| **Phase 1：控制面解耦、FLM 持久化与平坦快照** | 拆分 5,176 行 `src/state.rs`；新增 `adshield-proto`、`adshield-flm`（SQLite WAL 根治重启丢规则）；`adshield-filter` 新增 `full-http` 特性（23 规则位 / 12 资源位 / `$network` IP / 不可变 `mmap` 快照 + 惰性正则 LRU） | 百万级规则 `mmap` RSS/加载基准测试；`ubuntu-24.04` `cargo test/clippy --workspace --all-features`、`wasm32` check、`nsh test`、iOS/Android 编译零回归 |
| **Phase 2：`adshield-dns` 全协议与缺口修复** | 逐条修补 `wire.rs`（可配 TTL、NXDOMAIN+SOA）、`resolver.rs`（放开 IP `$network`、负缓存、乐观缓存、SVCB `RemoveEch`/`RemoveH3Alpn`、Sequoia Private Relay、可编辑回退域）、`upstream.rs`（DoH H2、SystemDefault、DoQ、DNSCrypt、`sdns://`）、`server.rs`（UDP+TCP） | 单元/集成测试全覆盖 UDP/TCP/DoH/DoT/DoQ/DNSCrypt/SVCB 改写与 `$dnsrewrite` |
| **Phase 3：双趟处理链 + 代理剥离 + 两阶段 TLS MITM + 10 级流过滤器（Tier 3 先行验收）** | 实现 `adshield-tls`（`LazyConfigAcceptor` + 两阶段异步验签 + `ech-aws-lc` + `rcgen`）与 `adshield-proxy`（`ProxyPeelStage`、Peel→Filter→Wrap 管线、`AntiDpiWriter`、DoH 代答、`lol_html` + 纯 Rust Scriptlets + `ExtendedCss` 注入、虚拟域 LocalAPI），率先接入 Tier 3 代理 | `./dev.sh` 零特权模式端到端验证 HTTP/1.1 Keep-Alive、HTTP/2、FlClash 链式共存、HTTPS MITM、HTML/CSS/Scriptlet/Stealth/DoH 代答与两层隐私同意门禁 |
| **Phase 4：macOS SysExt + `SMAppService` Helper + QUIC/HTTP3 MITM** | 实现 `adshield-macos-helper`（`BundleProgram` + Root CA + 24h 内存 Intermediate CA + `pcblist_n` + 可选 `/dev/bpf`）、`adshield-netext-ffi`、Swift `NETransparentProxyProvider`（双入口 + per-datagram 复核 + 容器不可变快照 `mmap` + 热重载状态机）、`quinn`+`h3`（含 PQ 分片 Initial 重组器）与签名公证组装脚本 | `/Applications/AdShield.app` 实机激活验证三道闸、HTTP/3 MITM、`curl` 放行、FlClash 透明共存、关 UI 后开机自启、热切换不丢连接与断网零泄漏 |
| **Phase 5：浏览器生态、全套 NSH UI 与跨平台 Tier 2** | 实现 `adshield-nm`（直连 SysExt）+ MV3 扩展 + macOS Safari `.appex`（接入 `nsh.json` `macos.extensions`）；完善 NSH 桌面渐进披露 UI；按需扩展 Linux/Windows Tier 2 `smoltcp` TUN | 全平台 CI（含 Windows NASM 与 Android 单 ABI APK 体积护栏）、公证与完整 E2E 验收 |

### 9.2 实机 PoC 与合规前置验证清单（优先排查）
1. **Apple Entitlements 商务审批**：需向 Apple Developer 申请 Developer ID 的 `app-proxy-provider-systemextension` 与 `system-extension-install` Provisioning Profile；获批前 Phase 1–3 核心引擎可在 Tier 3 与集成测试中 100% 闭环开发验证。
2. **`_appliesToLoopback` 私有 ivar 实机验证**：在 macOS 14/15/26 实机确认 `NENetworkRule` 的 `_appliesToLoopback` 仍被内核接受，并验证 SysExt 拨号 `127.0.0.1:7890`（FlClash）与 `127.0.0.1:53` 时 100% 免疫重入回环。
3. **App Group 前缀 `MachServices` 与无弹窗信任 Root CA 实测**：在真机签名环境下验证沙盒 SysExt 连接 `$(TeamID).com.adshield.app.helper` 是否免除 `mach-lookup` 临时例外，以及非交互 `SMAppService.daemon` 调用 `SecTrustSettingsSetTrustSettings(..., kSecTrustSettingsDomainAdmin, NULL)` 的系统弹窗行为。
4. **PQ 分片 QUIC Initial 回放压测**：针对 Chrome/Safari 的 0-RTT、Retry token、后量子 `X25519MLKEM768` 分片与 UDP 乱序丢包构造 pcap 回放集成测试，验证首包时延与内存上界。
5. **第三方脚本/兼容性列表许可审计**：AdShield 采用 **Apache-2.0** 许可（[LICENSE](/Users/xxww/Code/REPO/adshield/LICENSE)）；在 Phase 3 引入任何 SSL 例外清单、Scriptlets 模板或 `ExtendedCss` 运行时之前，须逐项核查其上游开源许可（避免 GPL 传染，优先选用 Apache-2.0/MIT 或自研实现）。
