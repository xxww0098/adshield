<div align="center">
  <img src="assets/icon-macos.png" width="120" height="120" alt="AdShield 图标" />

  <h1>AdShield</h1>

  <p>
    <strong>全平台原生、纯本地运行的加密 DNS 隐私防火墙与 Safari 内容拦截器</strong><br />
    零 JS 虚拟机 · 零根证书劫持 · 纯 Rust + <a href="https://nsh.dev">Native Shell (NSH)</a> 构建
  </p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-2024_Edition-DEA584?logo=rust&logoColor=white" alt="Rust Edition 2024" />
    <a href="https://nsh.dev"><img src="https://img.shields.io/badge/UI-Native_Shell_(NSH)_0.7-0A7AFF" alt="Native Shell 0.7" /></a>
    <img src="https://img.shields.io/badge/Platforms-iOS_%7C_Android_%7C_macOS_%7C_Windows_%7C_Linux_%7C_Web-10B981" alt="全平台支持" />
    <img src="https://img.shields.io/badge/Privacy-100%25_本地运行-059669" alt="100% 本地隐私" />
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong>
  </p>

  <p>
    <a href="#核心特性">核心特性</a> ·
    <a href="#全平台支持矩阵">支持平台</a> ·
    <a href="#工作原理">工作原理</a> ·
    <a href="#规则来源与加密上游">规则来源</a> ·
    <a href="#项目架构">项目架构</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="#全平台构建与打包">构建打包</a> ·
    <a href="#参与贡献">参与贡献</a>
  </p>
</div>

---

**AdShield** 是一款基于 **Rust** 与 **[Native Shell (NSH)](https://nsh.dev)** 构建的开源全平台 **加密 DNS 隐私防火墙、追踪器拦截工具与 Safari 内容拦截器**。它将针对移动端严苛内存限制深度优化的多语法过滤引擎、DoH / DoT 加密 DNS 解析器、桌面端零证书系统代理以及各操作系统的原生守护能力整合在同一套 Rust 代码库中——直接渲染为各平台原生系统控件，**无 JavaScript 虚拟机、无 Electron/WebView 内存膨胀、无任何云端遥测上传**。

---

## 核心特性

- **8 大目标平台 100% 原生 UI（零 JS VM）** — 基于 `nsh-core` 与 `nsh-base` 纯 Rust 编写，同一套代码原生渲染至 **iOS (UIKit)**、**Android (原生 View)**、**macOS (AppKit)**、**Windows (Win32)**、**Linux (GTK)**、**Web (WebAssembly)**、**GPUI** 与 **终端 (TUI)**。
- **桌面端“零根证书”隐私过滤与故障关闭代理串联** — 同时提供本地混合 **HTTP / HTTPS `CONNECT` / SOCKS5 过滤代理**（`127.0.0.1:17890`）与 **本地 UDP DNS 代理**（`127.0.0.1:5353`）：
  - 基于目标域名与明文 HTTP 路径本地过滤追踪器连接，**无需安装根证书、不做 TLS 中间人解密（MITM）**，绝不破坏系统 HTTPS 信任链。
  - macOS 启用系统代理时自动将当前 `networksetup` 配置安全备份到应用私有目录（`0o600` 权限），支持**串联已有本地 HTTP 代理并遵循 Fail-Closed（故障关闭）原则**（上游代理不可用时绝不静默回退直连），并在暂停、退出或异常重启时精准还原系统网络设置。
- **严守移动端内存与隐私规范的本地防火墙**：
  - **iOS / iPadOS**：`NEPacketTunnelProvider` 本地加密 DNS 隧道采用精简编译模式（轻松控制在 **15 MiB** 扩展内存上限以内，无头隧道内默认关闭内存查询日志），配合 WebKit 安全四层优先级 **Safari 内容拦截器**（`SFContentBlockerManager`）以及免占 VPN 槽位的 `.mobileconfig` 加密 DNS 描述文件导出。
  - **Android**：免 Root `android.net.VpnService` 本地 IPv4/IPv6 双栈虚拟网卡（`10.111.222.1/24`、`fd66::1/126`），支持分应用绕过（`addDisallowedApplication`）、`VISIBILITY_SECRET` 锁屏隐私通知与 Panic 安全的 JNI 0.22 桥接。
- **高性能多语法规则引擎与 CNAME 反伪装** — 采用反向标签域名前缀树（Reversed-Label Domain Trie），毫秒级编译标准 DNS 规则（`||domain^`、`@@` 例外规则）、**Hosts (`/etc/hosts`)**、**通配符**、**正则表达式**与 **域名规则集**（`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD`）；完整支持 `$important`、`$badfilter`、`$denyallow`、`$dnstype`、页面元素隐藏（`##`）以及上游响应全链路 **CNAME 反伪装检测**。
- **纯 BYOL 自定义规则源 + GitHub 智能镜像加速** — 二进制包内**零内置拦截规则**，所有过滤规则均由用户自行添加的 `https://` 订阅链接（添加即自动拉取编译）、导入的本地规则文件（`local://<文件名>`）或自定义规则提供。公开 GitHub 规则链接默认启用多通道智能加速（`ghfast.top`、`gh-proxy.com`、`ghproxy.net`、`jsDelivr`、自定义 `https://` 镜像及直连回退）；含查询参数（`?`）、认证信息（`@`）或 `gist.github*` 的链接始终强制 **HTTPS 直连**。
- **自适应流体设计与编译期检查的 5 语言国际化** — 以 `760pt` 为响应式断点，在桌面/平板双栏 Bento 仪表盘与手机悬浮胶囊底栏间无缝切换；提供浅色/深色双主题、5 组 Material You 动态强调色、尊重系统“减弱动态效果”的弹簧物理动效，以及编译期穷尽校验的多语言支持（`跟随系统`、**简体中文**、**繁體中文**、**English**、**日本語**、**한국어**）。

---

## 全平台支持矩阵

| 平台 | NSH 原生宿主 | 系统级拦截机制与原生系统集成 |
| :--- | :--- | :--- |
| **iOS 与 iPadOS** | Native UIKit | `NEPacketTunnelProvider` 本地加密 DNS 防火墙（15 MiB 内存预算）· Safari 内容拦截 JSON（`SFContentBlockerManager`）· `.mobileconfig` DoH/DoT 描述文件 · Apple 隐私清单（`PrivacyInfo.xcprivacy`）· 系统分享面板 · `adshield://` 深链接 |
| **Android** | Native Android Views | 免 Root `VpnService` IPv4/IPv6 本地 DNS TUN 隧道 · 分应用绕过 · `VISIBILITY_SECRET` 隐私前台通知 · Panic 安全 JNI 0.22 桥接 · 系统分享与本地规则导入 |
| **macOS** | Native AppKit | 防崩溃系统代理接管（`127.0.0.1:17890`，支持本地代理 Fail-Closed 串联）· 本地 UDP DNS（`127.0.0.1:5353`）· 菜单栏托盘与原生菜单 · 全局快捷键（`⌘⇧A`）· 开机自启（`SMAppService`）· 隐私脱敏系统日志（`os_log`） |
| **Windows** | Native Win32 | 本地 HTTP/HTTPS/SOCKS5 过滤代理（`127.0.0.1:17890`）· 本地 UDP DNS（`127.0.0.1:5353`）· 系统托盘与原生菜单栏 · 全局快捷键（`Ctrl+Shift+A`）· 开机自启 · 原生文件对话框 |
| **Linux** | Native GTK（`AppImage` / `Flatpak`） | 本地 HTTP/HTTPS/SOCKS5 过滤代理（`127.0.0.1:17890`）· 本地 UDP DNS（`127.0.0.1:5353`）· 系统托盘与菜单栏 · 全局快捷键（`Ctrl+Shift+A`）· XDG 自启动 · `resolvectl` DNS 配置命令 |
| **Web (浏览器)** | WebAssembly (`wasm32-unknown-unknown`) | 浏览器内纯 Rust 规则前缀树编译 · 实时域名规则诊断器 · 远程 HTTPS 订阅同步 · Safari JSON / `.mobileconfig` 规则导出 |
| **GPUI 与 TUI** | NSH GPUI / 终端宿主 | 同一套 Rust 业务逻辑与响应式状态可直接运行于 GPU 加速桌面渲染器与终端字符界面 |

---

## 工作原理

```mermaid
flowchart LR
    subgraph Clients["设备与浏览器流量入口"]
        Mobile["iOS PacketTunnel / Android VpnService (IPv4 & IPv6 DNS TUN)"]
        DesktopProxy["桌面端 HTTP · HTTPS CONNECT · SOCKS5 代理 (:17890)"]
        DesktopDns["桌面端本地 UDP DNS (:5353)"]
        Safari["iOS / macOS Safari WebKit"]
    end

    subgraph Core["AdShield Rust 本地核心"]
        Engine["adshield-filter\n反向域名 Trie · 正则 · 路径与元素隐藏规则"]
        Resolver["adshield-dns\nRFC 1035 编解码 · TTL 缓存 · CNAME 反伪装"]
        Logs["可选纯内存实时活动日志"]
    end

    subgraph Upstreams["加密解析与代理串联出口"]
        DoH["DoH / DoT 加密上游\n(Cloudflare · Quad9 · AliDNS)"]
        Chain["可选串联本地 HTTP 代理\n(Fail-Closed 转发)"]
    end

    Mobile --> Resolver
    DesktopDns --> Resolver
    DesktopProxy --> Engine
    Resolver <--> Engine
    Safari -. "四层优先级 Content Blocker JSON" .-> Engine
    Resolver -- "放行且未命中缓存" --> DoH
    DoH -- "回包校验 CNAME 链" --> Engine
    DesktopProxy -- "放行连接转发" --> Chain
    Resolver --> Logs
    DesktopProxy --> Logs
```

1. **前置微秒级规则匹配**：无论是移动端 TUN 虚拟网卡截获的本地 DNS 报文、桌面端 `:5353` DNS 查询，还是 `:17890` 系统代理收到的域名与明文 HTTP 路径，均在本地通过 `adshield-filter` 的反向域名 Trie 树即时判定；命中的追踪与恶意请求直接在本地合成拦截响应（`0.0.0.0` / `::`、`NXDOMAIN`、`REFUSED` 或代理 `403` / SOCKS5 `0x02`），零外部网络开销。
2. **加密上游解析与 CNAME 反伪装**：放行的 DNS 请求在未命中 TTL 缓存时，通过纯 Rust `rustls` 实现的 **DoH (RFC 8484)** 或 **DoT (RFC 7858)**（内置 IPv4/IPv6 双栈引导 IP）加密转发；收到上游回答后，解析器会遍历整条 `CNAME` 别名链再次比对规则库，精准拦截伪装在第一方子域名下的第三方追踪器。
3. **WebKit 安全规则导出**：针对 Safari，导出器严格按照“普通拦截 -> 白名单与 `$denyallow` -> `$important` 强制拦截 -> `$important` 强制放行”四层顺序生成符合 WebKit 正则规范的 JSON 或 `.mobileconfig` 加密 DNS 描述文件，即使在规则条数受限时也绝不截断用户白名单与防误杀规则。

---

## 规则来源与加密上游

AdShield **不内置任何拦截规则列表**。即使当前为 0 条过滤规则，加密 DNS 转发仍可直接就绪；您完全掌控设备上加载的每一条规则：

- **HTTPS 链接源订阅（BYOL）**：在 **过滤规则 -> 订阅列表** 中直接粘贴受信任的 `https://` 规则列表链接（名称留空时将自动从链接推导），应用会自动校验响应（拦截 Wi-Fi 认证页 HTML、错误 JSON 及超过 `8 MiB` 的文件）并即时编译生效。
- **GitHub 智能镜像加速**：针对公开 GitHub 规则链接，默认自动择优并故障切换多条加速通道（`ghfast.top`、`gh-proxy.com`、`ghproxy.net`、`jsDelivr`、用户自定义 `https://` 镜像及直连回退），可在 **设置 -> 高级设置** 中自由切换（`智能` / `jsDelivr` / `GHProxy` / `自定义` / `直连`）。携带查询参数（`?`）、认证信息（`@`）或指向 `gist.github*` 的敏感链接始终绕过所有镜像，仅走 **HTTPS 直连**。
- **本地规则导入与自定义规则**：支持导入本地 `.txt` / `.list` / `.hosts` 文件（仅保存文件名 `local://<文件名>`），或在应用内直接编写域名、通配符、Hosts、元素隐藏（`##`）与放行（`@@`）规则。

<details>
<summary><strong>加密 DNS 上游预设</strong>（点击展开）</summary>

| 预设 ID | 服务商 | 协议 | 端点地址 | IPv4 / IPv6 双栈引导地址 |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare-doh` | **Cloudflare DoH** *(默认)* | DNS-over-HTTPS | `https://cloudflare-dns.com/dns-query` | `1.1.1.1` / `2606:4700:4700::1111` |
| `quad9-doh` | **Quad9 Security DoH** | DNS-over-HTTPS | `https://dns.quad9.net/dns-query` | `9.9.9.9` / `2620:fe::fe` |
| `cloudflare-dot` | **Cloudflare DoT** | DNS-over-TLS | `tls://cloudflare-dns.com:853` | `1.1.1.1` / `2606:4700:4700::1111` |
| `alidns-doh` | **阿里公共 DNS DoH** *(可选)* | DNS-over-HTTPS | `https://dns.alidns.com/dns-query` | `223.5.5.5` / `2400:3200::1` |

</details>

---

## 项目架构

```text
adshield/
├── Cargo.toml                        # Workspace 工作区配置与根应用 (`adshield`, Rust 2024)
├── nsh.json                          # NSH 应用清单（多平台图标、系统权限能力、iOS App Group、Android 权限）
├── LICENSE / NOTICE / THIRD_PARTY_LICENSES.md # Apache-2.0 许可证、归属声明与第三方 Rust 依赖许可清单
├── dev.sh                            # 单实例热重载开发启动脚本（`./dev.sh` 启动 / `./dev.sh stop` 停止）
├── App.test.tsx                      # 覆盖 iOS、Android、桌面端与 Web 视口的无头 NSH 端到端测试套件
├── assets/                           # 全平台矢量 SVG 源码与 1024px 图标（macOS、iOS、Android 自适应图标、托盘）
├── src/
│   ├── lib.rs                        # 根组件 (`App`)、响应式窗口外壳与核心单元测试
│   ├── main.rs                       # 桌面端原生入口（`1040×720` 自适应窗口）
│   ├── state.rs                      # 响应式 `AppController`、持久化存储、规则同步、导出与本地代理生命周期
│   ├── system_proxy.rs               # 防崩溃系统代理接管、本地上游代理串联检测与无头测试 Fake 隔离
│   ├── desktop_shell.rs              # 系统托盘、原生应用菜单栏、全局快捷键、开机自启与深链接监听
│   ├── mobile_platform.rs            # Android/iOS 原生桥接助手与本地 DNS VPN 生命周期
│   ├── i18n.rs                       # 编译期完备性校验的多语言引擎（跟随系统 / 简中 / 繁中 / 英 / 日 / 韩）
│   ├── logging.rs / os_log.c         # 隐私加固 `tracing` 日志：默认无持久化文件 + 脱敏 macOS `os_log`
│   └── ui/                           # 原生自适应界面模块：
│       ├── theme.rs / icons.rs       # 浅/深色盘、5 组 Material You 种子色与自绘矢量图标
│       ├── motion.rs / feedback.rs   # 弹簧物理动效（支持减弱动态效果）、确认弹窗与顶部悬浮 Toast
│       ├── nav.rs                    # 宽屏左侧垂直导航栏 (>= 760pt) + 窄屏底部悬浮胶囊导航 (< 760pt)
│       ├── protection.rs             # 护盾主控台、实时流量波形面板、拦截模式与域名规则诊断器
│       ├── filters.rs                # 置顶 HTTPS 规则链接源表单（BYOL）、本地导入、自定义规则与导出器
│       ├── activity.rs               # 可选纯内存 DNS/代理请求流与一键放行/拦截覆盖操作
│       └── settings.rs               # 隐私声明与数据清理、语言与外观、加密上游与 GitHub 镜像加速设置
├── crates/
│   ├── adshield-filter/              # 纯计算多语法过滤引擎（`trie`、`rule`、`engine`、`presets`
│   │                                 # 零内置规则校验、`mirror` GitHub 智能加速、`export`）
│   ├── adshield-dns/                 # RFC 1035 编解码、IPv4/IPv6 TUN 报文构建、DoH/DoT 上游、
│   │                                 # TTL 缓存、`log_store`、`LocalDnsServer` 与 `HttpFilterProxy`
│   └── adshield-ffi/                 # Panic 安全的 C-ABI 接口 (`include/adshield_ffi.h`) 与 Android JNI 桥接
├── platform/
│   ├── ios/                          # Swift `NEPacketTunnelProvider`、Safari 内容拦截扩展、`Info.plist`、
│   │                                 # `PrivacyInfo.xcprivacy` 隐私清单与宿主桥接
│   └── android/                      # Java/Kotlin `AdShieldVpnService`（本地 TUN + 分应用绕过）、清单与 JNI 封装
└── scripts/
    ├── build-all.sh                  # 支持全部 11 个目标平台的统一构建与打包脚本
    ├── build-android-vpn-jar.sh      # 将 `AdShieldVpnService.java` 编译为 `adshield-vpn.jar`
    ├── build-mobile.sh               # 转发至 `build-all.sh` 的移动端兼容包装脚本
    └── generate-icons.py             # 确定性矢量与超采样 1024px PNG 图标生成脚本
```

---

## 快速开始

### 环境要求

- **Rust 工具链**：`1.85+`（支持 Rust **2024 Edition**），推荐通过 [rustup.rs](https://rustup.rs) 安装
- **NSH CLI (`0.7+`)**：参考 [nsh.dev](https://nsh.dev) 安装，用于热重载开发预览、跨平台无头端到端测试与原生安装包构建（桌面端亦可直接使用标准 `cargo run` 与 `cargo test`）

### 本地开发与运行

```sh
# 克隆仓库
git clone https://github.com/xxww0098/adshield.git
cd adshield

# 方式一：使用热重载开发脚本（重复执行会自动优雅结束上一实例）
./dev.sh
# 随时停止后台开发实例：
./dev.sh stop

# 方式二：直接通过 NSH CLI 或 Cargo 启动原生桌面窗口
nsh run
# 或
cargo run --features desktop-bin
```

### 测试与代码质量验证

```sh
# 1. 运行全部 Rust 单元测试、DNS 报文、IPv4/IPv6 TUN、HTTP/SOCKS5 代理、过滤合规及 FFI 测试
cargo test --workspace --all-features

# 2. 验证 WebAssembly (`wasm32-unknown-unknown`) 浏览器端编译兼容性
cargo check --target wasm32-unknown-unknown -p adshield --lib

# 3. 运行 Clippy 静态检查（零警告标准）
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 4. 类型检查并执行跨平台（iOS、Android、macOS、Windows、Linux、Web）无头端到端 UI 测试
nsh check
nsh test
```

---

## 全平台构建与打包

通过 [`scripts/build-all.sh`](./scripts/build-all.sh) 一键构建各平台原生安装包：

```sh
# 桌面端安装包
./scripts/build-all.sh macos           # macOS AppKit (.app)
./scripts/build-all.sh windows         # Windows Win32 可执行文件 / 安装包
./scripts/build-all.sh linux           # Linux GTK 二进制 / 安装包
./scripts/build-all.sh linux-appimage  # Linux AppImage 便携包
./scripts/build-all.sh linux-flatpak   # Linux Flatpak 包

# Web 端 (WebAssembly)
./scripts/build-all.sh web             # 浏览器静态 WASM 产物

# 移动端应用
./scripts/build-all.sh ios-sim         # iOS 模拟器应用 + Rust FFI 静态库（需 macOS + Xcode）
./scripts/build-all.sh ios             # iOS 真机 XCFramework + 签名 .ipa（需 Apple 开发者签名）
./scripts/build-all.sh android         # Android JNI (.so) + APK（需 Android SDK/NDK + cargo-ndk）

# 实验性 NSH 宿主
./scripts/build-all.sh gpui            # GPU 加速 GPUI 桌面宿主
./scripts/build-all.sh tui             # 终端 TUI 宿主
```

### 平台部署说明

- **桌面端（macOS / Windows / Linux）**：经用户确认后运行零证书过滤代理（`127.0.0.1:17890`）与本地 UDP DNS 代理（`127.0.0.1:5353`）。macOS 开启系统代理后将自动配置当前活跃网卡，并以 Fail-Closed 模式串联已有本地 HTTP 代理；Windows 与 Linux 可在 **设置** 中一键复制系统 DNS/代理配置命令。
- **iOS 真机签名与 Safari 内容拦截器**：编译真机 `NEPacketTunnelProvider` 隧道扩展需要具备 `Network Extensions` (`packet-tunnel-provider`) 权限的 Apple Developer 账号。主应用与两个扩展均包含标准 `PrivacyInfo.xcprivacy` 隐私清单，且 App Group 共享配置已启用 `isExcludedFromBackup = true` 与 `NSFileProtectionCompleteUntilFirstUserAuthentication`。也可在 **过滤规则 -> 导出** 中生成 **iOS 加密 DNS 描述文件 (`.mobileconfig`)** 与 **Safari 内容拦截 JSON**。
- **Android**：基于标准免 Root `android.net.VpnService`，禁用云端自动备份（`android:allowBackup="false"`）并使用 `VISIBILITY_SECRET` 隐私前台通知；首次开启保护时系统会弹出一次性本地 VPN 授权提示。
- **运行日志诊断**：正式发行版默认**不写入**持久化磁盘日志（仅在显式设置 `ADSHIELD_FILE_LOG=1` 时以 `0o600` 权限记录），且 macOS `os_log` 采用 `%{private}s` 隐私脱敏。用户可随时在 **设置** 中一键清空全部本地数据、缓存与日志。

---

## 快捷键与 `adshield://` 深链接

所有涉及修改保护状态或新增订阅的 `adshield://` 深链接均需在应用内经用户明确确认后才执行。

| 功能操作 | 桌面端快捷键 | URL Scheme 深链接 |
| :--- | :--- | :--- |
| 切换保护开关 | `Cmd/Ctrl + Shift + P`（应用内）· `Cmd/Ctrl + Shift + A`（全局） | `adshield://toggle`（或 `pause` / `resume`，需应用内确认） |
| 立即更新订阅规则 | `Cmd/Ctrl + R` | — |
| 切换功能页面 | `Cmd/Ctrl + 1..4`（保护 · 规则 · 活动 · 设置） | `adshield://filters` · `activity` · `settings` |
| 诊断指定域名 | — | `adshield://check?domain=tracker.example` |
| 添加外部 HTTPS 规则订阅 | — | `adshield://add-list?name=MyList&url=https://...`（需应用内确认） |

---

## 安全与隐私承诺

- **零遥测、零账号体系、零启动静默联网**：所有 DNS 解析、HTTP/SOCKS5 代理判定、自定义规则与可选活动日志完全保存在本机，绝不向第三方服务器上传用户数据；移动端与 App Store 构建不包含外部二进制自动更新器或启动回传请求。
- **启用前隐私告知与纯内存查询日志**：首次开启本地 VPN 或系统代理前，应用会清晰展示本地数据处理说明并获取用户明确授权。活动查询日志仅存放在有限容量的内存中、支持一键关闭、永不落盘，且在移动端无头隧道扩展内默认彻底禁用。
- **拒绝根证书与 TLS 解密**：桌面端过滤代理仅检查握手目标主机名（`CONNECT` / SOCKS5 域名）与明文 HTTP 请求路径，绝不签发或安装自签名 CA 证书，彻底杜绝证书私钥泄露风险。
- **加密上游与防御性解析**：
  - 全链路采用纯 Rust `rustls` + `webpki-roots`，无 OpenSSL C 代码攻击面，默认采用全球加密 DoH 上游（`cloudflare-doh`）。
  - 远程订阅强制要求 `https://`，含查询参数/凭据或 Gist 的链接强制直连，镜像日志仅记录脱敏主机名，并自动拦截 Wi-Fi 认证页（Captive Portal HTML）、错误 JSON 响应、非法 WebKit CSS 选择器与超大响应体（`> 8 MiB`）。
  - RFC 1035 报文解析器严格防御压缩指针死循环、`> 255` 字节域名放大攻击、RDATA 越界读取及 UDP 事务 ID（TXID）欺骗。
  - C-ABI 与 JNI 边界内置 Panic 捕获（`ADSHIELD_ERR_PANIC`）与原子级目录热重载，确保损坏的规则输入绝不会导致移动端 VPN 隧道闪退或断网。

---

## 参与贡献

非常欢迎提交 Issue、Pull Request、过滤兼容性测试用例或国际化改进！

1. Fork 本仓库并创建特性分支（`git checkout -b feat/your-improvement`）。
2. 提交前请确保代码通过格式化、零警告静态检查与全量测试：
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   ```
3. 如修改了界面文案（`src/i18n.rs`）或交互布局，请确保全部 5 种语言通过编译期检查，并使用 `./dev.sh` 或 `nsh test` 验证桌面宽屏（`>= 760pt`）与移动窄屏（`< 760pt`）表现。
4. 提交 Pull Request 并简要说明改动背景与验证方式。

---

## 致谢

- **[Native Shell (NSH)](https://nsh.dev)** 提供纯 Rust 跨平台原生 UI 渲染与系统集成运行时。
- 感谢所有宽松许可 Rust 开源库作者为 AdShield 的 DNS、TLS 与原生外壳层提供坚实基础（完整归属与许可清单见 [`NOTICE`](./NOTICE) 与 [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)）。

---

## 开源许可

本项目基于 **[Apache License, Version 2.0](./LICENSE)** 许可证开源。第三方依赖归属与许可全文请参阅 [`NOTICE`](./NOTICE) 和 [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)。
