<div align="center">
  <img src="assets/icon-macos.png" width="120" height="120" alt="AdShield 图标" />

  <h1>AdShield</h1>

  <p>
    <strong>全平台原生、纯本地运行的加密 DNS 隐私防火墙与 Safari / 浏览器助手</strong><br />
    零 JS 虚拟机 · 默认零根证书 · 纯 Rust + <a href="https://nsh.dev">Native Shell (NSH)</a> 构建
  </p>

  <p>
    <a href="https://github.com/xxww0098/adshield/releases"><img src="https://img.shields.io/github/v/release/xxww0098/adshield?color=0A7AFF&label=Release" alt="最新版本" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Rust-2024_Edition-DEA584?logo=rust&logoColor=white" alt="Rust Edition 2024" />
    <a href="https://nsh.dev"><img src="https://img.shields.io/badge/UI-Native_Shell_(NSH)_0.7-0A7AFF" alt="Native Shell 0.7" /></a>
    <img src="https://img.shields.io/badge/Platforms-iOS_%7C_Android_%7C_macOS_%7C_Windows_%7C_Linux_%7C_Web-10B981" alt="全平台支持" />
    <img src="https://img.shields.io/badge/Privacy-100%25_本地运行-059669" alt="100% 本地隐私" />
  </p>

  <p>
    <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="./CHANGELOG.md">更新日志</a>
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

**AdShield** 是一款基于 **Rust** 与 **[Native Shell (NSH)](https://nsh.dev)** 构建的开源全平台 **加密 DNS 隐私防火墙、追踪器拦截工具与 Safari / 浏览器助手**。它在单一 Rust 工作区内整合了针对移动端内存严苛限制优化的多语法规则引擎、**DoH / DoT / DoQ / DNSCrypt / `sdns://`** 加密解析栈、默认零根证书的桌面端过滤代理、macOS 原生 `NETransparentProxyProvider` 与隔离域浏览器扩展，以及各平台的原生系统集成——直接渲染为各操作系统原生控件，**无 JavaScript 虚拟机、无 Electron/WebView 内存膨胀、无任何云端遥测上传**。

---

## 核心特性

- **8 大目标平台 100% 原生 UI（零 JS VM）** — 基于 `nsh-core` 与 `nsh-base` 纯 Rust 编写，同一套代码原生渲染至 **iOS (UIKit)**、**Android (原生 View)**、**macOS (AppKit)**、**Windows (Win32)**、**Linux (GTK)**、**Web (WebAssembly)**、**GPUI** 与 **终端 (TUI)**。
- **完整加密 DNS 协议栈** — 纯 Rust `rustls` 实现 **DoH (RFC 8484，HTTP/2 + HTTP/1.1)**、**DoT (RFC 7858)**、**DNSCrypt v2**、自定义 **`sdns://` DNS Stamp** 与 **SVCB/HTTPS 记录过滤**，并在桌面端启用 **DoQ (RFC 9250)**（桌面端启用 `doh-h2` / `doq` / `dnscrypt`；移动端精简构建支持 `DoH / DoT / DNSCrypt` 且不拉入 `quinn` 以守住内存与 APK 体积预算），内置 10 组双栈加密上游预设、TTL 缓存与全链路 **CNAME 反伪装检测**。
- **默认零根证书桌面防护 + macOS 原生伴随架构** — 通过统一的 `ControlPlaneBackend` 调度多层级运行时：
  - **Layer 1（默认，零根证书）**：运行本地混合 **HTTP / HTTPS `CONNECT` / SOCKS5 过滤代理**（`127.0.0.1:17890`，由 `adshield-proxy` 驱动；直连目标通过已配置的加密 `DnsResolver` 解析，串联上游代理时保持域名透传）与 **本地 UDP/TCP DNS 代理**（优先监听 `127.0.0.1:5353`，若端口被占用则自动回退到系统分配的回环端口），无需安装系统根证书即可过滤追踪器主机名与明文 HTTP 路径；macOS 保留已有系统代理。暂停、退出或崩溃恢复时，只还原仍由 AdShield 管理的代理与绕过列表。
  - **macOS Tier 1 与浏览器助手**：提供 Swift `NETransparentProxyProvider`（`adshield-netext-ffi`，含流量门控与 HTTP/3 支持，仅在已签名安装且资格探测通过时启用）、零 setuid 的 `SMAppService.daemon` 后台助手（`adshield-macos-helper`）、隔离域 Browser / Safari Web 扩展通信宿主（`adshield-nm`），以及需用户经向导显式开启的 **可选 Layer 2 HTTPS 过滤**（`adshield-tls`，持久化本机个人根证书且私钥严格 `0600`、实时通过 `/cert.cer` 导出，零特权代理模式下需用户手动信任，绝不静默修改系统根证书库）。
- **严守移动端内存与隐私规范的本地防火墙（仅虚拟 DNS 路由）**：移动端本地 VPN 仅路由虚拟 DNS 报文，非 DNS 业务 TCP/UDP 流量不经隧道保持原生速度；支持 **DoH / DoT / DNSCrypt v2** 与自定义 `sdns://` 同步（为严控扩展内存与包体，移动端不包含 DoQ/`quinn`）：
  - **iOS / iPadOS**：`NEPacketTunnelProvider` 本地加密 DNS 隧道（轻松控制在 **15 MiB** 扩展内存上限内，无头隧道默认关闭内存查询日志），配合 WebKit 安全四层优先级 **Safari 内容拦截器**（`SFContentBlockerManager`）以及免占 VPN 槽位的 `.mobileconfig` 加密 DNS 描述文件导出。
  - **Android**：将免 Root `AdShieldVpnService` 直接内嵌至分 ABI 优化包（`arm64-v8a`、`armeabi-v7a`），提供 IPv4/IPv6 双栈虚拟 DNS 本地 TUN（`10.111.222.1/24` -> `10.111.222.2/32`、`fd66::1/126` -> `fd66::2/128`）、分应用绕过、`VISIBILITY_SECRET` 隐私前台通知、条件式预测性返回手势（Predictive Back）、软键盘安全区适配与 Panic 安全的进程内 JNI 桥接。
- **高性能多语法规则引擎、零拷贝快照与差分管理器** — 采用反向标签域名前缀树编译标准 DNS 规则（`||domain^`、`@@` 例外规则）、**Hosts (`/etc/hosts`)**、**通配符**、**正则**与 **域名规则集**（`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD`），支持 `$important`、`$badfilter`、`$denyallow`、`$dnstype`、`$removeparam`、元素隐藏（`##`）、mmap 二进制快照（`snapshot.rs`）及差分订阅管理器（`adshield-flm`）。
- **纯 BYOL 自定义规则源 + GitHub 智能镜像加速** — 二进制包内**零内置拦截规则**，所有规则均由用户自行添加的 `https://` 订阅（含 `abp:subscribe`）、本地规则文件（`local://<文件名>`）或自定义规则提供。公开 GitHub 链接默认启用多通道智能加速（`ghfast.top`、`gh-proxy.com`、`ghproxy.net`、`jsDelivr`、自定义 `https://` 镜像及直连回退）；含 `?`、`@` 或 `gist.github*` 的链接始终强制 **HTTPS 直连**。
- **设计系统 SSOT 与编译期 5 语言国际化** — 以 `src/ui/theme.rs` 为全端视觉单一事实源，提供浅色/深色主题、5 组 Material You 种子色、实时流量波形折线、规则诊断器一键放行/拦截（含撤销同步）、尊重系统“减弱动态效果”的弹簧与徽章动效，以及模块化编译期多语言支持（`跟随系统`、**简体中文**、**繁體中文**、**English**、**日本語**、**한국어**）。

---

## 全平台支持矩阵

| 平台 | NSH 原生宿主 | 系统级拦截机制与原生系统集成 |
| :--- | :--- | :--- |
| **iOS 与 iPadOS** | Native UIKit | `NEPacketTunnelProvider` 虚拟 DNS 专用防火墙（15 MiB 预算；支持 DoH / DoT / DNSCrypt 与 `sdns://`）· Safari 内容拦截 JSON（`SFContentBlockerManager`）· `.mobileconfig` 加密 DNS 描述文件 · `PrivacyInfo.xcprivacy` · 系统分享面板 · `adshield://` / `abp:` / `sdns://` 深链接 |
| **Android** | Native Android Views | 内嵌免 Root `AdShieldVpnService` IPv4/IPv6 虚拟 DNS 本地 TUN（支持 DoH / DoT / DNSCrypt 与 `sdns://`；分 ABI `arm64-v8a` & `armeabi-v7a` APK）· 分应用绕过 · `VISIBILITY_SECRET` 隐私前台通知 · 预测性返回与键盘联动底栏 · Panic 安全 JNI 桥接 |
| **macOS** | Native AppKit | 默认零证书系统代理（`127.0.0.1:17890`，支持加密 DNS 拨号、局域网绕过合并还原与 Fail-Closed 本地代理串联）· 本地 UDP/TCP DNS（优先 `:5353`，冲突回退 `:0`）· DoH/DoT/DoQ/DNSCrypt · Tier 1 `NETransparentProxyProvider` + `SMAppService.daemon` 助手（`adshield-macos-helper`）· Browser / Safari 扩展助手（`adshield-nm`）· 菜单栏托盘、`⌘⇧A` 快捷键与脱敏 `os_log` |
| **Windows** | Native Win32 | 本地 HTTP/HTTPS/SOCKS5 过滤代理（`127.0.0.1:17890`，支持加密 DNS）· 本地 UDP/TCP DNS（优先 `:5353`，冲突回退 `:0`）· DoH/DoT/DoQ/DNSCrypt · 一键复制 PowerShell `nslookup -port=...` 与 `HTTP_PROXY`/`NO_PROXY` 配置命令 · 原生安装程序（`setup.exe`）与便携 `.zip` · 系统托盘与原生菜单 · 全局快捷键（`Ctrl+Shift+A`）· 开机自启 · 原生文件对话框 |
| **Linux** | Native GTK（`AppImage` / `Flatpak`） | 本地 HTTP/HTTPS/SOCKS5 过滤代理（`127.0.0.1:17890`，支持加密 DNS）· 本地 UDP/TCP DNS（优先 `:5353`，冲突回退 `:0`）· DoH/DoT/DoQ/DNSCrypt · 一键复制 `dig`/`resolvectl` DNS 与 `HTTP_PROXY`/`NO_PROXY` 配置命令 · 系统托盘与菜单栏 · 全局快捷键（`Ctrl+Shift+A`）· XDG 自启动 |
| **Web (浏览器)** | WebAssembly (`wasm32-unknown-unknown`) | 浏览器内纯 Rust 规则前缀树编译 · 实时域名规则诊断器 · 远程 HTTPS 订阅同步 · Safari JSON / `.mobileconfig` 规则导出 |
| **GPUI 与 TUI** | NSH GPUI / 终端宿主 | 同一套 Rust 业务逻辑与响应式状态可直接运行于 GPU 加速桌面渲染器与终端字符界面 |

---

## 工作原理

```mermaid
flowchart LR
    subgraph Clients["设备与浏览器流量入口"]
        Mobile["iOS PacketTunnel / Android AdShieldVpnService\n(IPv4 & IPv6 DNS TUN)"]
        DesktopProxy["桌面端 HTTP · HTTPS CONNECT · SOCKS5 (:17890)\n/ macOS NETransparentProxyProvider"]
        DesktopDns["桌面端本地 UDP DNS (:5353)"]
        Extensions["Safari 内容拦截器与浏览器助手 (adshield-nm)"]
    end

    subgraph Core["AdShield Rust 本地核心"]
        Engine["adshield-filter + adshield-flm\n反向域名 Trie · 完整规则 · Mmap 快照"]
        Resolver["adshield-dns\nRFC 1035 · SVCB/HTTPS · TTL 缓存 · CNAME 反伪装"]
        Proxy["adshield-proxy + 可选 adshield-tls\n默认零根证书 · Fail-Closed 串联 · 隐私伪装"]
        Logs["可选纯内存活动日志与实时流量波形"]
    end

    subgraph Upstreams["加密解析与代理串联出口"]
        DoH["DoH · DoT · DoQ · DNSCrypt · sdns://\n(10 组精选预设 + 自定义 Stamp)"]
        Chain["可选串联本地 HTTP 代理\n(Fail-Closed 转发)"]
    end

    Mobile --> Resolver
    DesktopDns --> Resolver
    DesktopProxy --> Proxy
    Proxy <--> Engine
    Resolver <--> Engine
    Extensions -. "四层 Safari JSON / Native Messaging" .-> Engine
    Resolver -- "放行且未命中缓存" --> DoH
    DoH -- "回包校验 CNAME 链" --> Engine
    Proxy -- "放行连接转发" --> Chain
    Resolver --> Logs
    Proxy --> Logs
```

1. **前置微秒级规则匹配**：移动端 TUN 虚拟网卡截获的 DNS 报文、桌面端 `:5353` DNS 查询以及 `:17890` / `NETransparentProxyProvider` 流量均在本地通过 `adshield-filter` 的反向域名 Trie 与 mmap 快照即时判定；命中规则后直接在本地合成拦截响应（`0.0.0.0` / `::`、`NXDOMAIN`、`REFUSED` 或代理 `403` / SOCKS5 `0x02`），零外部网络开销。
2. **多协议加密解析、SVCB 过滤与 CNAME 反伪装**：放行的 DNS 未命中缓存请求通过纯 Rust **DoH (RFC 8484)**、**DoT (RFC 7858)**、**DoQ (RFC 9250)** 或 **DNSCrypt v2**（支持预设或 `sdns://` Stamp）加密转发；收到上游应答后遍历完整 `CNAME` 链并校验 `SVCB`/`HTTPS` 记录，精准拦截第一方伪装追踪器。
3. **WebKit 安全规则导出与隔离域扩展**：针对 Safari，导出器按四层严格优先级生成 WebKit 合规 JSON 或 `.mobileconfig` 加密 DNS 描述文件；桌面端浏览器与 Safari 助手通过 `adshield-nm` 与本地核心通信，不在网页上下文注入任何脚本令牌。

---

## 规则来源与加密上游

AdShield **不内置任何拦截规则列表**。即使当前为 0 条过滤规则，加密 DNS 转发仍可直接就绪；您完全掌控设备上加载的每一条规则：

- **HTTPS 链接源订阅（BYOL）**：在 **过滤规则 -> 订阅列表** 中粘贴受信任的 `https://` 规则列表链接（或通过 `abp:subscribe` 唤起），自动拦截 Wi-Fi 认证页 HTML、错误 JSON 及超限响应（`<= 8 MiB`），支持通过 `adshield-flm` 进行差分更新并即时编译生效。
- **GitHub 智能镜像加速**：针对公开 GitHub 规则链接，默认自动择优并故障切换多条加速通道（`ghfast.top`、`gh-proxy.com`、`ghproxy.net`、`jsDelivr`、用户自定义 `https://` 镜像及直连回退），可在 **设置 -> 高级设置** 中自由切换（`智能` / `jsDelivr` / `GHProxy` / `自定义` / `直连`）。携带 `?`、`@` 或指向 `gist.github*` 的敏感链接始终仅走 **HTTPS 直连**。
- **本地规则导入、自定义规则与一键覆盖**：支持导入本地 `.txt` / `.list` / `.hosts` 文件（仅保留文件名 `local://<文件名>`），编写域名、通配符、Hosts、`$removeparam`、元素隐藏（`##`）与放行（`@@`）规则，并可在 **规则诊断器** 与 **活动日志** 中一键放行/拦截（支持撤销并即时同步判定结果）。

<details>
<summary><strong>加密 DNS 上游预设</strong>（10 组预设 + 自定义 <code>sdns://</code> DNS Stamp，点击展开）</summary>

| 预设 ID | 服务商 | 协议 | 端点地址 | IPv4 / IPv6 双栈引导地址 |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare-doh` | **Cloudflare DoH** *(默认)* | DNS-over-HTTPS | `https://cloudflare-dns.com/dns-query` | `1.1.1.1` / `2606:4700:4700::1111` |
| `cloudflare-security-doh` | **Cloudflare Security DoH** | DNS-over-HTTPS | `https://security.cloudflare-dns.com/dns-query` | `1.1.1.2` / `2606:4700:4700::1112` |
| `quad9-doh` | **Quad9 Security DoH** | DNS-over-HTTPS | `https://dns.quad9.net/dns-query` | `9.9.9.9` / `2620:fe::fe` |
| `google-doh` | **Google Public DoH** | DNS-over-HTTPS | `https://dns.google/dns-query` | `8.8.8.8` / `2001:4860:4860::8888` |
| `mullvad-doh` | **Mullvad Privacy DoH** | DNS-over-HTTPS | `https://dns.mullvad.net/dns-query` | `194.242.2.2` / `2a07:e340::2` |
| `cloudflare-dot` | **Cloudflare DoT** | DNS-over-TLS | `tls://cloudflare-dns.com:853` | `1.1.1.1` / `2606:4700:4700::1111` |
| `quad9-dot` | **Quad9 Security DoT** | DNS-over-TLS | `tls://dns.quad9.net:853` | `9.9.9.9` / `2620:fe::fe` |
| `alidns-doh` | **阿里公共 DNS DoH (CN)** *(可选)* | DNS-over-HTTPS | `https://dns.alidns.com/dns-query` | `223.5.5.5` / `2400:3200::1` |
| `dnspod-doh` | **DNSPod DoH (CN)** *(可选)* | DNS-over-HTTPS | `https://doh.pub/dns-query` | `1.12.12.12` |
| `alidns-dot` | **阿里公共 DNS DoT (CN)** *(可选)* | DNS-over-TLS | `tls://dns.alidns.com:853` | `223.5.5.5` / `2400:3200::1` |

同时支持粘贴或通过深链接导入自定义 **`sdns://`** DNS Stamp 覆盖上游预设（桌面端支持 **DoH / DoT / DoQ / DNSCrypt v2**；iOS/Android 支持 **DoH / DoT / DNSCrypt v2**；Web/WASM 支持 **DoH / DoT**）。

</details>

---

## 项目架构

```text
adshield/
├── Cargo.toml                        # Workspace 配置（10 个子 crate + 根 NSH 应用 `adshield`，Rust 2024）
├── nsh.json                          # NSH 应用清单（图标、`adshield`/`abp`/`sdns` scheme、iOS 与 Android 配置）
├── CHANGELOG.md                      # 版本变更日志（由 Release 工作流自动提取为 GitHub Release Notes）
├── LICENSE / NOTICE / THIRD_PARTY_LICENSES.md # Apache-2.0 许可证、归属声明与第三方依赖许可清单
├── dev.sh                            # 单实例热重载开发启动脚本（`./dev.sh` 启动 / `./dev.sh stop` 停止）
├── App.test.tsx                      # 覆盖 iOS、Android、桌面端与 Web 视口的无头 NSH 端到端测试套件
├── tests/architecture_guards.rs      # 可执行的架构治理与模块边界守卫测试
├── assets/                           # 全平台矢量 SVG 源码与 1024px 图标（macOS、iOS、Android、托盘）
├── src/
│   ├── lib.rs                        # 根组件 (`App`)、预测性返回监听、软键盘安全区与全局浮层外壳
│   ├── main.rs                       # 桌面端原生入口（`--features desktop-bin`）
│   ├── app_tests.rs                  # 状态机、深链接、动效、诊断器一键覆盖与隐私合规回归测试
│   ├── control_plane/                # 统一 `ControlPlaneBackend` 运行时控制面抽象：
│   │   ├── mod.rs                    # 控制面 Trait 与共享 `LocalDnsSlot`
│   │   ├── desktop_proxy.rs          # 零特权桌面系统代理 + 本地 DNS 后端
│   │   ├── desktop_tun.rs            # 桌面 TUN / Fake-DNS CIDR 映射后端
│   │   ├── macos_netext.rs           # macOS Tier 1 `NETransparentProxyProvider` 与后台助手桥接
│   │   └── headless_fake.rs          # 用于单元测试与无头 E2E 的确定性隔离 Fake 后端
│   ├── state/                        # 模块化响应式 `AppController`（`mod`、`protection`、`filters`、
│   │                                 # `activity_feedback`、`settings`、`persistence`）
│   ├── mobile_platform/              # 移动端原生桥接（`mod.rs`、`android/{mod,vpn,system_ui}.rs`）
│   ├── i18n/                         # 模块化编译期 5 语言国际化（`mod`、`protection`、`filters`、`activity`、
│   │                                 # `settings`、`desktop`、`modals_mobile`、`notices`）
│   ├── system_proxy.rs               # 防崩溃系统代理接管与本地上游代理 Fail-Closed 串联
│   ├── desktop_shell.rs              # 系统托盘、原生应用菜单栏、全局快捷键、开机自启与深链接监听
│   ├── logging.rs / os_log.c         # 隐私加固 `tracing` 日志：默认无持久化文件 + 脱敏 macOS `os_log`
│   └── ui/                           # 原生自适应界面模块：
│       ├── theme.rs / icons.rs       # 设计系统 SSOT：浅/深色盘、5 组 Material You 种子色与矢量图标
│       ├── motion.rs / feedback.rs   # 弹簧/徽章物理动效（尊重减弱动态效果）、根级遮罩弹窗与悬浮 Toast
│       ├── nav.rs                    # 宽屏左侧垂直导航栏 (>= 760pt) + 窄屏底部悬浮胶囊导航 (< 760pt)
│       ├── protection.rs             # 护盾主控台、实时流量波形面板、拦截模式与域名规则诊断器
│       ├── filters.rs                # BYOL HTTPS 源表单、本地导入、自定义规则与 Safari/`.mobileconfig` 导出
│       ├── activity.rs               # 可选纯内存 DNS/代理请求流与一键放行/拦截覆盖
│       └── settings/                 # 模块化设置页（`mod`、`general`、`dns`、`desktop`、`mobile_privacy`）
├── crates/
│   ├── adshield-proto/               # 共享服务配置、运行时状态、特性标志与 IPC 协议类型
│   ├── adshield-filter/              # 纯计算多语法过滤引擎（`trie`、`rule`、`full_rule`、`network_rule`、
│   │                                 # mmap `snapshot`、`mirror` 加速、`export`）
│   ├── adshield-flm/                 # 支持差分更新的规则列表管理器（`diff.rs`）
│   ├── adshield-dns/                 # RFC 1035 编解码、IPv4/IPv6 TUN 报文、DoH/DoT/DoQ/DNSCrypt/`sdns://`、
│   │                                 # SVCB/HTTPS 过滤、TTL 缓存、CNAME 反伪装与 `LocalDnsServer`
│   ├── adshield-tls/                 # 可选 Layer 2 TLS 终结器、本地 CA、证书校验与 QUIC Initial 解析
│   ├── adshield-proxy/               # 桌面 HTTP / HTTPS `CONNECT` / SOCKS5 代理、隐身模式、脚本注入、
│   │                                 # `$removeparam`、DoH 拦截、反 DPI 与可选 TLS 管道
│   ├── adshield-ffi/                 # Panic 安全 C-ABI（`include/adshield_ffi.h`）与移动端 JNI 桥接
│   ├── adshield-macos-helper/        # 零 setuid `SMAppService.daemon` 后台助手（CA 存储、进程解析、IPC）
│   ├── adshield-netext-ffi/          # macOS 网络扩展 C-ABI、流量门控、HTTP/3 MITM 与快照容器
│   └── adshield-nm/                  # 浏览器与 Safari 助手的 Native Messaging stdio 宿主与清单生成器
├── platform/
│   ├── ios/                          # Swift `NEPacketTunnelProvider`、Safari 内容拦截扩展、`Info.plist`、
│   │                                 # `PrivacyInfo.xcprivacy` 隐私清单与宿主桥接
│   ├── android/                      # Java/Kotlin `AdShieldVpnService`（本地 TUN + 分应用绕过）、桩类与清单
│   └── macos/                        # `AppBridge`、`NetworkExtension`、`SafariExtension`、`BrowserExtension` 与 `LaunchDaemons`
└── scripts/
    ├── build-all.sh                  # 支持全部 11 个目标平台的统一构建与打包脚本
    ├── build-android-vpn-jar.sh      # 将 `AdShieldVpnService.java` 编译为 `adshield-vpn.jar`
    ├── package-macos-full.sh         # 由内而外签名的 macOS Tier 1 完整打包脚本（主应用 + SysExt + 助手）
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
# 1. 运行全部 Rust 单元测试、DNS/DoQ/DNSCrypt、代理、TLS、NetExt、FFI 及架构守卫测试
cargo test --workspace --all-features

# 2. 验证 WebAssembly (`wasm32-unknown-unknown`) 浏览器端编译兼容性
RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown -p adshield --lib

# 3. 验证移动端精简引擎与 FFI 隔离构建
cargo check -p adshield-filter --no-default-features
cargo check -p adshield-ffi

# 4. 运行 Clippy 静态检查（零警告标准）
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 5. 类型检查并执行跨平台（iOS、Android、macOS、Windows、Linux、Web）无头端到端 UI 测试
nsh check
nsh test
```

---

## 全平台构建与打包

通过 [`scripts/build-all.sh`](./scripts/build-all.sh) 一键构建各平台原生安装包：

```sh
# 桌面端安装包
./scripts/build-all.sh macos           # macOS AppKit (.app)
./scripts/package-macos-full.sh        # 签名版 macOS Tier 1 完整包（主应用 + SysExt + 后台助手）
./scripts/build-all.sh windows         # Windows Win32 可执行文件 / setup.exe 安装程序
./scripts/build-all.sh linux           # Linux GTK 二进制 / 安装包
./scripts/build-all.sh linux-appimage  # Linux AppImage 便携包
./scripts/build-all.sh linux-flatpak   # Linux Flatpak 包

# Web 端 (WebAssembly)
./scripts/build-all.sh web             # 浏览器静态 WASM 产物

# 移动端应用
./scripts/build-all.sh ios-sim         # iOS 模拟器应用 + Rust FFI 静态库（需 macOS + Xcode）
./scripts/build-all.sh ios             # iOS 真机 XCFramework + 签名 .ipa（需 Apple 开发者签名）
./scripts/build-all.sh android         # Android JNI (.so) + 内嵌 AdShieldVpnService APK

# 实验性 NSH 宿主
./scripts/build-all.sh gpui            # GPU 加速 GPUI 桌面宿主
./scripts/build-all.sh tui             # 终端 TUI 宿主
```

### 平台部署说明与物理边界

- **在 iPhone、iPad 或安卓上保留正在使用的 VPN**。打开 **防护 → 与现有 VPN 共用**，每台设备只需在当前 VPN 配置中设置一次。

  - **安卓 FlClash**。复制脚本，将它设为当前配置的扩展脚本。
  - **iPhone 或 iPad 上的 Clash Mi**。将分享的 `adshield.js` 存入「文件」，在自定义覆写中按 JavaScript 文件导入，并在当前配置中选用它。
  - **其他支持 HTTP 规则订阅和子规则的 Mihomo 客户端**。合并复制的 YAML，保留已有订阅和分流规则，把 AdShield 路由规则放在首位。

  已有自定义覆写时，可将 YAML 合并到现有配置。将 VPN 设为**规则模式**。首次配置后打开 AdShield，看到**当前规则已被完整读取**即可确认同步。VPN 在本机缓存域名规则，放行的连接沿用原有路由。修改规则、更新订阅或暂停防护会在下次成功刷新时生效。AdShield 休眠时，VPN 使用缓存。此模式适用于域名级过滤，网页元素、URL 路径和部分 DNS 专用条件需要其他过滤方式。要解除配对，从 VPN 的当前配置中移除 AdShield 覆写即可。
- **桌面端（macOS / Windows / Linux）**：经用户确认后默认运行零证书 Layer 1 过滤代理（`127.0.0.1:17890`，直连目标通过已配置的加密 DNS 解析器解析，串联上游代理时保持域名透传）与本地 UDP/TCP DNS 代理（优先绑定 `127.0.0.1:5353`，若 `5353` 已被占用则自动回退到系统分配的回环端口并在界面展示实际监听地址）。macOS 在系统代理空闲时自动配置代理并合并局域网绕过域。已有 VPN 提供单一固定代理时，可将浏览器代理指向 AdShield 的本地地址，流量过滤后会转发给该代理。启用 PAC、自动发现或多个不同代理地址时，保留系统既有路由。签名版 macOS 发布包可通过 [`scripts/package-macos-full.sh`](./scripts/package-macos-full.sh) 打包 Tier 1 `NETransparentProxyProvider` 与 `SMAppService.daemon` 助手。Windows 与 Linux 可在 **设置 -> 高级设置** 中一键复制 DNS 测试命令（Windows 使用 `nslookup -port=...`，因为 `Resolve-DnsName` 仅支持 53 端口；Linux 提供 `dig` / `resolvectl`）与 `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` 代理环境变量命令。
- **可选 Layer 2 HTTPS 过滤与 Anti-DPI 能力边界**：
  - 开启可选 Layer 2 HTTPS 过滤后，AdShield 会在应用数据目录持久化生成本机专属根证书（私钥严格 `0600` 权限，重启复用，执行「清除所有本地数据」时同步销毁）并通过 `http://local.adshield.internal/cert.cer` 实时提供下载。在零特权系统代理模式下，AdShield **不会**静默修改系统受信任根证书库，用户须在操作系统或浏览器中手动安装并信任该证书。
  - **Anti-DPI 物理边界**：桌面端 Anti-DPI 仅对出站 TCP TLS `ClientHello` SNI 分片与明文 HTTP 首包混淆生效，属于无状态浅层报文检测缓解手段，**无法**绕过 IP/端口封锁、具备有状态 TCP 流重组能力的深度检测（Stateful DPI）或 UDP/QUIC 阻断；在存在 DNS 污染的网络环境中须配合加密 DNS 上游（DoH/DoT/DoQ/DNSCrypt）共同使用。
- **iOS 真机签名与 Safari 内容拦截器**：本地 `NEPacketTunnelProvider` 仅路由虚拟 DNS 流量（非 DNS 业务流量不经过隧道），支持 **DoH / DoT / DNSCrypt v2** 及自定义 `sdns://` 同步（为严控 15 MiB 扩展内存预算，移动端不包含 DoQ/`quinn`）。编译真机隧道扩展需要具备 `Network Extensions` (`packet-tunnel-provider`) 权限的 Apple Developer 账号。主应用与扩展均包含 `PrivacyInfo.xcprivacy` 隐私清单，且 App Group 共享配置启用 `isExcludedFromBackup = true` 与 `NSFileProtectionCompleteUntilFirstUserAuthentication`。也可在 **过滤规则 -> 导出** 中生成 **iOS 加密 DNS 描述文件 (`.mobileconfig`)** 与 **Safari 内容拦截 JSON**。
- **Android**：在分 ABI 优化包（`arm64-v8a`、`armeabi-v7a`）中直接内嵌免 Root `AdShieldVpnService`（`adshield-vpn.jar`），仅对 IPv4/IPv6 虚拟 DNS 流量建立本地 TUN，支持 **DoH / DoT / DNSCrypt v2** 与自定义 `sdns://` 同步（不含 DoQ/`quinn`），禁用云端自动备份（`android:allowBackup="false"`）并使用 `VISIBILITY_SECRET` 隐私前台通知；首次开启保护时系统会弹出一次性本地 VPN 授权提示。
- **运行日志诊断**：正式发行版默认**不写入**持久化磁盘日志（仅在显式设置 `ADSHIELD_FILE_LOG=1` 时以 `0o600` 权限记录），且 macOS `os_log` 采用 `%{private}s` 隐私脱敏。用户可随时在 **设置** 中一键清空全部本地数据、缓存、本地持久化的根证书与日志。

---

## 快捷键与深链接

所有涉及修改保护状态、新增订阅或切换加密上游的 `adshield://`、`abp:` 与 `sdns://` 深链接均需在应用内经用户明确确认后才执行。

| 功能操作 | 桌面端快捷键 | URL Scheme 深链接（`adshield://` · `abp:` · `sdns://`） |
| :--- | :--- | :--- |
| 切换保护开关 | `Cmd/Ctrl + Shift + P`（应用内）· `Cmd/Ctrl + Shift + A`（全局） | `adshield://toggle`（或 `pause` / `resume`，需应用内确认） |
| 立即更新订阅规则 | `Cmd/Ctrl + R` | — |
| 切换功能页面 | `Cmd/Ctrl + 1..4`（保护 · 规则 · 活动 · 设置） | `adshield://filters` · `activity` · `settings` |
| 诊断指定域名 | — | `adshield://check?domain=tracker.example` |
| 添加外部 HTTPS 规则订阅 | — | `adshield://add-list?name=MyList&url=https://...` 或 `abp:subscribe?location=https://...&title=MyList`（需应用内确认） |
| 应用加密 DNS Stamp | — | `sdns://...`（经校验并在应用内确认） |

---

## 安全与隐私承诺

- **零遥测、零账号体系、零启动静默联网**：所有 DNS 解析、HTTP/SOCKS5 代理判定、自定义规则与可选活动日志完全保存在本机，绝不向第三方服务器上传用户数据；移动端与 App Store 构建不包含外部二进制自动更新器或启动回传请求。
- **启用前隐私告知与纯内存查询日志**：首次开启本地 VPN 或系统代理前，应用会清晰展示本地数据处理说明并获取用户明确授权。活动查询日志仅存放在有限容量的内存中、支持一键关闭、永不落盘，且在移动端无头隧道扩展内默认彻底禁用。
- **默认零根证书（Layer 2 仅显式可选）**：默认 Layer 1 模式仅检查握手目标主机名（`CONNECT` / SNI / SOCKS5 域名）与明文 HTTP 路径，绝不安装根证书或破坏系统信任链；可选的 Layer 2 HTTPS 过滤（`adshield-tls`）严格受应用内设置向导保护，绝不静默启用。
- **加密上游与防御性解析**：
  - 全链路采用纯 Rust `rustls` + `webpki-roots`，无 OpenSSL C 代码攻击面，默认采用全球加密 DoH 上游（`cloudflare-doh`）。
  - 远程订阅强制要求 `https://`，含查询参数/凭据或 Gist 的链接强制直连，镜像日志仅记录脱敏主机名，并自动拦截 Wi-Fi 认证页（Captive Portal HTML）、错误 JSON 响应、非法 WebKit CSS 选择器与超大响应体（`> 8 MiB`）。
  - RFC 1035 报文解析器严格防御压缩指针死循环、`> 255` 字节域名放大攻击、RDATA 越界读取及 UDP 事务 ID（TXID）欺骗。
  - C-ABI 与 JNI 边界内置 Panic 捕获（`ADSHIELD_ERR_PANIC`）与原子级快照/目录热重载，确保损坏的规则输入绝不会导致隧道闪退或断网。

---

## 参与贡献

非常欢迎提交 Issue、Pull Request、过滤兼容性测试用例或国际化改进！

1. Fork 本仓库并创建特性分支（`git checkout -b feat/your-improvement`）。
2. 提交前请确保代码通过格式化、零警告静态检查、全量测试与 [`tests/architecture_guards.rs`](./tests/architecture_guards.rs) 架构守卫：
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   ```
3. 如修改了界面文案（`src/i18n/`）或交互布局，请确保全部 5 种语言通过编译期检查，并使用 `./dev.sh` 或 `nsh test` 验证桌面宽屏（`>= 760pt`）与移动窄屏（`< 760pt`）表现。
4. 提交 Pull Request 并简要说明改动背景与验证方式。

---

## 致谢

- **[Native Shell (NSH)](https://nsh.dev)** 提供纯 Rust 跨平台原生 UI 渲染与系统集成运行时。
- 感谢所有宽松许可 Rust 开源库作者为 AdShield 的 DNS、TLS、代理与原生外壳层提供坚实基础（完整归属与许可清单见 [`NOTICE`](./NOTICE) 与 [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)）。

---

## 开源许可

本项目基于 **[Apache License, Version 2.0](./LICENSE)** 许可证开源。第三方依赖归属与许可全文请参阅 [`NOTICE`](./NOTICE) 和 [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)。
