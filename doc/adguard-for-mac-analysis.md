# AdGuard for Mac 实现分析：项目树、技术细节、拓扑、IP 与 DNS（含第二轮深挖）

> **分析对象**：本机已安装的 AdGuard for Mac **2.20.3（build 2633）**，`/Applications/Adguard.app`，以及它装进系统的 Network Extension、root 守护进程、setuid 工具和根证书。
> **分析日期**：2026-11-27　　**机器**：macOS / arm64
> **方法**：静态分析（Mach-O、plist、签名与 entitlements、内嵌资源）+ 对包内 **16 个二进制的全量 Hex-Rays 反编译**（约 16.9 万个函数，IDA Pro 9.5 idalib）+ 系统日志、本机状态与进程套接字检查 + DNS / HTTP 黑盒探测。没有做动态调试；没有读取受 TCC 保护的用户容器；没有分析授权/许可模块。
> **结构**：第 0–9 章是总体剖析（第一轮写成，已按第二轮结果逐条更正）；第 10 章汇总推断、未知与局限；**第 11–18 章是第二轮深挖**（处理链、NE 代理层、DNS、HTTPS 与证书、过滤引擎、特权组件、配置流、运行期观察）。
> **标注约定**：无标注 = 已由二进制、资源文件或实测确认；**【推断】** = 依据命名、字符串或上下文做出的合理判断，未逐行验证；**【未知】** = 本次未能确认。
> **地址约定**：`AdguardCore` / `AGDnsProxy` / `AdGuardFLM` 是 dylib，反编译时基址为 0，文中给的是镜像内偏移（运行时地址 = `0x180000000` + 偏移）；系统扩展、helper、主应用等可执行文件的地址以 `0x100000000` 为基址。

## 0. 一页摘要

- **架构**：三层。Swift 主应用（用户态，负责 UI、设置、规则库管理）+ **系统扩展**（root，`NETransparentProxyProvider`，真正处理流量）+ **root 守护进程 helper**（特权操作、XPC 校验、端点交换）。另有 4 个 setuid root 工具、一个 Safari 扩展和一个登录项。
- **流量接管**：靠 NetworkExtension 的透明代理规则，由 `ANNEProxyServer` 按配置动态计算。规则层面默认把**全部 TCP** 和 **UDP 443** 交给扩展，再显式追加若干地址，放行本地网段、组播/链路本地、`0.0.0.0/8` 等。但扩展收到 flow 之后还有第二道闸（12.2）：**只有"要过滤的应用"名单里的进程**（`FilteringProcessesV2`，本机旧键里有 58 个、启用 56 个），非 DNS 流量才会进入处理链，其它进程的流量原样放行；**DNS（53 端口）则对所有进程生效**（排除名单除外）。所以它既不是"按 IP 名单拦截"，也不是"全量代理"，而是"NE 全量交付 → 按进程筛选 → 域名/URL 规则过滤"。
- **DNS**：三种模式（透明过滤 / 重定向到扩展内的本地 DNS 端口 / 关闭），本机实测运行在**重定向模式**。NE 规则会显式列出**系统 DNS 服务器地址**，所以只有发往这些地址的 UDP 53 被接管；放行范围以外的 TCP（含 53 端口）则全部经过处理链里的 DNS 单元。阻断应答默认是 A → `0.0.0.0`、AAAA → `::`。
- **处理链**：每个会话一条"两趟洋葱"链——先从客户端方向正向走一遍，再从服务器方向反向走一遍。TCP 链 6 个固定单元（AntiDPI → TCP DNS → ProtocolFilters → HTTP → DoH → HTTP 过滤），UDP 链 4 个（UDP DNS → UDP → QUIC → HTTP 过滤），见第 11 章。
- **运行期端口**（18.1）：三个监听端口都由系统动态分配——`[::]:63264` 代理监听（**所有网卡**，局域网可达）、`127.0.0.1:63263` Local API、`127.0.0.1:63229` 本地 DNS（UDP + TCP）。重启扩展后端口会变。
- **HTTPS**：BoringSSL 中间人，根证书 "Adguard Personal CA" 装在系统钥匙串；4301 个域名默认不做 HTTPS 过滤。私钥文件 `.enckey` 的加密方式已查明（14.2）：密钥由二进制内的常量推导，不是每台机器各不相同。
- **内置 DNS 上游**：11 家提供商、36 台服务器（AdGuard DNS 三种、Google、Cloudflare 三种、OpenDNS 两种、Quad9），见 7.3。
- **规则库里的 IP**：内置两套规则库共 1,388,575 条规则，以 IP 字面量为目标的只有 3,620 条（去重 2,462 个地址）；其中带 `$network` 修饰符、真正在网络层按 IP 拦截的有 684 个去重地址（见 6.3 与附录 B、C）。默认所有过滤器都未启用。
- **特殊网段**：TUN 模式的 Fake-DNS 地址池是 `198.18.0.0/15`；TUN 接口地址 `127.1.1.1/32`。
- **第二轮的其它新结论**：DoH 请求被截下来由扩展本地代答（不再转发）；QUIC 在扩展里用 ngtcp2 双向终结，gQUIC 一律拒绝；`adguard-nm` 是浏览器原生消息宿主，不是旧版 helper。
- **配置与数据怎样进入扩展**（12.6、16.2）：配置由主应用经一条 bootstrap RPC 送进扩展（主应用调用扩展导出的 `serviceWithConfig:callbacks:completionHandler:`）；而 DNS 过滤器和核心数据目录是反过来的——扩展每次启动代理前，先在自己的容器里建好监听，再经 `SystemExtensionSync` 协议让主应用把文件推进来，这一步失败则代理不启动。
- **Local API**（15.6）：只绑回环，15 个命令加 `/cert`、`/cert.cer` 两个路径；命令靠每次启动随机生成的令牌签名，令牌只出现在 AdGuard 自己生成的页面和脚本里。`/cert.cer` 不需要鉴权，任何本地进程都能取到根证书。
- **几个默认值**（13.4、13.6、16.1）：dnsproxy 库内默认的阻断应答 TTL 是 3600 秒，广告规则的阻断模式是"默认地址"（`0.0.0.0` / `::`），与本机实测一致；内置 44 个不走过滤的回退域名（路由器管理页、运营商 VoWiFi 接入点等）；helper 的特权接口只接受同一 build 号的主应用。对第一轮的更正见 10.3。

## 1. 基本信息

| 项目 | 值 |
|---|---|
| 产品 / 版本 | AdGuard for Mac 2.20.3（build 2633） |
| Bundle ID | `com.adguard.mac.adguard` |
| Team ID | `TC3Q7MAJXF` |
| 安装位置 | `/Applications/Adguard.app`（250 MB，2562 个文件） |
| 架构 | Universal（x86_64 + arm64） |
| 最低系统 | macOS 12.7.6 |
| NSPrincipalClass | `SentryCrashExceptionApplication`（崩溃时由 Sentry 先接管） |
| URL Scheme | `adguard:`、`abp:`、`sdns:` |
| 运行中的进程（分析时） | `Adguard`（用户态）、`com.adguard.mac.adguard.helper`（root）、`com.adguard.mac.adguard.network-extension`（root） |
| 框架版本 | `AdguardCore` 1.22.34、`AGDnsProxy` 2.10.1、Sentry 8.58.4、Lottie 4.6.1、AGCrashReporter 2.0.1 |

## 2. 项目树

### 2.1 安装产物（应用包内）

```text
/Applications/Adguard.app
└── Contents
    ├── Info.plist · PkgInfo · CodeResources · _CodeSignature · embedded.provisionprofile
    ├── MacOS
    │   ├── Adguard                                  主应用，Swift，20 MB
    │   ├── adguard-nm                               5.9 MB，浏览器扩展的**原生消息宿主**（stdin/stdout ↔ XPCGate `BrowserAPI`），自带 Sentry
    │   ├── adguard_service                          5.3 MB，`com.adguard.mac.adguard.filtering-service`，Safari 扩展配套的 app-group 状态服务【推断】
    │   ├── com.adguard.mac.adguard.helper           2.3 MB，root 守护进程本体（安装后位于 /Library/…/kext/helper）
    │   └── install_adguard                          2.2 MB，安装器 HelperInstaller.swift：落盘 helper 与 setuid 工具、设置 root:wheel 与信任设置
    ├── Frameworks                                   全部为 universal
    │   ├── AdguardCore.framework                    27 MB，C++/ObjC++ 核心引擎，版本 1.22.34
    │   ├── AGDnsProxy.framework                     12 MB，DNS 代理库（AdGuard dnsproxy），版本 2.10.1
    │   ├── AdGuardFLM.framework                     8.8 MB，规则库管理（Rust：rusqlite、serde_json）
    │   ├── Sparkle.framework                        2.6 MB，自动更新（Versions/B：Autoupdate、Sparkle、Updater.app）
    │   ├── Sentry.framework                         96 KB，崩溃/错误上报 8.58.4
    │   ├── Lottie.framework                         4.6.1，动画
    │   └── AGCrashReporter.framework                2.0.1，内含 "Adguard Crash Reporter.app"
    ├── Library
    │   ├── LoginItems/AdGuardLoginHelper.app        登录项，可执行文件 192 KB
    │   └── SystemExtensions/com.adguard.mac.adguard.network-extension.systemextension
    │       └── Contents
    │           ├── MacOS/com.adguard.mac.adguard.network-extension     5.5 MB（fat）
    │           ├── Frameworks/{AdguardCore, AGDnsProxy, Sentry}.framework   自带一份副本
    │           └── Info.plist · embedded.provisionprofile
    ├── PlugIns
    │   └── AdGuard Assistant.appex                  Safari Web 扩展
    │       ├── ID com.adguard.mac.adguard.safari-assistant；入口 AdGuard_Assistant.SafariExtensionHandler
    │       ├── 可执行文件 5.7 MB；macOS 26.4 SDK 构建，最低 12.7.6
    │       └── Resources：script.js → assistant.runner.js → assistant.js（731 KB）
    └── Resources                                     1969 个文件，33 种语言
        ├── defaults.plist                           默认设置
        ├── schema.sql · update0.101…0.119.sql       用户数据库结构（schema_version 0.120）
        ├── default.db                               2.4 MB，用户数据库模板（userscripts 等预置数据）
        ├── filters/agflm_standard.db                62 MB，内容过滤规则库（86 个过滤器）
        ├── dns-filters/agflm_dns.db                 4.7 MB，DNS 过滤规则库
        ├── dns-providers/providers.json             内置 DNS 提供商（24 KB）
        ├── dns-providers/providers_i18n.json        提供商多语言文案（133 KB）+ 24 个 PDF logo
        ├── adguard-tun-helper                       setuid root 工具副本（4 个）
        ├── adguard-pac
        ├── adguard-connresolver
        ├── adguard-tcpkill
        ├── restart_adguard                          重启工具，launchd label com.adguard.mac.adguard.restart
        ├── browsers.json                            29 个浏览器
        ├── processes.json                           58 个应用——"要过滤的应用"名单（enabled=false 的只有 Tor Browser、LibreWolf）
        ├── ssl_exclusions.json                      4301 个默认不做 HTTPS 过滤的域名
        ├── reservedDomains.plist                    公共后缀列表（THREE_LEVEL）
        ├── domainToLangMapper.plist                 域名 → 语言（用于推荐语言过滤器）【推断】
        ├── adguard_mac_updater_dsa_pub.pem          Sparkle 更新包签名公钥
        ├── wizard-1…7.json · wizard-https.json      首次运行向导动画（Lottie）
        ├── Assets.car                               19.6 MB
        ├── AppsIcons/                               应用图标
        └── Acknowledgments.rtf · MIT-License.rtf · PrivacyInfo.xcprivacy · SnapKit、SwiftProtobuf bundle
```

### 2.2 系统级落盘

```text
/Library/SystemExtensions/F6467519-A27F-42BC-9EBF-531F7B83BFD2/
└── com.adguard.mac.adguard.network-extension.systemextension/Contents
    ├── MacOS/ · Frameworks/ · Info.plist · _CodeSignature · embedded.provisionprofile
    └── 状态：activated enabled（系统实际运行的是这一份，不是 app 包里那份）

/Library/LaunchDaemons/com.adguard.mac.adguard.helper.plist
    Label            com.adguard.mac.adguard.helper
    MachServices     com.adguard.mac.adguard.helper.xpc · com.adguard.mac.adguard.helper.xpcgate
    KeepAlive        是
    ProgramArguments /Library/Application Support/AdGuard Software/com.adguard.mac.adguard/kext/com.adguard.mac.adguard.helper
    AssociatedBundleIdentifiers com.adguard.mac.adguard

/Library/Application Support/AdGuard Software/com.adguard.mac.adguard/
├── kext/
│   ├── helper                                      即 com.adguard.mac.adguard.helper
│   ├── adguard-tun-helper                          setuid root
│   ├── adguard-pac                                 setuid root
│   ├── adguard-connresolver                        setuid root
│   ├── adguard-tcpkill                             setuid root
│   └── version
└── AdguardCore/                                    目录权限 drwxrwxrwx root:admin
    ├── Adguard Personal CA.cer                     根证书，812 B，644 root:admin
    └── Adguard Personal CA.enckey                  加密的私钥（AES-128-CBC，见 14.2），1232 B，644 root:admin

/Library/Application Support/AdGuard Software/com.adguard.mac        旧版目录
/Library/Logs/com.adguard.mac.adguard/Adguard-shared.log           共享日志
/Library/Keychains/System.keychain                                   证书 "Adguard Personal CA"

~/Library/Preferences/com.adguard.mac.adguard.plist                  偏好设置
~/Library/Group Containers/TC3Q7MAJXF.com.adguard.mac                用户数据（数据库、过滤器、详细日志）—— TCC 保护，未读取
~/Library/Containers/com.adguard.mac.adguard.loginhelper            登录项沙盒容器
~/Library/Containers/com.adguard.mac.adguard.safari-assistant       Safari 扩展沙盒容器
~/Library/Caches/com.adguard.mac.adguard                            缓存
~/Library/HTTPStorages/com.adguard.mac.adguard                      HTTP 存储
```

### 2.3 从二进制恢复的上游源码布局

各二进制里嵌有构建机的调试路径 `/opt/actions-runner/_work/…`，据此可以还原出仓库和目录结构（只列有代表性的文件）：

```text
core-libs/core-libs
├── proxy/main/src                 处理链
│   ├── AGProcessingChain.cpp · AGProcessingPacket.cpp
│   ├── AGAntiDpiProcessingUnit.cpp · AGDohProcessingUnit.cpp
│   ├── AGHttpFilteringUnit.cpp · AGHttpProcessingUnit.cpp
│   ├── AGQuicProcessingUnit.cpp
│   ├── AGTcpDnsFilteringUnit.cpp · AGUdpDnsFilteringUnit.cpp
│   └── AGCApi.cpp · AGEchConfigFetcher.cpp
├── proxy/net/src                  AGAsyncDns · AGEventLoop · AGFDVSocket · AGIpReachabilityTester
│                                  AGVSocketAdapter · oproxy.cpp · websocket.cpp
├── proxy/filter/src               AGBrowserApi · AGFilteringContext · AGLocalApiServer
│                                  AGProxyFilter · AGUserAgent · AGUserscript
├── proxy/http/{src,include}       AGHttpCompressor · har.cpp · http3.cpp · harfile.hpp
├── proxy/verifier/src             AGCertificateVerifierAsync.cpp
├── proxy/nfsdk-src/ProtocolFilters{,/SSL}     NCStream · ProxyFilter · CertVerify（NetFilter SDK）
├── filtering/urlfilter/src        jsonprune · urltransform
├── filtering/common               rulecommon · rulecommon_app
├── filtering/jsfilter/src         scriptlets.cpp
├── filtering/html/src             html_parser.cpp
├── mac/framework/objc             ANProxyServerBase.mm
├── mac/framework/objc/service/netext        ANNEProxyServer.mm · ANNESocket.mm
├── mac/framework/cpp              AGMacProxyServer.cpp
├── commons/src                    AGThread.cpp · ffjson.c
├── tcpip/src                      libevent_lwip · tcp_raw
└── third-party/{lwip, ocsp}

dns-libs/dns-libs                              DNS 代理（AGDnsProxy）
mac-adguard/mac-adguard/Adguard/Adguard        Services/SystemExtension · Services/FLM · UI/…
mac-adguard/mac-adguard/Adguard/Adguard/adguard-nm/main.swift              浏览器原生消息宿主
mac-adguard/mac-adguard/Adguard/Adguard/adguard_service/SharedResources.swift  Safari 扩展状态服务
mac-adguard/mac-adguard/Adguard/Adguard/install_adguard/HelperInstaller.swift 安装器
com_adguard_mac_adguard_helper/RootCertificate.swift                        helper 侧证书安装
mac-sp-sentry/mac-sp-sentry/sentry-cocoa       崩溃上报
crates/filter-list-manager（Rust，AdGuardFLM）  src/storage/repositories/filter_repository.rs
```

注意两点：(1) `ANNEProxyServer.mm`、`ANNESocket.mm` 等 NE 代理层代码编译进了 **`AdguardCore.framework`**，系统扩展的可执行文件里只有一个 `AppProxyProvider` 类（`startProxyWithOptions` / `stopProxyWithReason` / `handleAppMessage`），它只是转调 `ANNEAppProxyProvider`；(2) 各可执行文件都静态链接了同一套基础库（`AML`、`AC*` 类），所以 helper、`adguard-nm`、`adguard_service`、`install_adguard` 里都能看到 `XPCGate`、`CertUtils`、`ACCryptoUtils` 的副本。

整体用到的第三方库：NetFilter SDK（ProtocolFilters）、BoringSSL、ngtcp2 / nghttp3 / nghttp2、ldns、QuickJS、lwIP、libevent，以及 Rust 模块（sfbrv2、CRLite/clubcard）。注意：**网络规则引擎（`netrule_t`、`netfilter_*`）和 URL 过滤引擎（`urlfilter_*`）是 C/C++**，不是 Rust。

## 3. 组件与职责

| 组件 | 形态 | 运行身份 | 职责 |
|---|---|---|---|
| `Adguard` 主应用 | Swift GUI | 登录用户 | UI、设置、规则库管理（FLM）、安装/激活系统扩展、通过 XPC 向扩展提供配置与接收日志 |
| `network-extension` 系统扩展 | `NETransparentProxyProvider` | root | 实际接管并处理流量；可执行文件本身只有 `AppProxyProvider`（5 个方法），逻辑全在自带的 `AdguardCore` + `AGDnsProxy` 副本里 |
| helper 守护进程 | launchd daemon | root | 特权操作代理、XPC 客户端签名校验、XPCGate 端点交换、安装/移除根证书、监视 Adguard.app 被删后自卸载 |
| 4 个 setuid 工具 | setuid root 可执行文件 | 调用时提权 | 见 5.7 |
| `AdguardCore.framework` | 动态库 | 随宿主 | NE 代理层（`ANNEProxyServer`、`ANNESocket`）、处理链、过滤引擎、HTTPS 中间人、本地 API |
| `AGDnsProxy.framework` | 动态库 | 随宿主 | DNS 代理：上游、缓存、DNS 过滤规则、阻断应答 |
| `AdGuardFLM.framework` | 动态库 | 用户态 | 规则库的下载、更新、差异更新与完整性校验（只依赖 libsqlite3 / libiconv） |
| AdGuard Assistant（Safari） | appex | 沙盒 | 页面内的过滤开关助手 |
| `adguard-nm` | 可执行文件 | 登录用户，由浏览器拉起 | 原生消息宿主：把 Chromium / Firefox 扩展的消息经 XPCGate `BrowserAPI` 转给主应用 / 扩展 |
| `adguard_service` | 可执行文件 | — | `com.adguard.mac.adguard.filtering-service`：为 Safari 扩展维护 app-group 里的保护状态【推断】 |
| `install_adguard` | 可执行文件 | 管理员授权后 | 安装器：落盘 helper 与工具、设置属主权限、证书信任设置 |
| AdGuardLoginHelper.app | app | 登录用户 | 开机启动主应用 |
| Sparkle | framework | 用户态 | 自动更新（DSA 签名校验） |
| Sentry + AGCrashReporter | framework | 用户态 | 崩溃收集与上报 |

## 4. 拓扑图

### 4.1 二进制组件依赖

```mermaid
flowchart TB
    subgraph SEB["network-extension 系统扩展（root）"]
        direction LR
        SEBIN["可执行文件（5.5 MB，fat）<br/>只有 Swift 类 AppProxyProvider<br/>startProxy / stopProxy / handleAppMessage"]
        SECORE["AdguardCore.framework 1.22.34<br/>自带副本<br/>ANNEAppProxyProvider · ANNEProxyServer · ANNESocket<br/>AGMacProxyServer · 处理链 · 过滤引擎 · BoringSSL"]
        SEDNS["AGDnsProxy.framework 2.10.1<br/>自带副本"]
        SENSD["Sentry.framework<br/>自带副本"]
        SEBIN --> SECORE
        SEBIN --> SEDNS
        SEBIN --> SENSD
        SECORE --> SEDNS
    end

    subgraph APPB["Adguard.app（用户态）"]
        direction LR
        APPBIN["Contents/MacOS/Adguard<br/>Swift 主应用"]
        APPCORE["AdguardCore.framework"]
        APPDNS["AGDnsProxy.framework"]
        APPFLM["AdGuardFLM.framework<br/>Rust：rusqlite · serde_json"]
        APPREST["Lottie · AGCrashReporter · Sparkle · Sentry"]
        APPBIN --> APPCORE
        APPBIN --> APPDNS
        APPBIN --> APPFLM
        APPBIN --> APPREST
        APPCORE --> APPDNS
    end

    subgraph STANDALONE["独立可执行文件"]
        direction TB
        HELPERBIN["helper 守护进程 + XPCGate<br/>Swift 运行时 + ObjC（Utils.m）"]
        TOOLS["setuid root 工具<br/>adguard-tun-helper · adguard-pac<br/>adguard-connresolver · adguard-tcpkill"]
        INSBIN["install_adguard<br/>安装器"]
        SVCBIN["adguard_service<br/>Safari 扩展状态服务【推断】"]
        NMBIN["adguard-nm<br/>浏览器原生消息宿主"]
    end

    APPB ~~~ SEB
    SEB ~~~ STANDALONE
```

实线是"加载 / 依赖"关系。第三组不加载上面任何框架，而是各自静态链接同一套基础库（2.3）；其中 `adguard-nm` 经 XPCGate 的 `BrowserAPI` 协议连到 helper（4.4、16.2）。

### 4.2 部署与权限边界

实线箭头是安装、交付和调用的方向；虚线是 XPC 连接——主应用 ↔ helper（特权操作请求），主应用 ↔ 扩展（配置下发、目录同步、日志、崩溃上报、BrowserAPI；端点经 XPCGate 取得，见 4.4）。

```mermaid
flowchart TB
    CLIENTS(["浏览器与其它应用发出的流量"])

    subgraph USER["用户态 · 登录会话"]
        APP("Adguard 主应用<br/>Swift · UI / 设置 / FLM / 扩展管理<br/>负责安装并激活系统扩展")
        APPFW["主应用加载的框架<br/>AdGuardFLM · AdguardCore · AGDnsProxy · Sparkle · Sentry"]
        LOGIN["AdGuardLoginHelper.app<br/>登录项"]
        SAFARI["Safari · AdGuard Assistant.appex"]
        APP --- APPFW
        APP --- LOGIN
        SAFARI -.-> APP
    end

    NE["系统框架：sysextd · launchd · NetworkExtension<br/>把匹配 NE 规则的 flow 交给扩展"]

    subgraph ROOT["root 特权域"]
        SE("network-extension 系统扩展<br/>NETransparentProxyProvider<br/>AppProxyProvider → ANNEAppProxyProvider")
        SEFW["扩展自带的框架副本<br/>AdguardCore · AGDnsProxy · Sentry"]
        HELPER["helper 守护进程<br/>launchd KeepAlive<br/>MachService helper.xpc · helper.xpcgate"]
        TOOLS["setuid root 工具<br/>adguard-tun-helper · adguard-pac<br/>adguard-connresolver · adguard-tcpkill"]
        SE --- SEFW
        SE --- HELPER
    end

    subgraph SYSRES["系统资源"]
        FILES[("/Library/Application Support/AdGuard Software/com.adguard.mac.adguard<br/>helper · setuid 工具 · 根 CA 证书与 .enckey")]
        LOG["/Library/Logs/com.adguard.mac.adguard/"]
        KEY(["System.keychain<br/>Adguard Personal CA"])
        FILES --- KEY
    end

    APP --> NE
    CLIENTS --> NE
    APP -.- HELPER
    NE -->|"以 root 运行扩展"| SE
    SE -->|"读取证书与密钥"| FILES
    SE -->|"写日志"| LOG
    SE -->|"按需调用"| TOOLS
```

### 4.3 启动时序

```mermaid
sequenceDiagram
    autonumber
    participant App as Adguard 主应用（用户态）
    participant Sys as sysextd / NetworkExtension 框架
    participant SE as network-extension（root）
    participant Gate as helper.xpcgate（root）
    participant AppSvc as 主应用侧 XPC 服务
    participant Helper as helper.xpc（root）

    App->>Sys: 安装并激活扩展，启用透明代理配置<br/>（选项含 BootstrapServiceName / BootstrapProtoId 等）
    Sys->>SE: startProxyWithOptions
    SE->>Gate: NSXPCConnection 连接特权 MachService，接口 XPCGateProtocol
    SE->>AppSvc: 经 Gate 找到 SystemExtensionSync 端点<br/>sendDnsFiltersTo: / sendCoreDataFolderTo:（端点是扩展自建的监听）
    AppSvc-->>SE: 逐个文件推入扩展容器；失败则代理不启动（16.2）
    SE->>Gate: endpointForProtocol(BootstrapProtoId)
    Gate-->>SE: 主应用匿名监听的端点
    SE->>AppSvc: initWithListenerEndpoint 直连，扩展导出 ANRPCServiceRootObject
    AppSvc->>SE: serviceWithConfig:callbacks:（ANServiceConfig = 代理配置 + DNS 配置）
    SE->>SE: AGMacProxyServer::start 监听三个端口<br/>applyDnsProxyOptions:（决定 DNS 模式）
    SE->>SE: createRulesConfig: → convertRulesConfig:
    SE->>Sys: applySystemFilteringSettings: → setTunnelNetworkSettings（等待完成，最长 10 s）
    Sys-->>SE: 开始交付 flow（handleNewAppProxyFlow:initialRemoteEndpoint:proto:）
    SE->>Helper: 特权操作 / 日志请求
    Note over SE: _proxyFilter 为空时新 flow 一律返回 3（fail-closed）
```

扩展与主应用之间有两条方向相反的通道，容易混（12.6、16.2）。**配置**：扩展先连上主应用注册的 bootstrap 端点，但真正的 XPC 服务端是扩展自己——它导出 `ANRPCServiceRootObject`，等主应用调用 `serviceWithConfig:callbacks:completionHandler:` 把配置送进来。**数据**：DNS 过滤器和核心数据目录是扩展先在自己的容器里建好监听，再经 `SystemExtensionSync` 协议让主应用把文件推进来；这一步失败时代理直接启动失败。

### 4.4 XPCGate 端点交换

root 扩展无法直接找到登录会话里的用户态服务，所以由 helper 里的 `XPCGate` 做一次"牵线"：

```mermaid
sequenceDiagram
    participant Provider as 服务提供方（主应用侧）
    participant Gate as XPCGate（helper.xpcgate）
    participant SE as network-extension
    Provider->>Gate: 注册监听端点（协议 ID → 端点）
    SE->>Gate: pingGate（超时内探测可达性）
    SE->>Gate: endpointForProtocol("Logging:2025/01/22")
    Gate-->>SE: 在各 handler 的端点字典里查到并返回 NSXPCListenerEndpoint
    SE->>Provider: 凭端点直接建立 XPC 连接
    Note over Gate: 端点是一次性的 Mach 端口发送权<br/>gate 只做查找，不转发业务数据
```

二进制里确认到的协议 ID，以及各自的方向（"注册方"指把自己的监听端点交给 Gate 的一方，"查找方"指调用 `endpointForProtocol` 的一方）：

| 协议 ID | 注册方 → 查找方 | 用途 |
|---|---|---|
| `Logging:2025/01/22` | 扩展 → 主应用 | 过滤事件、请求日志上报【推断】 |
| `SendCrashes:2025/03/01` | 扩展 → 主应用 | 崩溃报告转交【推断】 |
| `BrowserAPI:2023/03/30` | 主应用 / 扩展 → 浏览器助手 | 浏览器扩展查询与切换过滤状态；`adguard-nm` 用它（16.3） |
| `SystemExtensionSync:2025/04/02` | 主应用 → 扩展 | 扩展调用主应用：扩展在自己的容器里建好监听后，让主应用把 DNS 过滤器、核心数据目录以文件方式推过来；另有控制反方向"核心数据目录接收"的三个方法（16.2） |
| `5D2B2996-…`、`F467023F-…` | 主应用 → 扩展 | 不是常量：`ANServiceManager` 每次启动服务时用 `NSUUID` 现生成的 bootstrap 协议 ID，主应用把自己的匿名监听登记在它名下，并经 NE 选项 `BootstrapProtoId` 告诉扩展。扩展凭它取回端点、连回主应用并导出 RPC 根对象，等主应用把配置送进来（12.6） |
| `ANAppNameXpcListener` / `ANAppNameXpcListenerEx` 的 `BootstrapProtoId` | 扩展 → 主应用 | 扩展里 `-[ANAppNameXpcListener initWithBootstrapServiceName:privileged:legacy:]` 建的匿名监听；按本地地址查询进程名【推断】 |

helper 的共享日志里能看到端点交换的完整时间线（`Set endpoint for '…'` / `Found endpoint for '…'`），例如 20:41:04 有一个短命进程（pid 2336）用 `BrowserAPI:2023/03/30` 找到了端点。

### 4.5 新流量判定

判定函数是 `-[ANNEProxyServer handleNewAppProxyFlow:initialRemoteEndpoint:proto:]`（`0x3f73c`，在 `AdguardCore` 里）。下图是按反编译结果重画的判定树，TCP 与 UDP flow 都先经过它：

```mermaid
flowchart LR
    F(["NE 交付新 flow"]) --> P{"_proxyFilter 已就绪"}
    P -->|"否"| R3A["返回 3<br/>fail-closed"]
    P -->|"是"| DNS{"端口 = 53 且开了 DNS 过滤<br/>且应用不在 DNS 排除名单"}
    DNS -->|"是 · 重定向模式"| RD["远端端点 :=<br/>127.0.0.1:本地DNS端口"]
    DNS -->|"是 · 透明模式"| TR["远端端点不变"]
    DNS -->|"否"| FL{"在要过滤的应用名单里<br/>_filteredPaths / _netExtFilteredApps"}
    FL -->|"否"| R1A["返回 1：原样放行"]
    FL -->|"是"| NR{"网络规则匹配<br/>matchAddress"}
    RD --> NR
    TR --> NR
    NR -->|"例外规则"| R1B["返回 1：直连放行"]
    NR -->|"拦截规则"| R3B["返回 3：关闭并上报"]
    NR -->|"无匹配"| TK["返回 0：接管"]
    TK --> TCP["TCP 处理链"]
    TK --> UDP["UDP 处理链"]
```

要点：

- **两个名单，两种语义**。`filteredPaths` / `_netExtFilteredApps` 是"**要**过滤的应用"白名单，不在这个名单里的进程，非 DNS 流量直接返回 1（原样放行）。`_netExtDnsProxyExclusions` 是"**不做** DNS 接管"的黑名单。第一轮把 `processes.json` 理解成"默认排除的应用"是反的（见 10.3）。
- **DNS 不看白名单**。只要 DNS 过滤已开启、目标端口是 53、应用不在排除名单里，flow 就成为候选——与进程是否在"要过滤的应用"里无关。随后仍要过网络规则这一关（`$network` 例外/拦截规则对 DNS 同样生效）。
- 路径模式命中时，`appName` 被替换成命中的模式串，并一路传进处理链【推断：规则里 `$app=` 修饰符匹配的就是这个名字】。
- 返回 3 时调用 `notifyOfNetworkFilteringEvent:localEndpoint:remoteEndpoint:proto:networkRule:`，把命中的规则一并上报，所以主应用的日志里能看到"被哪条网络规则拦截"。
- 接管后，`dispatch_async` 到 `_queue`，再按协议进入 `newConnectionWithAppProxyFlow:overrideRemoteEndpoint:appName:appPath:pid:`（`0x3e148`）或 `newUDPAppProxyFlow:…`（`0x3e6f8`）。

### 4.6 数据处理链

```mermaid
flowchart TB
    IN(["被接管的 flow"]) --> TCP
    IN --> UDP
    subgraph TCP["TCP 处理链"]
        T1["AGAntiDpiProcessingUnit"] --> T2["AGTcpDnsFilteringUnit"] --> T3["AGPFProcessingUnit"] --> T4["AGHttpProcessingUnit"] --> T5["AGDohProcessingUnit"] --> T6["AGHttpFilteringUnit"]
    end
    subgraph UDP["UDP 处理链"]
        U1["AGUdpDnsFilteringUnit"] --> U2["AGUdpProcessingUnit"] --> U3["AGQuicProcessingUnit"] --> U4["AGHttpFilteringUnit"]
    end
    T6 --> OUT(["转发到目标，或按阻断规则关闭"])
    U4 --> OUT
```

每个会话新建一条链。数据先按"客户端 → 服务器"方向依次经过各单元，应答再按相反方向经过一遍，所以同一个单元既处理请求也处理响应。各单元的实际行为见 5.3 与第 11 章。

### 4.7 DNS 路径

```mermaid
flowchart TD
    Q(["应用发出 DNS 查询"]) --> P{"传输层"}
    P -->|"UDP 53"| U{"目标是 NE 规则里列出的<br/>系统 DNS 服务器地址"}
    U -->|"是"| M{"DNS 拦截模式"}
    U -->|"否"| B1["不在接管范围内<br/>按原网络路径走，AdGuard 不处理"]
    P -->|"TCP 53（放行范围以外的目标）"| M
    M -->|"透明过滤"| CH["进入处理链<br/>AGUdpDnsFilteringUnit / AGTcpDnsFilteringUnit<br/>按端口 53 识别报文并处理"]
    M -->|"重定向"| LP["远端端点改写为 127.0.0.1:端口<br/>AGDnsProxy 在扩展内监听"]
    M -->|"关闭"| B2["不处理"]
    CH --> ENG["AGDnsProxy<br/>匹配 DNS 过滤规则<br/>与用户规则"]
    LP --> ENG
    ENG -->|"命中阻断规则"| BLK["阻断应答：A → 0.0.0.0，AAAA → ::<br/>可配置为 REFUSED / NXDOMAIN<br/>或自定义 IP"]
    ENG -->|"放行"| UP["按上游配置解析<br/>系统默认 / 明文 / DNSCrypt<br/>DoH / DoT / DoQ<br/>缓存 · 回退 · DNS64 · DNSSEC · ECH"]
    BLK --> ANS(["应答返回应用"])
    UP --> ANS
```

## 5. 技术细节

### 5.1 NE 规则：接管范围是怎么算出来的

接管范围不是写死的，而是 `ANNEProxyServer` 按配置实时计算后下发给 NetworkExtension 框架。

**开关**：`applySystemFilteringSettings:reason:`
- 关闭：空的 included 列表 + 一条全匹配的 excluded 规则。
- 开启：`setReasserting:YES`，然后 `createRulesConfig:` → `convertRulesConfig:` → `setTunnelNetworkSettings:`（同步等待完成，最长 10 秒）。

**`createRulesConfig:`（`0x40d58`）** 产出三组：

| 组 | 内容 | 来源 |
|---|---|---|
| A：included | 一条主机为空的 "any" 规则（macOS ≥ 12 默认加入）、`64:ff9b::/96`、`2000::/3`、`fc00::/7`（仅当过滤本地网络） | 代码常量 |
| B：included + catchMoreTraffic | `_injectionDomainIps`；回环 `::1` / `127.0.0.1`（仅当 `_filterLoopbackConnections`）；系统 DNS 服务器地址（`ANDnsChange` 读取 `State:/Network/Global/DNS` 的 `kSCPropNetDNSServerAddresses`，取非回环地址，端口 0、catchMoreTraffic = 1）；出站/上游代理地址（`ANUpStreamProxyInfo.singleton.proxyEndPoints`，主机名经 `NSHost addresses` 解析）带端口 | 配置 + 系统状态 |
| C：excluded CIDR | `224.0.0.0/3`、`ff00::/8`、`fe80::/10`；所有活动接口的 IPv4 子网（不含 127.0.0.1，仅当不过滤本地网络）；`NetworkExtensionRouteExclude` | 代码常量 + 配置 |

当 `NetworkExtensionMontereyForceSplitTunnel` 打开时不加 "any" 规则，改用 `ag::CidrRange::exclude` 做集合差来算前缀。

**`convertRulesConfig:`（`0x422dc`）** 把 A、B 组转成 `NENetworkRule`：

- catchMoreTraffic = 1 → 任意协议规则（proto 0）。
- 否则端口为 0 → TCP 全端口 included（proto 1）；端口排除列表里的每个端口各生成一条 TCP excluded；UDP 则视条件取"全部 UDP"（`_netExtForceUDP`，或出站代理类型 4 且带标志）或"仅 443"（proto 2）。
- 否则 → 只生成该端口的 TCP 规则。
- excluded = C 组 + `0.0.0.0/8` + `::/16` + 域名排除（`initWithDestinationHost:protocol:`，端点为 `NWHostEndpoint(hostname, "0")`）。

**三个细节**：

- 主机为空且端口非 0 时，拆成两条规则，分别用通配主机 `0.0.0.0` 和 `::`。
- `validateRule:` 拒绝端口为 53 的规则（日志 "A port string of 53 is not allowed"），也拒绝"端点已指定但端口和主机/前缀都是通配"的规则。因此 AdGuard 无法下发"任意目标的 53 端口"规则，只能针对具体地址（系统 DNS 服务器）做 DNS 规则——这解释了 7.6 的实测现象。
- 回环地址的规则会用 `ag_offsetOfIvar` 找到并写入 `NENetworkRule` 的私有属性 `_appliesToLoopback`（macOS ≥ 11.3），让 NE 规则对 127.0.0.1 / ::1 生效。

### 5.2 flow 处理与结果码

`-[ANNEProxyServer handleNewAppProxyFlow:initialRemoteEndpoint:proto:]` 的内部结果码（三值，`NETransparentProxyProvider` 层再据此决定接管与否）：

| 结果 | 动作 | 对 NE 的表现 |
|---|---|---|
| 0 | 接管，进入处理链 | 接管 flow |
| 1 | 直连放行 | 不接管，流量按原路径走 |
| 3 | 以 `ECONNREFUSED`（61）关闭，并调用 `notifyOfNetworkFilteringEvent` 上报 | 接管后立即关闭连接 |

`_proxyFilter` 为空时直接返回 3——**启动阶段宁可拒绝也不放行**（fail-closed）。

接管的连接走 `newConnectionWithAppProxyFlow:overrideRemoteEndpoint:appName:appPath:pid:`（`0x3e148`）：`adg_proxy_get_event_loop_group` → `nextEventLoop` → `+[ANNESocket socketForFlow:loop:]`（即 `new AGNEVSocket(flow, loop)`）→ `adg_proxy_on_new_connection_with_vsocket`。event loop 的分配策略已确认：`AGEventLoopGroup::nextEventLoop`（`0xd4894`）就是 `loops[atomic_fetch_add(&n, 1) % count]`，纯轮询；loop 数量来自配置的 `NumThreads`，主应用设为 `activeProcessorCount`。另有一个带自旋锁的 LRU 缓存 `getEventLoopByHint`（`0xd48bc`），让相同 hint 的连接粘在同一个 loop 上（`PFHandler` 用它）【推断：hint 取自进程或会话标识】。

### 5.3 处理链

| 单元 | 所在链 | 作用（第二轮核实） |
|---|---|---|
| `AGAntiDpiProcessingUnit` | TCP，第 1 位 | 隐身模式的"对抗 DPI"：只对每个远端 socket 的**首个**外发消息生效。TLS：在 ClientHello 的 SNI 附近把记录切成两段（在切点新插一个 5 字节 TLS 记录头并改写长度），第二段延迟 N 毫秒再发；HTTP：请求里塞空格并注入约 5 KB 的随机 Cookie。默认是否开启未查明 |
| `AGTcpDnsFilteringUnit` / `AGUdpDnsFilteringUnit` | TCP / UDP | 远端端口 53 且开关打开时，把报文当作 DNS 事件交给内嵌 dnsproxy，应答回来后写回连接。TCP 按 2 字节长度前缀拆报文，UDP 每个数据报一条 |
| `AGPFProcessingUnit` | TCP | NetFilter SDK 的 ProtocolFilters：协议识别、TLS 中间人（`SSLFilter`）、上游证书校验、HTTP 解析。HTTPS 过滤真正发生的地方 |
| `AGHttpProcessingUnit` | TCP | 首包判定协议（`ag_protocol_detect`），然后进入 {空闲, ICY 直通, HTTP/1 代理, HTTP/1 等待 Upgrade, HTTP/2} 之一；HTTP/1 用 nodejs http_parser，HTTP/2 用 nghttp2；CONNECT / WebSocket 升级后转直通 |
| `AGDohProcessingUnit` | TCP | 识别浏览器直接发给网站的 DoH 请求（POST + `Content-Type: application/dns-message`，或 GET 带 `dns=` base64url 参数），**不再转发**，改由本地 DNS 引擎代答：合成 200（内含过滤后的 DNS 报文）或 503 |
| `AGUdpProcessingUnit` | UDP | 首包判定协议。IQUIC 交给下一个单元；gQUIC（版本号形如 `Q0[2-9][0-9]`）一律按 BLOCK 处理；其它发往远端 443 的 UDP 也按 IQUIC 对待 |
| `AGQuicProcessingUnit` | UDP | ngtcp2 双向终结：向客户端发 Retry，建立"本地服务端 + 上游客户端"两条连接，两侧各挂一个 nghttp3 会话；上游证书验证通过后才签发本地证书，验证失败则向客户端发 Stateless Reset |
| `AGHttpFilteringUnit` | TCP + UDP | 5.4 的过滤链（响应体先解压、过滤、再重新压缩） |

lwIP（用户态 TCP/IP 栈）在 `AdguardCore` 里的唯一使用者是 `ANTcpIpStack`（`0x27040`），属于 **TUN 模式**下把 IP 包还原成 TCP 流的路径；系统扩展模式下 QUIC 不经过 lwIP。第一轮"用 lwIP 把 QUIC 流转成类 TCP 流"的推断不成立。

### 5.4 过滤引擎

HTTP 流过滤器的固定顺序（`AGProxyFilter::StreamFilters::init`；各项职责按类名和相邻字符串归纳）：

1. `AGHarWriter` — 抓包导出 HAR
2. `AGFilterSafebrowsing` — 安全浏览/钓鱼防护（`sb.adtidy.org`、`sb.dns.adguard.com`）
3. `AGFilterUrl` — URL/域名规则匹配
4. `AGFilterStealthmode` — 隐身模式
5. `AGFilterContent` — 内容过滤
6. `AGFilterHtml` — HTML 过滤与元素隐藏（`html_parser.cpp`）
7. `AGFilterParentalControl` — 家长控制
8. `AGFilterHeaders` — 改写/删除 HTTP 头
9. `AGFilterNetwork` — 网络规则（`netrule_t`）
10. `AGFilterBrowserApi` — 供浏览器扩展查询/切换过滤状态（`AGBrowserApi`、`AGLocalApiServer`）

规则语法层面：`filtering/urlfilter`（含 `jsonprune`、`urltransform` 修饰符）、`rulecommon` / `rulecommon_app`（`$app` 修饰符）、`jsfilter/scriptlets.cpp`（QuickJS 运行脚本规则）、`html`（元素隐藏）。证书吊销检查用 Rust 的 CRLite/clubcard。

过滤器链的结果处理在 `AGProxyFilter::StreamFilters::processChainResult`（`0x12e120`）：每个过滤器返回 Continue / Block / Pass / WaitAsync / WaitFullBody / Done 之一，链据此决定是继续下一个过滤器、直接阻断、直通，还是等异步结果 / 等完整请求体。`AGFilterAction` 已确认的取值：0 = 过滤、1 = 直通、3 = 拒绝〔取值 2 未查明〕。

### 5.5 HTTPS 过滤

- 实现：BoringSSL 中间人，落在 NetFilter SDK 的 `ProtocolFilters::ProxyFilter` / `ProtocolFilters::SSLFilter`（`proxy/nfsdk-src/ProtocolFilters/SSL`，`NCStream` 是它的流抽象），上游证书校验在 `AGCertificateVerifierAsync.cpp`，为每个站点现场签发叶子证书。
- 根证书：`/C=EN/O=AdGuard/CN=Adguard Personal CA`，自签名，RSA 2048，sha256WithRSAEncryption，`CA:TRUE`，KeyUsage = Certificate Sign + CRL Sign，有效期 2026-11-26 → 2046-11-21，序列号 `A97A4703B501C195A130742262E5DD0B`，位于 `System.keychain`。
  SHA-256 指纹：`23:FF:D4:AD:6E:A9:EB:06:A8:09:07:53:44:A9:7C:0F:15:C5:3B:06:ED:0E:0E:40:A0:E5:39:D1:F:BA:34:49`
- 私钥：`…/AdguardCore/Adguard Personal CA.enckey`，AES-128-CBC 加密存放。加密密钥和 IV 都是 `MD5(口令 ‖ salt)`——口令是主程序里的常量字符串，salt 来自产品信息常量，所以同一版本的任何安装都能还原私钥。主应用在组装配置时解密，把**明文**私钥经 `setRootCertificateKey:` 交给扩展（14.2）。
- 本机观察：`curl https://example.com/` 拿到的是真实证书（签发者 Cloudflare TLS Issuing ECC CA 3），说明不在"要过滤的应用"名单里的进程不被中间人（18.3）。
- 上游证书校验：`AGCertificateVerifierAsync.cpp`，可选项有 TLS 1.3、OCSP（`third-party/ocsp`）、CT、CRLite（`crlite-attach.adtidy.org`、`crlite-records.adtidy.org`）、`FilterEvCertificates`、证书缓存、白/黑名单。
- 默认例外：`ssl_exclusions.json` 共 4301 个域名（`apple.com`、`icloud.com`、`icloud.com.cn`、`mzstatic.com` 等），其中 9 条带 `$app=` 限定应用（如 `auth.openai.com$app=com.openai.atlas`）。
- 开关：`FilterHttps` 默认 true；浏览器方面 `browsers.json` 里 LibreWolf 和 Tor Browser 标注需要 HTTPS 过滤的特殊处理，而 `processes.json` 默认把这两个应用整体排除。

### 5.6 QUIC、HTTP/3 与 ECH

- **QUIC 的处理方式**：扩展不"旁路"QUIC，而是用 ngtcp2 把它双向终结（11.4）：对客户端扮演服务器、对上游扮演客户端，HTTP/3 的请求与响应作为消息进入 `AGHttpFilteringUnit`，所以 HTTP/3 流量同样能被过滤。
- **gQUIC 一律拒绝**：`ag_protocol_is_google_quic`（`0xe0a8c`）的判定是"首字节 `0x09` / `0x0D` 且版本号形如 `Q0[2-9][0-9]`"。拒绝发生在两处：UDP 单元里强制 BLOCK，以及 `newUDPAppProxyFlow` 的入口回调（`0x3f2c8`）。gQUIC 无法中间人，所以只能阻断【推断：迫使浏览器回退到 TCP 或 IQUIC】。
- **HTTP/3 开关**：关闭 HTTP/3 过滤时，dnsproxy 在 HTTPS（type 65）记录的 alpn 里剥掉 `h3`（`RemoveH3AlpnAction`，`0x2bb28`），让浏览器不去协商 HTTP/3；配置项 `blockH3Alpn = !enableHttp3`。
- **ECH**：dnsproxy 对客户端剥掉 HTTPS 记录里的 `ech` 参数（`RemoveEchAction`，`0x2bac8`，SvcParam key 5），客户端拿不到 ECH 配置、也就不会加密 SNI。与此同时扩展自己经本地 DNS 代理的 TCP 端口查询站点真实的 ECHConfigList 并缓存（`AGEchConfigFactory`、`AGProxyServer::lookupEchConfigList`），用 BoringSSL 的 ECH 客户端能力连上游（14.4）。

### 5.7 TUN 模式与 setuid 工具

| 工具 | 作用 |
|---|---|
| `adguard-tun-helper` | 创建 utun 接口并设置路由（TUN 模式）。接口地址 `127.1.1.1/32`，IPv6 前缀 /64，`fe80::76:706e`。IPv4 默认路由 `0.0.0.0/0` 去掉 `0.0.0.0/8`、`224.0.0.0/4`、`240.0.0.0/4`；IPv6 `2000::/4` 去掉 `3000::/4`。参数 `--tun` `--bind` `--mtu` `--dns` `--checkdns` `--fallbacks` `--dynamicstore` `--slot`。实现：调 `/sbin/ifconfig <utun> mtu N up` 和 `/sbin/route add …`，DNS 经 `SCDynamicStore` / `SCPreferences` 修改。`--fallbacks` 模式供 `ANDnsFallbacksHelper` 调用（13.4） |
| `adguard-tcpkill` | 用法 `adguard-tcpkill [-e] [-p PID]… [-P port]… [-i interface] [-t TIMEOUT]`。按 `NetworkExtensionTcpkillConnectionsPorts`（默认 443, 80）杀掉已建立的 TCP 连接：读 `net.inet.tcp/udp.pcblist_n` 找到连接，再用 libnet 经 `/dev/bpf` 发送伪造的正向、反向 RST 和 ICMP unreachable【推断：设置变更后让连接重新经过代理】 |
| `adguard-connresolver` | 用法 `adguard-connresolver [--version]`，版本 1.0.40。读 `net.inet.tcp.pcblist_n` / `net.inet.udp.pcblist_n`，把连接映射到进程 |
| `adguard-pac` | 用法 `adguard-pac <pac_url｜--version>`。保存/恢复系统代理设置，并通过 `SCPreferences…` 把系统代理改成给定的 PAC URL。主应用在保护开关变化时调用它【推断：手动代理模式下让系统指向 AdGuard 的代理】 |

- TUN 模式下启用 Fake-DNS：`AGFakeDns::generateIp` 用计数器 `0xC6120000`–`0xC613FFFF` 生成地址，即 **`198.18.0.0/15`**；`AGFakeDns::start(port)` 起 UDP 监听。
- `NetworkServiceType` 决定接管方式，本机为 0【推断：0 = 系统扩展模式；其它值对应 TUN / 手动代理模式】。手动代理模式的 HTTP 代理默认端口是 3128（`HTTPProxyPort`）。

### 5.8 默认设置（`defaults.plist` 摘要）

| 键 | 默认值 | 含义 |
|---|---|---|
| `FilteringEnabled` | true | 总开关 |
| `NetworkFilterEnabled` | true | 网络过滤 |
| `FilterHttps` | true | HTTPS 过滤（中间人） |
| `FilteringLocalNetworkEnabled` | false | 不过滤局域网 |
| `FilteringLocalHostEnabled` | false | 不过滤本机回环 |
| `DnsProxyEnabled` | true | DNS 过滤启用 |
| `DnsProxyActiveServerId` | 0 | 默认提供商 = System default |
| `NetworkServiceType` | 0 | 接管方式，见 5.7 |
| `HTTPProxyPort` | 3128 | 手动代理端口 |
| `NetworkExtensionExcludeDomains` | `apple.com, icloud.com` | NE 域名排除 |
| `NetworkExtensionDnsRedirectionExcludeApps` | `com.cisco.anyconnect.macos.acsockext, com.cloudflare.1dot1dot1dot1.macos, net.tunnelblick.tunnelblick` | 不做 DNS 重定向的应用 |
| `NetworkExtensionRouteExclude` | （空） | 路由排除 |
| `NetworkExtensionMontereyForceSplitTunnel` | false | 强制拆分隧道 |
| `NetworkExtensionTcpkillConnectionsPorts` | `443, 80` | tcpkill 处理的端口 |
| `NetworkExtensionHttpDowngradeApps` | （空） | 强制 HTTP 降级的应用 |
| `SafebrowsingEnabled` | true | 安全浏览 |
| `PrivacyProtectionEnabled` | true | 隐私保护 |
| `AntibannerEnabled` | true | 广告拦截 |
| `ExtraEnabled` | true | AdGuard Extra |
| `UserscriptsEnabled` | true | 用户脚本 |
| `AssistantEnabled` / `PopupBlockerEnabled` / `WebOfTrustEnabled` | false | 默认关闭的三个用户脚本类扩展 |
| `StealthModeEnabled` | false | 隐身模式总开关（子项如 BlockBrowserLocationApi、BlockBrowserPushApi、BlockThirdPartyCookies、HideSearchQueries、RemoveXClientDataHeader、SendDoNotTrack 默认 true，StripUrl 默认 false） |
| `StartAtLogin` | true | 开机启动 |
| `SUEnableAutomaticChecks` / `SUAllowsAutomaticUpdates` | true | 自动更新 |

`default.db` 模板里预置 4 个用户脚本：AdGuard Assistant（关）、AdGuard Extra（开）、Web of Trust（关）、AdGuard Popup Blocker（关）。

## 6. 它过滤的 IP 地址

### 6.1 网络层：接管与放行的地址范围（默认设置下的实际效果）

| 方向 | 地址 / 范围 | 协议与端口 | 规则来源 |
|---|---|---|---|
| 接管 | 任意目标（放行范围除外） | TCP，全端口（再减去端口排除列表） | A 组 "any" 规则 |
| 接管 | 任意目标（通配主机 `0.0.0.0`、`::`，端口 443） | UDP 443 | 同上（`_netExtForceUDP` 关闭时的默认） |
| 接管 | `2000::/3`、`64:ff9b::/96` | TCP + UDP 443 | A 组显式前缀 |
| 接管 | `fc00::/7` | TCP + UDP 443 | A 组，仅当过滤本地网络 |
| 接管 | 每个系统 DNS 服务器地址（非回环） | 任意协议、任意端口 | B 组，`ANDnsChange` |
| 接管 | 出站 / 上游代理服务器地址 : 端口 | 任意协议 | B 组，`upstreamProxyAddresses` |
| 接管 | `_injectionDomainIps` | TCP + UDP 443 | B 组 |
| 接管 | `127.0.0.1`、`::1` | TCP + UDP 443 | B 组，仅当 `FilteringLocalHostEnabled` |
| 放行 | `0.0.0.0/8`、`::/16` | — | `convertRulesConfig:` 追加 |
| 放行 | `224.0.0.0/3`（组播 + 保留）、`ff00::/8`、`fe80::/10` | — | C 组 |
| 放行 | 所有活动接口的 IPv4 子网（不含 127.0.0.1） | — | C 组，`FilteringLocalNetworkEnabled` 关闭时 |
| 放行 | `NetworkExtensionRouteExclude` | — | C 组 |
| 放行 | 端口排除列表 | TCP | `convertRulesConfig:` |
| 放行 | `apple.com`、`icloud.com`（域名规则） | — | `NetworkExtensionExcludeDomains` |

此外还有**按进程**的筛选（不是按 IP）：不在"要过滤的应用"名单（`filteredPaths` / `_netExtFilteredApps`）里的进程，非 DNS 流量直接返回 1、原样放行（4.5）。名单来自偏好设置里的 `FilteringProcessesV2`（本机旧键 `FilteringProcessesV2Old` 有 58 项，其中 56 项启用）。

本机的全局 DNS 键 `State:/Network/Global/DNS` 里只有 `198.18.0.2` 和 `fdfe:dcba:9876::2`（FlClash），所以被接管的 UDP 53 只有发往这两个地址的；路由器 `192.168.31.1` 在放行的局域网网段里，UDP 和 TCP 都不经过 AdGuard（见 7.6）。

### 6.2 程序内置的特殊地址

| 地址 | 含义 | 出处 |
|---|---|---|
| `0.0.0.0` / `::` | DNS 阻断的默认应答（A / AAAA） | AGDnsProxy；本机实测确认 |
| `198.18.0.0/15` | TUN 模式 Fake-DNS 地址池 | `AGFakeDns::generateIp` |
| `127.1.1.1/32`、`fe80::76:706e` | TUN 模式 utun 接口地址 | `adguard-tun-helper` |
| `127.0.0.1:3128` | 手动代理模式的 HTTP 代理默认端口 | `defaults.plist` |
| `127.0.0.1:<LocalDnsProxyPort>` | DNS 重定向模式下本地 DNS 代理的监听地址（UDP + TCP）。端口在启动时现选一个空闲的（本机 63229） | `applyDnsProxyOptions:`、`+[ACNUtils getFreeListeningPortFrom:poolCount:]` |
| `[::]:<ListenPort>` | 代理监听，**所有网卡**、双栈。`ListenPort` 默认 0 = 由系统分配（本机 63264） | `AGMacProxyServer::start`（`0x826c`） |
| `0.0.0.0:<ManualProxyPort>` | 手动代理监听，仅当 `ManualProxyPort` 非 0 时才开（本机未开） | 同上 |
| `127.0.0.1:<LocalApiServerPort>` | Local API（BrowserAPI），只绑回环。默认 0 = 由系统分配（本机 63263） | `AGLocalApiServer::Server::listen`（`0x16fa20`） |
| `94.140.14.247`、`2a10:50c0::bd:ff` | 写在 `__GLOBAL__sub_I_AGFilteringSettings.cpp` 的全局初始化里（`0x15c31c`），紧邻 CRLite 字符串和 `adguard` / `adguard_app_mac` 字样【推断：AdGuard 自有服务的直连地址，用途未逐行确认】 | AdguardCore |
| `tls://1.1.1.1`、`tls://8.8.8.8` | `ANDnsFallbacksHelper` 的 DoT 兜底上游：先运行 `adguard-tun-helper --slot 80-adguard --fallbacks` 读系统 DNS，去掉空行和 `127.0.0.1`；结果为空才用这两个 | `-[ANDnsFallbacksHelper fallbacks]`（`0x530b0`） |

### 6.3 规则库中以 IP 为目标的规则

两套内置规则库（`agflm_standard.db`、`agflm_dns.db`）合计 **1,388,575 条规则**（约 65 MB），其中以 IP 字面量为目标的只有 **3,620 条**（IPv4 3,547 + IPv6 73，去重后 **2,462 个地址**），占 0.26%。按用途分三类（条数按规则计，同一规则出现在多个过滤器里就重复计）：

| 类别 | 形态 | 条数 | 说明 |
|---|---|---|---|
| 恶意 URL 名单 | `\|\|IP^$all` | 1,461 | 过滤器 208 Online Malicious URL Blocklist（1,427 条）、255 Phishing URL Blocklist（34 条）；把 IP 当主机名匹配 |
| 网络层规则 | `IP$network`、`IP:端口$network`、`@@IP$network` | 1,342（去重 684，其中 10 条放行，46 条 IPv6） | 直接按目标 IP:端口 拦截或放行，与域名无关 |
| 其它 | `\|\|IP^$third-party`、`$popup`、`$redirect` 等 | 817 | 普通的"主机名是 IP"规则；另有少量元素隐藏规则 |

恶意 URL 名单几乎全在过滤器 208（24,520 条规则里 1,427 条是 IP）；`$network` 主要在过滤器 250、259（各 620 余条，大量重叠），其次是 2（52 条）。

| 过滤器 | 规则总数 | IP 目标 | 主要修饰符 |
|---|---|---|---|
| 208 Online Malicious URL Blocklist | 24,520 | 1,427 | `$all` |
| 250 Dandelion Sprout's Annoyances List | 18,285 | 629 | `$network` 626 |
| 259 Dandelion Sprout's Anti-Malware List | 13,398 | 627 | `$network` 624 |
| 2 AdGuard Base filter | 121,689 | 349 | `$network` 44、`@@$network` 8、`$popup` 110 等 |
| 101 EasyList | 63,436 | 216 | `$popup` 110、`$third-party` 等 |
| 255 Phishing URL Blocklist | 48,110 | 34 | `$all` |
| 1 AdGuard Russian filter | 17,056 | 32 | `$third-party` 10、`$network` 8 等 |
| 224 AdGuard Chinese filter | 20,139 | 32 | — |
| 104 EasyList China | 17,008 | 23 | — |
| 11 AdGuard Mobile Ads filter | 8,682 | 17 | `$network` 3、`@@$network` 2、`$app` 2 |
| DNS 库 1 AdGuard DNS filter | 187,983 | 74 | 8 条 `$network`，其余是元素隐藏/脚本规则 |

要点：

- 这些规则**只在对应过滤器启用时才生效**，而内置库里默认全部未启用。本机启用了哪些在 TCC 保护的容器里，未能读取。
- `$network` 规则是 AdGuard 真正"按 IP 过滤"的部分。684 个去重地址见附录 B；全部 2,462 个 IP 目标见附录 C。

### 6.4 内置 DNS 上游的 IP

见 7.3 的提供商表。汇总：AdGuard DNS `94.140.14.14`、`94.140.15.15`；Family `94.140.14.15`、`94.140.15.16`；Non-filtered `94.140.14.140`、`94.140.14.141`；Google `8.8.8.8`、`8.8.4.4`；Cloudflare `1.1.1.1`、`1.0.0.1` / `1.1.1.2`、`1.0.0.2` / `1.1.1.3`、`1.0.0.3`；OpenDNS `208.67.222.222`、`208.67.220.220` / Family Shield `208.67.222.123`、`208.67.220.123`；Quad9 `9.9.9.9`、`149.112.112.112`。

### 6.5 二进制里硬编码的地址

| 位置 | 地址 | 用途 |
|---|---|---|
| AdguardCore（NE 规则） | `0.0.0.0`、`0.0.0.0/0`、`0.0.0.0/8`、`127.0.0.0/8`、`127.0.0.1`、`224.0.0.0/3`、`64:ff9b::/96`、`2000::/3`、`fc00::/7`、`ff00::/8`、`fe80::/10`、`::/16`、`::1` | 5.1 的规则计算 |
| AdguardCore（DNS 回退） | `tls://1.1.1.1`、`tls://8.8.8.8` | 见 6.2 |
| AdguardCore（其它） | `94.140.14.247`、`2a10:50c0::bd:ff` | 见 6.2 |
| adguard-tun-helper | `0.0.0.0/0` 减 `0.0.0.0/8`、`224.0.0.0/4`、`240.0.0.0/4`；`2000::/4` 减 `3000::/4`；`127.1.1.1/32`；`fe80::76:706e` | TUN 路由与接口地址 |
| adguard-tcpkill | 端口 443、80 | 见 5.7 |
| libevent 测试代码 | `18.244.0.188`、`208.54.104.184`、`2001:4860:b002::68` | 第三方库自带，与 AdGuard 业务无关 |

### 6.6 AdGuard 自有域名

| 用途【部分为推断】 | 域名 |
|---|---|
| API / 后台 | `api.adguard.org`（helper 的卸载上报用 `https://api.adguard.org/api/1.0/uninstall.html`，16.1）、`com.adguard.mac.adguard.net` |
| 规则下载 | `filters.adtidy.org`（`https://filters.adtidy.org/mac_v3/filters/<id>.txt`）、`link.adtidy.org`、`s10.adtidy.org` |
| CRLite | `crlite-attach.adtidy.org`、`crlite-records.adtidy.org` |
| 安全浏览 | `sb.adtidy.org`、`sb.dns.adguard.com` |
| 注入脚本 / 本地资源 | `injections.adguard.com`、`injections.adguard.org`、`local.adguard.com`、`local.adguard.org` |
| 其它 | `family.adguard-dns.com`、`kb.adguard.com`、`pc.dns.adguard.com`、`static.adguard.org` |
| DNS 代理内部 | `fake-for-negative-caching.adguard.com` |

## 7. DNS

### 7.1 DNS 拦截模式

判定逻辑在 `-[ANNEProxyServer applyDnsProxyOptions:]`：

| 模式 | 触发条件 | NE 层 | 数据路径 |
|---|---|---|---|
| 透明过滤 | 配置里 `filterDnsTransparently` 为真（条件见下） | 规则包含系统 DNS 服务器地址；不改写远端端点，`_dnsFilteringEnabled = YES` | flow 带着原始目标进入处理链，`AGUdpDnsFilteringUnit` / `AGTcpDnsFilteringUnit` 按端口 53 识别报文并交给内嵌 dnsproxy 应答 |
| 重定向 | `filterDnsTransparently` 为假，且 `LocalDnsProxyPort` 非 nil 且 ≤ 0xFFFE | 同样包含系统 DNS 服务器地址；远端端点改写为 `NWHostEndpoint("127.0.0.1", port)` | `AGDnsProxy` 在扩展进程内监听该端口（UDP + TCP） |
| 关闭 | 其它情况 | `_dnsChange` 置空，`_dnsFilteringEnabled = NO`，不含 DNS 规则 | 不处理 |

- 透明过滤和重定向两种模式都会创建 `ANDnsChange`（反编译确认），所以**两种模式下 NE 规则都显式包含系统 DNS 服务器地址**。
- 无论哪种模式，只有"目标端口 53 且应用不在 `NetworkExtensionDnsRedirectionExcludeApps`"的 flow 才会被特殊处理。
- 主应用组装 `filterDnsTransparently` 的条件（`sub_1001E39CC`）：上游列表为空 **且** 有回退地址 **且** 当前提供商是 "System default" **且** 特性开关 `network.extension.filter.system.dns.transparently.enabled` 为真。这个开关属于"高级设置"里的低层开关，经 `SecureDefaults` 读取，**未设置时按 false 处理**（`-[SecureDefaults boolForKey:]`，`0x10010a4a4`），所以默认不会是透明过滤，而是重定向（本机实测即如此）。主应用里还有一个相关开关 `network.dns.filter.secure.request.transparently.enabled`。
- 本机生效的是**重定向模式**：扩展进程在 `127.0.0.1:63229` 上有 UDP 和 TCP 两个监听，并且有一批 `127.0.0.1:5xxxx → 63229` 的 TCP 连接——那是被改写了远端端点的 DNS-over-TCP flow（18.1）。端口不是配置里写死的：`LocalDnsProxyPort` 为 0 时，主应用用 `+[ACNUtils getFreeListeningPortFrom:poolCount:]`（`0x1006300f8`）现选一个——从起始端口起逐个试绑 `0.0.0.0:port`，遇到 `EADDRINUSE` 就加一。

### 7.2 DNS 代理的配置项

`AGDnsProxyConfig` 由主应用的 `sub_1001E39CC` 组装，包含：fallbackDomains、detectSearchDomains、filters、blockedResponseTtlSecs、dns64、listeners、outboundProxy、blockIpv6、adblock / hostsRulesBlockingMode、customBlockingIpv4 / Ipv6、cache、DNSSEC（OK 位）、retransmission、route resolver、blockEch、parallel / fallback / servfail 策略、enableHttp3、helperPath、post-quantum、`blockH3Alpn = !enableHttp3`。

`MainProxyConfig`（`sub_1001E7EEC`，`static MainProxyConfig.createConfig(dnsConfig:)`）则设置：NumThreads、ListenPort、LocalApiServerPort、ManualProxyPort、OutboundProxy、FilteredPaths/Apps、ProcessNames、ForciblyFilteredIpAddressesWithPorts、FilterLocalNetworks / LoopbackConnections、NetExt 的 Route/Domain/Port Exclusions、NetExtMontereyForceSplitTunnel、LocalDnsProxyPort（`DnsConfig.networkExtensionMode == 1` 时附带排除应用）、`filterDnsTransparently`，以及 HTTPS 配置（FilterEvCertificates、白/黑名单、证书缓存、根证书、TLS13、OCSP、CT、EchClient、Http3FilteringEnabled）。

### 7.3 内置 DNS 提供商

`providers.json` 共 11 家提供商、36 台服务器（`10000` 为"跟随系统"，不带上游地址）：

| 提供商 | 协议 | 上游地址 |
|---|---|---|
| **System default** (10000) | 跟随系统 | 无 |
| **AdGuard DNS** (10001) | 明文 | `94.140.14.14`、`94.140.15.15` |
| | DNSCrypt | `94.140.14.14:5443`（`dnscrypt.default.ns1.adguard-dns.com`） |
| | DoH | `https://dns.adguard-dns.com/dns-query` |
| | DoT | `tls://dns.adguard-dns.com` |
| | DoQ | `quic://dns.adguard-dns.com` |
| **AdGuard DNS Family** (10005) | 明文 | `94.140.14.15`、`94.140.15.16` |
| | DNSCrypt | `94.140.14.15:5443`（`dnscrypt.family.ns1.adguard-dns.com`） |
| | DoH | `https://family.adguard-dns.com/dns-query` |
| | DoT | `tls://family.adguard-dns.com` |
| | DoQ | `quic://family.adguard-dns.com` |
| **AdGuard DNS Non-filtering** (10028) | 明文 | `94.140.14.140`、`94.140.14.141` |
| | DNSCrypt | `94.140.14.140:5443`（`dnscrypt.unfiltered.ns1.adguard-dns.com`） |
| | DoH | `https://unfiltered.adguard-dns.com/dns-query` |
| | DoT | `tls://unfiltered.adguard-dns.com` |
| | DoQ | `quic://unfiltered.adguard-dns.com` |
| **Google** (10009) | 明文 | `8.8.8.8`、`8.8.4.4` |
| | DoH | `https://dns.google/dns-query` |
| | DoT | `tls://dns.google` |
| **Cloudflare** (10012) | 明文 | `1.1.1.1`、`1.0.0.1` |
| | DoH | `https://dns.cloudflare.com/dns-query` |
| | DoT | `tls://1.1.1.1` |
| **Cloudflare Anti-malware** (10024) | 明文 | `1.1.1.2`、`1.0.0.2` |
| | DoH | `https://security.cloudflare-dns.com/dns-query` |
| **Cloudflare Family** (10026) | 明文 | `1.1.1.3`、`1.0.0.3` |
| | DoH | `https://family.cloudflare-dns.com/dns-query` |
| **Cisco OpenDNS** (10015) | 明文 | `208.67.222.222`、`208.67.220.220` |
| | DNSCrypt | `208.67.220.220`（`dnscrypt-cert.opendns.com`） |
| | DoH | `https://doh.opendns.com/dns-query` |
| **OpenDNS Family Shield** (10017) | 明文 | `208.67.222.123`、`208.67.220.123` |
| | DNSCrypt | `208.67.220.123`（`dnscrypt-cert.opendns.com`） |
| | DoH | `https://doh.familyshield.opendns.com/dns-query` |
| **Quad9** (10019) | 明文 | `9.9.9.9`、`149.112.112.112` |
| | DNSCrypt | `9.9.9.9:8443`（`dnscrypt-cert.quad9.net`） |
| | DoH | `https://dns9.quad9.net:443/dns-query` |
| | DoT | `tls://dns.quad9.net` |
| | DoQ | `quic://dns.quad9.net` |

标签（`features`）：Ad blocking、Encryption、Secure、Adult content blocking、No logs、Safe search、Unencrypted DNS。完整的 `sdns://` 标记见附录 E。

### 7.4 DNS 过滤列表

| 库 | 过滤器 | 规则数 | 来源 |
|---|---|---|---|
| `agflm_dns.db` | 1 AdGuard DNS filter | 187,983（v1.0.85.12，内置） | `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt` |
| | 3 Peter Lowe's Blocklist | 未内置规则，启用时再下载【推断】 | — |
| | 5 OISD Blocklist Small | 同上 | — |
| | 34 HaGeZi's Normal Blocklist | 同上 | — |
| | 53 AWAvenue Ads Rule | 同上 | — |
| | 用户规则 | 0（默认启用） | — |

内容过滤库 `agflm_standard.db`：8 个分组（Custom filters、Ad blocking、Privacy、Social widgets、Annoyances、Security、Other、Language-specific），86 个过滤器，共 1,200,592 条规则（约 60.5 MB）；支持差异更新（`diff_updates`）和完整性签名（`integrity_signature`）。

### 7.5 阻断应答与例外

- **应答**：默认 A → `0.0.0.0`、AAAA → `::`。本机实测的阻断应答是 `0.0.0.0` / `::`、TTL 3600、响应里不带 EDNS。二进制里还有 REFUSED、NXDOMAIN 模式的字符串；可用 `customBlockingIpv4` / `customBlockingIpv6` 指定自定义地址；`adblock` 规则与 `hosts` 规则的阻断模式可分别配置；`blockedResponseTtlSecs` 控制阻断应答的 TTL。
- **不做 DNS 重定向的应用**（默认）：`com.cisco.anyconnect.macos.acsockext`、`com.cloudflare.1dot1dot1dot1.macos`、`net.tunnelblick.tunnelblick`。
- **域名例外**：`apple.com`、`icloud.com`。
- **系统 DNS 设置**：AdGuard 不修改系统的 DNS 配置（本机 `scutil --dns` 里没有任何 AdGuard 条目），完全靠 NE 规则接管。
- **回退地址的来源**：`ANDnsFallbacksHelper` 用 `adguard-tun-helper --slot 80-adguard --fallbacks` 读取系统 DNS 作为回退上游，去掉空行和 `127.0.0.1`；一个都拿不到才用 DoT 兜底 `tls://1.1.1.1`、`tls://8.8.8.8`（`-[ANDnsFallbacksHelper fallbacks]`，`0x530b0`）。
- **浏览器自带的 DoH**：处理链里的 `AGDohProcessingUnit` 把浏览器直接发给网站的 DoH 请求就地截下、由本地 DNS 引擎代答（5.3），所以浏览器里自己配置的 DoH 不会绕过 DNS 过滤——但只对"要过滤的应用"名单内的进程成立（DoH 走 443，不在"DNS 对所有进程生效"的范围内）。
- **HTTPS 记录改写**：dnsproxy 剥掉 HTTPS（type 65）记录里的 `ech` 参数（`RemoveEchAction`）；HTTP/3 过滤关闭时再剥掉 alpn 里的 `h3`（`RemoveH3AlpnAction`）。

### 7.6 本机实测

环境：全局 DNS 键 `State:/Network/Global/DNS` 的服务器为 `198.18.0.2` / `fdfe:dcba:9876::2`（FlClash，以 supplemental 配置写入）；`scutil --dns` 的解析器 #2 是路由器 `192.168.31.1` / `fe80::d653:2aff:fe80:260c%en0`，`kiri.local` → `127.0.0.1`；系统代理 `127.0.0.1:7890`（FlClash）；FlClash 的 `utun4` 为 `198.18.0.1/30`。查询都用随机子域，保证没有缓存。

| 传输 | 目标 | 查询 | 应答 | 谁应答 |
|---|---|---|---|---|
| UDP | `198.18.0.2`（系统 DNS） | 随机子域 + `doubleclick.net`，A | `0.0.0.0`，TTL 3600，无 EDNS | AdGuard 接管并阻断 |
| UDP | `198.18.0.2` | 同上，AAAA | `::` | AdGuard 阻断 |
| UDP | `198.18.0.2` | `x<随机>.example.com`，A / AAAA | `198.18.3.127`（TTL 1，AA + AD）/ NODATA | AdGuard 放行，转给上游（系统 DNS = FlClash）后原样返回 |
| UDP | `1.1.1.1`、`8.8.8.8`、`9.9.9.9` | doubleclick，A | `198.18.3.x`（fake-IP） | 不在 NE 规则内，由 FlClash 的 TUN 接手 |
| TCP | `8.8.8.8:53`、`198.18.0.2:53` | doubleclick，A | `0.0.0.0`，TTL 3600，无 EDNS | TCP 被接管，`AGTcpDnsFilteringUnit` 处理并阻断 |
| UDP / TCP | `192.168.31.1:53`（路由器） | doubleclick，A | `0.0.0.0`，TTL 10，带 EDNS | 局域网在放行范围内，查询到了真实路由器。这是**路由器自己的 DNS 过滤**，与 AdGuard 无关 |
| UDP / TCP | `192.168.31.1:53` | `x<随机>.example.com`，A | NODATA（带 example.com 的 SOA），82 ms | 路由器的真实应答 |
| UDP | `192.168.31.254:53`（局域网未用地址） | 任意 | 无应答 | 发往局域网的 UDP 53 没有被本机劫持 |

早先一轮探测里，后续的 TCP 查询超时过，复测时没有复现，原因未查明。

结论：

1. AdGuard 接管的是发往系统 DNS 服务器（这里是 `198.18.0.2`、`fdfe:dcba:9876::2`）的 UDP 53，以及放行范围以外的全部 TCP（含 53 端口）。它的阻断应答特征是 `0.0.0.0` / `::`、TTL 3600、不带 EDNS。DNS 接管对所有进程生效，所以 `dig` 这种不在"要过滤的应用"名单里的程序也会被应答（4.5）。
2. 发往其它公网地址的 UDP 53 不经过 AdGuard；本机上由 FlClash 的 TUN 接手。
3. 发往局域网的 53 端口，UDP 和 TCP 都不经过 AdGuard。路由器对 `doubleclick.net` 同样返回 `0.0.0.0`，但 TTL 和 EDNS 特征不同，是路由器一侧的过滤。
4. `doubleclick.net` 被 AdGuard 阻断，说明本机启用了至少一个 DNS 过滤列表【推断：具体启用了哪些在 TCC 容器内，未能读取】。

## 8. 权限边界与安全机制

- **Entitlements（系统扩展）**：`app-proxy-provider-systemextension`、`app-sandbox`、App Group `TC3Q7MAJXF.com.adguard.mac`、network client + server、对 `/Library/Application Support/AdGuard Software` 的绝对路径读写临时例外、mach-lookup `com.adguard.mac.adguard.helper.xpcgate`；Hardened Runtime（flags `0x10000`，Runtime Version 26.4.0）。
- **Entitlements（主应用）**：`system-extension-install`、`networkextension`、同一 App Group。
- **helper 与 setuid 工具**：只有 application-identifier 和 Hardened Runtime 标志，没有其它 entitlement。
- **XPC 客户端校验**（helper `Utils.m` 的 `validateConnection`）：
  1. requirement 为 `"-"` 时跳过（开发用）。
  2. 由 audit token 取 guest 代码：`SecCodeCopyGuestWithAttributes`。
  3. `SecRequirementCreateWithString` + `SecCodeCheckValidityWithErrors` 校验 designated requirement。主应用的要求是 `anchor apple generic and identifier "com.adguard.mac.adguard" and info["CFBundleVersion"] = "2633"`；其它连接默认 `anchor apple generic`；另有按 PID 的变体 `certificate leaf[subject.OU] = %@`（`+[ACCryptoUtils validateCodeSignOfPid:onTeamIdentifier:]`）。
  4. `SecCodeCopySigningInformation` 取签名信息，Team ID 必须等于 `TC3Q7MAJXF`。
  5. `kSecCodeInfoStatus & 0x10000`，即必须开启 Hardened Runtime。
- **签名链**：所有组件同一 Team ID；系统扩展和 app 包各自带一份 `AdguardCore` / `AGDnsProxy`，更新时要同步替换。
- **文件权限的一个观察**：`…/AdguardCore/` 目录是 `drwxrwxrwx root:admin`（任何本地用户都能在其中创建、删除、重命名文件），里面的 `Adguard Personal CA.cer` 和 `.enckey` 是 `644 root:admin`（所有用户可读）。第二轮查清了 `.enckey` 的来龙去脉（14.2）：它由主应用生成、helper 以 root 身份写入这个目录；加密密钥只是二进制里的两个常量（口令 + salt）拼接后做一次 MD5，所以这层加密对装了同版本软件的人不构成保密，真正的边界只有文件权限——而这个目录对所有本地用户可写。**没有做任何利用尝试**，替换后的证书/密钥会不会被扩展采信没有验证。
- **代理监听暴露在所有网卡上**：`AGMacProxyServer::start` 把代理监听绑在 `[::]`（所有地址族、所有接口），本机 `*.63264` 用局域网地址 `192.168.31.8` 也能连上（防火墙关闭）。实测它**不是**开放代理：以外部域名为 `Host` 的请求、绝对 URI 请求和 CONNECT 都得不到应答，只有目标是本机 / 局域网地址时才有反应（18.3）。端口每次启动随机。
- **启动即校验根证书**：`AGProxyServer::start` 返回 `PSSS_INVALID_CA_CERT_OR_KEY`（状态 2）时代理服务不会启动，`AGMacProxyServer::start` 返回 6。此时 `_proxyFilter` 为空，按 4.5 的逻辑，交给扩展的新 flow 会一律返回 3——也就是证书/私钥损坏时表现为断网，而不是静默放行【推断：未实际触发验证】。
- **进程名校验**：`+[ACCryptoUtils validateCodeSignOfPid:onTeamIdentifier:]` 在系统扩展里也有一份，用于按 PID 校验对端代码签名与 Team ID。

## 9. 本机当前状态

| 项目 | 状态 |
|---|---|
| 系统扩展 | `[activated enabled]`，安装于 2026-11-27 12:40:17 |
| 进程 | `Adguard`（用户态）、helper（root）、network-extension（root）；PID 分别为 1742、1682、2077，两次检查（相隔约一小时）未变 |
| 扩展的监听套接字 | `udp4 127.0.0.1:63229` + `tcp4 127.0.0.1:63229`（本地 DNS）、`tcp4 127.0.0.1:63263`（Local API）、`tcp46 *:63264`（代理，所有网卡）；详见 18.1 |
| "要过滤的应用" | `FilteringProcessesV2Old` 58 项、56 项启用（停用的是 LibreWolf、Tor Browser） |
| DNS 模式 | 重定向（7.1） |
| 应用防火墙 | 关闭 |
| `FilteringEnabled` / `FilterHttps` | true / true |
| `NetworkServiceType` | 0 |
| `DnsProxyActiveServerId` | 0（System default） |
| `DnsProxyActiveProtocols` | 每家提供商的协议编号均为 2【推断：DoH】 |
| `StartAtLogin` | true |
| `SettingsSchemaVersion` | 3000 |
| 根证书 | "Adguard Personal CA" 在 `System.keychain`，有效期 2026-11-26 → 2046-11-21 |
| 与其它网络工具共存 | FlClash（TUN `utun4` 198.18.0.1/30，系统代理 7890，fake-IP DNS 198.18.0.2）与 AdGuard 同时在运行；Shadowrocket 的 VPN 配置处于未连接 |
| 路由器 | `192.168.31.1` 对 `doubleclick.net` 返回 `0.0.0.0`（TTL 10），路由器一侧也有 DNS 过滤 |

偏好设置里与许可相关的键已略去。

## 10. 推断、未知与局限

### 10.1 仍属推断、未逐行验证的

- `NetworkServiceType = 0` 表示系统扩展模式。
- `ANServiceConfig` 里几个按字段名解释的项（`userId` / `groupId`、三个可执行文件路径，12.6）。
- `Logging` / `SendCrashes` 两类协议的用途；`ANAppNameXpcListener` 的匿名监听用于"按本地地址查询进程名"。
- `httpDowngradeApps` 开关在 2.20.3 里"空转"（标志位写进了会话参数，却没找到读它的代码；12.1）。
- 扩展需要主应用推送目录的原因是"扩展的沙箱容器读不到主应用容器里的过滤器与核心数据"（16.2）。
- `adguard_service` 是"Safari 扩展的状态服务"（依据是源文件名 `SharedResources.swift` 和一批状态管理字符串）。
- `94.140.14.247` / `2a10:50c0::bd:ff` 的用途；gQUIC 被拒的目的；`AGFilterAction` 取值 2 的含义；AntiDPI 各项默认是否开启。
- 根证书 / 私钥损坏时"断网而非放行"（按代码逻辑推出，没有实际触发）。
- Fake-IP 与 FlClash 同用 `198.18.0.0/15`：若把 AdGuard 切到 TUN 模式，两者的 Fake-DNS 地址池可能冲突。

### 10.2 仍未知的

- 用户实际启用了哪些过滤器、HTTPS 过滤例外（都在 TCC 保护的 Group Container 里）。
- 主应用实际给 dnsproxy 设了哪些值：库内默认值已查到（13.6），主应用的 `sub_1001E39CC` 调了哪些 setter 也知道（12.3），但每个 setter 的实参来自偏好设置，没有逐个追。
- 过滤引擎内部：URL 匹配的数据结构、脚本规则的 QuickJS 执行细节、Safe browsing 本地库的查询方式。
- 叶子证书的签发细节、上游证书校验与 CRLite 查询的先后顺序（`AGCertificateVerifierAsync`、`ag_crlitedb_*` 未逐行读）。
- `httpDowngradeApps` 标志位的消费者：会话参数 +402 被写入，却没有按该偏移读取它的代码——是这个版本已废弃，还是经别的方式读取，没有定论。
- FLM 的 protobuf 接口 schema（`flm_*_protobuf`）与索引文件签名的验证算法。
- 主应用解密的 `.enckey` 是容器里的副本，还是 `/Library/…/AdguardCore/` 里 root 写的那份（读取 URL 由一个异步访问器给出，没有追到底）。
- Local API 里 `AGFilteringUtils::getHash` 用的具体哈希算法，以及 15 个命令各自的请求参数（只读了分发与鉴权部分）。
- 扩展进程的出站连接为什么都连向 `127.0.0.1:7890`（FlClash 的系统代理端口）。观察上符合"被接管的浏览器 flow 被扩展重新连到原始目标，而这些新连接又被 FlClash 接管"，但没有逐行确认。
- 路由器 `192.168.31.1` 对 `doubleclick.net` 返回 `0.0.0.0`（TTL 10）：是路由器一侧的 DNS 过滤，具体由什么实现没有查。

### 10.3 对第一轮的更正

| 第一轮的说法 | 更正后 | 依据 |
|---|---|---|
| 默认接管全部 TCP，是"全量 TCP 代理" | NE 规则把全部 TCP 交给扩展，但扩展只对"要过滤的应用"名单内的进程做内容过滤，其它进程原样放行（返回 1）；只有 DNS 对所有进程生效 | 4.5、12.2 |
| `processes.json` 是"默认排除的应用" | 它是"要过滤的应用"名单（58 个，其中 2 个停用） | `-[AANFilteringConfiguration setFilterApps:]`、偏好设置 |
| 判定入口是 `handleNewFlow:`，代码在扩展可执行文件里 | 真实选择子是 `handleNewAppProxyFlow:initialRemoteEndpoint:proto:`，TCP / UDP 共用，位于 `AdguardCore`；扩展可执行文件只有 `AppProxyProvider` | 2.3、4.5 |
| "应用在排除列表里 → 返回 1" | 反了：不在"要过滤的应用"名单里才返回 1 | 4.5 |
| 透明模式把远端端点置为 nil | 透明模式不改写远端端点；重定向模式把它改写为 `127.0.0.1:端口` | `applyDnsProxyOptions:` |
| `AGAntiDpiProcessingUnit` / `AGPFProcessingUnit` / `AGDohProcessingUnit` 的行为是推断 | 已核实；DoH 请求是被本地代答而不是转发 | 5.3、第 11 章 |
| lwIP 用来把 QUIC 流转成类 TCP 流 | lwIP 只用于 TUN 模式的 `ANTcpIpStack`；QUIC 由 ngtcp2 双向终结 | 5.3、11.4 |
| `ProtocolFilters/SSL` 下有 `CertVerify` | 没有这个符号；实际是 `ProtocolFilters::ProxyFilter` 与 `ProtocolFilters::SSLFilter` | 符号表 |
| `adguard-nm`、`adguard_service` 是旧版 helper 的兼容构建 | `adguard-nm` 是浏览器原生消息宿主；`adguard_service` 是 Safari 扩展的 filtering-service | 16.3 |
| `MainProxyConfig` 经 `SystemExtensionSync` 协议下发 | 不是。配置经 bootstrap RPC（`serviceWithConfig:callbacks:completionHandler:`）由主应用送入扩展；`SystemExtensionSync` 是另一件事：扩展让主应用把 DNS 过滤器、核心数据目录推进扩展容器 | 12.6、16.2 |
| （第二轮初稿）`SystemExtensionSync` 是"扩展把目录推回主应用" | 方向写反了。扩展是调用方：它建监听、把端点交给主应用，主应用才是发送方；反方向只有"核心数据目录接收"的三个控制方法 | 16.2 |
| `SystemExtensionSync:2025/01/22` | `SystemExtensionSync:2025/04/02` | 二进制字符串 |
| `.enckey` 的解密密钥位置与读取方未知 | 已查明：`MD5(口令‖salt)` 作 AES-128 密钥与 IV，主应用解密后下发明文 | 14.2 |
| ECH 相关代码的目的未明 | 客户端侧剥掉 `ech` 参数，代理侧自行取 ECHConfigList 连上游 | 5.6、14.4 |
| event loop 分配策略未确认 | 轮询；另有按 hint 的 LRU 缓存 | 5.2 |
| 特性开关默认值未知；本机 DNS 模式未知 | 未设置即 false；本机为重定向模式 | 7.1 |
| `tls://1.1.1.1` / `tls://8.8.8.8` 是回退上游【推断】；`adguard-pac` / `adguard-tcpkill` 的用途【推断】 | 已证实，用法与参数见 5.7、6.2 | 字符串与反编译 |

### 10.4 局限

- 只做了静态分析和黑盒探测，没有动态调试，所以"代码里存在某条路径"和"本机实际走了这条路径"是两回事——文中凡涉及后者都已注明实测或推断。
- 第二轮原计划用多个分析子任务并行深挖，其中六个被账户的用量上限中途打断，它们已读到的中间结果没有保存下来。之后由主会话逐块补读：处理链、NE 代理层、配置下发通道、Local API、DNS 默认取值、helper 的 XPC 部分已经补到逐行阅读的深度；过滤引擎内部（URL 匹配、脚本规则执行）和特权组件里的 Swift 异步代码（例如卸载流程）仍只到"函数名与字符串"的深度。
- 反编译产物里的字符串字面量偶有渲染失真（13.4 里一个运营商域名就被多拼了一段）。本轮新写进正文的域名、命令名和签名要求都是直接从二进制数据区读出来的；更早章节里引自伪代码的日志文案没有逐条回查。
- `_injectionDomainIps` 的来源在第二轮查明（`AGProxyServer::periodicResolve` 定期解析注入域名，见 15.4），第一轮把它列为未知，此处一并说明。

## 第二部分：第二轮深挖

> **方法**：对包内 16 个二进制做全量反编译（IDA Pro 9.5 idalib，约 16.9 万个函数、585 万行伪代码），建立"地址 / 大小 / 行号 / 函数名"索引后按函数名、字符串和交叉引用检索；再用 `netstat -anv`、helper 共享日志和黑盒探测核对运行期状态。下面给出的地址，除写明"app / helper / dnsproxy"外，都是 `AdguardCore` 的镜像内偏移。第 11 章的函数地址来自逐函数阅读反编译产物，其中"两趟洋葱"模型、DoH 单元、gQUIC 判定三处另行单独复核过。

## 11. 处理链深度剖析

### 11.1 链的运行模型

每个被接管的会话新建一条 `AGProcessingChain`（`AGProxySession::AGProxySession`，`0x63bd4`；链对象挂在 session+1048，session+1056 存 `AGAntiDpiConfig`）。链由工厂按固定顺序生成：TCP 链用 `AGHttp12ProcessingUnitFactory::produce`（`0x66bb0`），UDP 链用 `AGHttp3ProcessingUnitFactory::produce`（`0x66cec`），组装函数是 `makeUnitChain`（`0x75f8c`）和 `makeChainParameters`（`0x642f4`）。

消息在单元之间以 `AGProcessingMessage` 传递：`+0` code（0 = CONTINUE，1 = BLOCK）、`+8` 数据缓冲、`+32` 目标 socket id（-1 表示未指定）、`+40` 对端地址。单元的输出是 `AGProcessingResult`：`+0` status、`+8` 处理后的消息列表。

`AGProcessingChain::process`（`0x76f00`）分两趟：

- **正向趟**（`runChainForward`，`0x775e0`）：单元 0 → N-1，依次调用各单元的 `processForwardOutgoing` / `processForwardIncoming`。
- **反向趟**（`runChainBackward`，`0x785bc`）：单元 N-1 → 0，依次调用 `processBackwardOutgoing` / `processBackwardIncoming`。

```mermaid
flowchart LR
    C(["客户端发出的数据"]) --> FWD
    subgraph FWD["正向趟：按 ① → ⑥ 顺序"]
        direction TB
        F1["① AntiDPI"] --> F2["② TCP DNS"] --> F3["③ ProtocolFilters"] --> F4["④ HTTP"] --> F5["⑤ DoH"] --> F6["⑥ HTTP 过滤"]
    end
    FWD --> S(["发往服务器"])
    S --> BWD
    subgraph BWD["反向趟：按 ⑥ → ① 逆序"]
        direction TB
        B6["⑥ HTTP 过滤"] --> B5["⑤ DoH"] --> B4["④ HTTP"] --> B3["③ ProtocolFilters"] --> B2["② TCP DNS"] --> B1["① AntiDPI"]
    end
    BWD --> C2(["写回客户端"])
```

每个单元返回四种状态之一，`runSingleUnit`（`0x79584`）用表 `PROCESSING_ACTIONS[8 * status + 4 * direction]` 决定下一步：

| 状态 | 值 | 含义 |
|---|---|---|
| PROCESSED | 0 | 已处理，消息继续交给下一个单元 |
| DONE | 1 | 本单元到此为止（此后不再参与），消息继续往后走 |
| ASYNC | 2 | 要等异步结果（证书校验、DNS 解析等）；后续消息暂存，结果回来后 `onResultReady`（`0x762c8`）→ `process(AGProcessingResult)`（`0x7711c`）续跑 |
| SHUTDOWN | 3 | 整条链停止，连接关闭 |

链在会话所属的 event loop 上同步运行。"方向"有两个维度：数据流向（outgoing = 客户端 → 服务器）和趟次（forward / backward）。同一个单元可以决定在哪一趟、处理哪种流向的数据——例如 AntiDPI 是在**反向趟**里处理 outgoing 数据的（入口 `processBackwardOutgoing`），也就是所有单元都先看过一遍之后才做切分。

### 11.2 TCP 链的六个单元

| 单元 | 入口与关键函数 | 行为 |
|---|---|---|
| `AGAntiDpiProcessingUnit` | `processBackwardOutgoing` `0xa71a0`、`isDone` `0xa7af0`、`mangle_http_request` `0xb2f38`、`injectBigRandomCookie` `0xa7c70`、`flushDelayedMessages` `0xa8090`、`find_sni_offset` `0xa8a98`、`compute_split_offset` `0xa8bb4`、`split_tls_record` `0xa8d98`、`fragment_tls_record` `0xa9098` | 见下文"AntiDPI 细节" |
| `AGTcpDnsFilteringUnit` | `processMessage` `0xa933c`、`handleEvent` `0xa98f0` | 远端端口 53 且开关打开时，按 2 字节长度前缀把 TCP 流拆成一条条 DNS 报文，以事件形式交给内嵌 dnsproxy；应答经回调 `adg_proxy_handle_dns_message`（`0xb558`）回来后写回连接 |
| `AGPFProcessingUnit` | `processForwardOutgoing` `0x95e24` → `prepareForDataProcess` `0x95bf0` → `preparePF` `0x95ce8` → `AGPFAccessor::newTCPConnection` `0x74d98` / `updateConnectionFilters` `0x74efc`；客户端数据 `processDataFromClient` `0x98724` → `feedMessageToPf` `0x9681c` → `indicateDataFromClient` `0x74ad8`；回调 `pfHandler` `0x98f94`（`dataAvailable` `0x74fe4`、`dataPartAvailable` `0x7518c`）→ `pushProcessedMessage` `0x958a4` | 把字节流喂给 NetFilter SDK 的 ProtocolFilters，由它做协议识别、TLS 中间人、证书校验和 HTTP 解析，再把结果吐回处理链。五种模式：空闲、处理中、直通、`SSL_BYPASS`、`SSL_BYPASS_NO_FILTER`（`setOperatingMode` `0x95a9c`）。域名是否做 HTTPS 过滤由 `onSslCheckDomain`（`0x76980`）→ `AGPFAccessor::checkDomain`（`0x750e4`）→ `AGSslDomainFilter::checkDomain`（`0x156df8`）决定 |
| `AGHttpProcessingUnit` | `detectProtocol` `0x7e07c`（`maybe_http` `0xe10e0`、`maybe_http2` `0xe1228`）、`setOperatingMode` `0x7e1cc`；HTTP/1 回调 `0xb41c8`–`0xb55dc`（nodejs http_parser）→ `processRequest` `0x83850` / `processResponse` `0x84f40`；HTTP/2 会话 `0xb667c`–`0xba984`（nghttp2）；`switchToConnect` `0x87ff0`、`asyncConnect` `0x87894`、`sendErrorResponse` `0x81c28` | 首包判定协议后进入五种模式之一：空闲、ICY 直通、HTTP/1 代理、HTTP/1 等待 Upgrade、HTTP/2。CONNECT 或 Upgrade（含 WebSocket，`AGHttpUtils::isWebsocket` `0xc7028`）后转为直通。代理模式下自己向上游发起连接，失败时合成错误响应 |
| `AGDohProcessingUnit` | `processForwardOutgoing` `0xa291c`、`processRequest` `0xa3320`、`processRequestBody` `0xa3b14`、`sendRequest` `0xa48ac`、`handleEvent` `0xa4a10`、`onMessage` `0xa4c04` | 见下文"DoH 细节" |
| `AGHttpFilteringUnit` | `isAbleToProcess` `0x8dd90`、`processForwardOutgoing` `0x8d24c` → `processRequest` `0x8e26c` → `prepareFilteringContext` `0x90718`；响应体 `processHttpResponseBody` `0x12f28c` → 解压（`_http_decompressor_create` `0xcf2a8`）→ `processDecodedResponseBody` `0x92c10` → 重新压缩（`AGHttpCompressor::create_compressor` `0xca3b4`） | 11.5 的过滤链 |

**AntiDPI 细节**。配置结构 `AGAntiDpiConfig` 的字段依次是 `enabled`、`clientHelloSplitStrategy`、`clientHelloSplitFragmentSize`、`httpSplitFragmentSize`、`splitDelayMs`、`httpSpaceJuggling`、`increaseFirstPacketSize`。TLS 路径：`find_sni_offset` 在 ClientHello 里定位 SNI 扩展，`compute_split_offset` 按 `clientHelloSplitStrategy` 选切点——2 = SNI 扩展头之前 9 字节，3 = SNI 结束处，4 = SNI 正中间，5 = SNI 内随机位置（MT19937），其它取传入的兜底偏移；`fragment_tls_record` 在切点处**新插一个 5 字节的 TLS 记录头**（类型、版本照抄，长度 = 后半段字节数），并把原记录的长度改成前半段的长度，于是一条 TLS 记录变成了两条同类型的记录；后半段由 `flushDelayedMessages` 延迟 `splitDelayMs` 毫秒再发。HTTP 路径：`mangle_http_request`（请求里塞空格）和 `injectBigRandomCookie`（15 组、每组 333 个随机字符的 Cookie）。命中隐身模式里标记为"AntiDPI 例外"的规则时，`AGHttpFilteringUnit::processAntiDpiException`（`0x90a7c`）会关掉本会话的 AntiDPI（`getAntiDpiStealthExclusion` `0x7be28`）。

**DoH 细节**。触发条件：开关打开（chainParams+405），且请求是 POST + `Content-Type: application/dns-message`，或 GET 带 `dns=` 参数（base64url，长度 ≥ 12）。`processRequestBody` 把请求体收齐后，`sendRequest` 交给本地 DNS 引擎解析，`handleEvent` / `onMessage` 收到结果。然后扩展**自己合成响应**：200 + `application/dns-message`（内含过滤后的 DNS 报文），或 503。原始请求不会再发往 DoH 服务器。

### 11.3 UDP 链的四个单元

| 单元 | 关键函数 | 行为 |
|---|---|---|
| `AGUdpDnsFilteringUnit` | `processMessage` `0xaa090`、`handleEvent` `0xaa468` | 远端端口 53 且开关打开时，每个数据报当作一条 DNS 报文，处理方式同 TCP DNS 单元 |
| `AGUdpProcessingUnit` | 入口 `0x99ff0` | 取首个 outgoing 消息，`ag_protocol_detect` 判定协议。IQUIC（协议号 7）→ 本单元 DONE，交给 QUIC 单元；GQUIC（协议号 3）→ 动作强制为 BLOCK；其它发往远端 443 的 UDP 也按 IQUIC 处理。动作为 BLOCK 时整条链返回 SHUTDOWN |
| `AGQuicProcessingUnit` | `processForwardOutgoing` `0x9a978` → `processForwardOutgoingDetect` `0x9b0b4`（`ag_protocol_is_quic` `0xe0aec` = `ngtcp2_pkt_decode_hd_long` 成功）→ `processInitial` `0x9be84` → `startMitm` `0x9cff0` | 见 11.4 |
| `AGHttpFilteringUnit` | 同 TCP | HTTP/3 的请求、响应以消息形式进入同一个过滤链 |

`ag_protocol_*` 这一族判定函数：`detect` `0xe07ec`、`detect_remote` `0xe0b74`、`is_google_quic` `0xe0a8c`、`is_quic` `0xe0aec`、`is_tls` `0xe0984`、`is_ssl` `0xe09cc`、`is_stun` `0xe0a0c`、`is_turn` `0xe0a4c`、`is_tls_hello_request` `0xe0c18`、`is_ssl_hello_request` `0xe0c60`、`is_valid_http_method` `0xe0ca0`、`maybe_http` `0xe10e0`、`maybe_http2` `0xe1228`、`is_html` `0xe1278`、`is_xhtml` `0xe17c0`、`skip_boms_and_spaces` `0xe1bc4`。

### 11.4 QUIC 中间人

```mermaid
sequenceDiagram
    autonumber
    participant C as 客户端
    participant L as 扩展：本地服务端一侧<br/>ngtcp2 + nghttp3
    participant R as 扩展：上游客户端一侧<br/>ngtcp2 + nghttp3
    participant O as 真实服务器

    C->>L: Initial（含加密的 SNI）
    L-->>C: Retry（迫使客户端换连接 ID 重发）
    C->>L: Initial（重发）
    R->>O: Initial
    O-->>R: ServerHello + 证书链
    R->>R: startAsyncVerification 校验上游证书
    Note over R: 期间处理链处于 ASYNC
    R->>R: onRemoteCertificateVerified
    L->>L: getSignedCert 用根 CA 为该域名签发本地证书
    L-->>C: ServerHello + 本地签发的证书
    C->>L: HTTP/3 请求
    L->>L: 进入 AGHttpFilteringUnit 过滤
    L->>R: 转发
    R->>O: HTTP/3 请求
    O-->>R: HTTP/3 响应
    R-->>L: 响应
    L-->>C: 过滤后的响应
```

对应函数：`startMitm`（`0x9cff0`）先向客户端发 Retry，再建立本地服务端一侧和上游客户端一侧两条 ngtcp2 连接（`startLocalHandshake` `0x9d3c4`），两侧各挂一个 `AGHttpSession`（nghttp3，`0xbc078`–`0xc1afc`）。上游证书到来后走 `onRemoteCertificate`（`0x9d318`）→ `onVerifyRemoteCertificate`（`0x9fc80`）→ `startAsyncVerification`（`0xa0088`，ASYNC）→ `resumeHandshake`（`0xa03d0`）；通过后 `onRemoteCertificateVerified`（`0x9fcf0`）调 `ProtocolFilters::SSLDataProvider::getSignedCert`（`0x1a57e8`）签发本地证书，与 TCP 路径共用同一套证书逻辑。验证失败则 `sendStatelessResetToClient`（`0x9cb00`）。

gQUIC 的判定 `ag_protocol_is_google_quic`（`0xe0a8c`）是：长度 ≥ 13，`(b0 | 4) == 0x0D`（首字节 0x09 或 0x0D），`b[9] == 'Q'`，`b[10] == '0'`，`b[11]` 在 `'2'`–`'9'`，`b[12]` 在 `'0'`–`'9'`——即版本号形如 `Q0[2-9][0-9]`。拒绝点有三处：UDP 单元（强制 BLOCK）、系统扩展入口 `newUDPAppProxyFlow` 的回调（`0x3f2c8`）、TUN 模式的 `udp_cm_create_descriptor`（`0x1209f4`）。它与配置里的 filterAction 无关，一律拒绝。

### 11.5 过滤链：十个流过滤器

固定顺序（`AGProxyFilter::StreamFilters::init`，`0x12c048`）：

| # | 过滤器 | 作用 |
|---|---|---|
| 0 | `AGHarWriter` | 把请求/响应写进 `<配置目录>/adguard.har`（`init` `0x16a854` 打开文件，旧文件改名为 `adguard-<时间>.har`） |
| 1 | `AGFilterSafebrowsing` | 钓鱼/恶意站点检查（15.5） |
| 2 | `AGFilterUrl` | URL / 域名规则匹配 |
| 3 | `AGFilterStealthmode` | 隐身模式选项 |
| 4 | `AGFilterContent` | 内容类规则（脚本规则、CSS 注入、`$replace` 等） |
| 5 | `AGFilterHtml` | HTML 过滤与元素隐藏（`html_parser.cpp`） |
| 6 | `AGFilterParentalControl` | 家长控制 |
| 7 | `AGFilterHeaders` | 改写 / 删除 HTTP 头 |
| 8 | `AGFilterNetwork` | 网络规则 |
| 9 | `AGFilterBrowserApi` | 供浏览器助手查询与切换过滤状态 |

调用链：`StreamFilters::processHttpRequest`（`0x12e540`）→ `runStreamFilterChain`（`0x12e610`）→ `streamFilterAction`（`0x130458`，按 ProcessingState 2 / 65 / 129 / 193 分别调过滤器 vtable 的 +56 / +64 / +72 / +80）→ `processChainResult`（`0x12e120`）→ Continue（`0x12d748`）/ Block（`0x12dae4`）/ Pass（`0x12d900`）/ WaitAsync（`0x12d4a4`）/ WaitFullBody（`0x12df48`）/ Done（`0x12dd54`）；之后 `runPostprocessingFilters`（`0x130670`）或 `runStreamBypass`（`0x130828`）。

### 11.6 事件循环与 socket

- `AGEventLoop`：一个线程 + 一个 libevent base，`run`（`0xd3574`）就是 `event_base_loop(base, 4)`；`submit` `0xd3a10`、`submitCancelable` `0xd3a30`、`scheduleCancelable` `0xd3c64`、`current` `0xd424c`。
- `AGEventLoopGroup`：`AGMacProxyServer::init`（`0x7f0c`）按配置数量创建；`nextEventLoop`（`0xd4894`）= `loops[atomic_fetch_add(&n, 1) % count]`。
- `AGVSocket` 是抽象层（`getPeerAddress` `0xd10c8`、`setPeerAddressOverride` `0xd1228`、`setHandler` `0xd0f50`）；两个实现：`AGNEVSocket` 包装系统扩展的 flow（`write` `0x2a7c4`、`wantRead` `0x2a92c`、`getPeerEndpoint` `0x2c360`、`submitToProxyLoop` `0x2bc1c`），`AGFDVSocket` 包装普通 fd（工厂 `AGFDVSocketFactory`：`connect` `0xd79f8` / `0xd82bc`、`resolveViaDnsProxy` `0xda030`、`redirectToLocalServer` `0xd72e0`、`wrapFd` `0xd99ec`）。
- 另有两个工具类〔依据地址区间与命名判断，未逐行读〕：`AGAsyncDns`（`0xe80ec`–`0xe89e0`，经 dnsproxy 异步解析）和 `AGIpReachabilityTester`（`0xe2e98`–`0xe3ef0`，带缓存的可达性探测）。

### 11.7 对外 C 接口

`AdguardCore` 导出给宿主用的只有这几个：`adg_proxy_create(AGProxyServerConfig*, AGProxyCallbacks*)`、`adg_proxy_start`、`adg_proxy_close`、`adg_proxy_properties`、`adg_proxy_error_string`、`adg_proxy_get_callbacks`、`adg_proxy_reconfig_filtering`、`adg_proxy_prepare_for_reconfig`。

库内部还有一组 `adg_proxy_*`，能看出扩展与引擎之间的全部交互点：`get_event_loop_group` `0xb318`、`on_new_connection_with_vsocket(s)` `0xb320` / `0xb360`、`notify_of_network_filtering_event` `0xb3b8`、`set_process_id_callback` `0xb3c0`、`set_transparent` / `is_transparent` `0xb400` / `0xb430`、`set_filtered_paths` `0xb464`、`get_listen_port` `0xb514`、`check_with_network_filter` `0xb51c`、`get_oproxy_settings` `0xb550`、`handle_dns_message` `0xb558`、`get_proxy_filter` `0xb5f8`。其中 `set_process_id_callback` 按**本地地址**查 PID——系统扩展模式下进程信息来自 flow 元数据，这个回调是为 TUN / 手动代理模式准备的。

### 11.8 事件与日志

会话的 `raiseRequestProcessedEvent`（`0x65c0c`）把事件交给 sink，`AGProxyServer` 再分发到 `onBeforeRequest`（`0x6855c`）、`onRequestProcessed`（`0x6860c`）、`onHtmlElementRemoved`（`0x686bc`）、`onCookieModified`（`0x6876c`）、`onCertificate`（`0x6881c`）、`onTlsInfo`（`0x68984`）、`onSessionClosed`（`0x68ae4`）、`onDnsMessage`（`0x68b94`），经回调表（server+1288 起）到达 ObjC 事件类，最后通过 `Logging` 协议送给主应用。

`-[ANRequestProcessedEvent initWithReqInfo:]`（`0x11988`）携带的字段：sessionId、requestId、appName、processId、remoteAddress / remotePort、protocol、requestStatus、modifiedContent / MetaReason、requestBlocked / FailedReason、filterAction、appliedRules、thirdParty、resourceType、safebrowsingHit、startTime、elapsed、bytesSent / bytesReceived、请求头、响应头、appliedStealthmodeOptions、executedParentalControlActions、outboundProxyUsed。

## 12. 配置流：设置怎样变成扩展的行为

### 12.1 `MainProxyConfig` 的组装

主应用在 `static MainProxyConfig.createConfig(dnsConfig:)`（app `0x1001e7eec`）里把用户设置翻译成扩展能用的配置对象。逐项列出来（"高级键"一列是按键名对应上的，映射关系没有逐个跟踪）：

| 配置项 | 取值 |
|---|---|
| `setNumThreads:` | `activeProcessorCount`——event loop 的数量 |
| `setListenPort:` | 0，由系统分配端口 |
| `setLocalApiServerPort:` | 0，由系统分配端口 |
| `setManualProxyPort:` | 某个布尔设置为真时取对应的整数设置，否则 0（0 = 不开手动代理监听） |
| `setOutboundProxy:` + TCP keepalive | 用户的出站代理设置；keepalive 的空闲 / 超时时间（高级键 `network.tcp.keepalive.*`） |
| `setFilteredPaths:` | `filteringConfiguration.processPaths`（12.2） |
| `setProcessNames:` | `filteringConfiguration.processNames` |
| `setFilteredApps:` | `filteringConfiguration.processesBundleIds` |
| `setForciblyFilteredIpAddressesWithPorts:` | 强制过滤的 IP:端口 列表 |
| `setFilterLocalNetworks:` / `setFilterLoopbackConnections:` | 是否过滤局域网 / 回环（高级键 `network.filtering.localnetwork` / `.localhost`） |
| `setNetExtRouteExclusions:` / `setNetExtDomainExclusions:` / `setNetExtPortExclusions:` | NE 的路由 / 域名 / 端口排除（高级键 `network.extension.route.exclude` / `exclude.domains` / `exclude.ports`） |
| `setNetExtMontereyForceSplitTunnel:` | 高级键 `network.extension.monterey.force.split.tunnel` |
| `setHttpDowngradeApps:` | 高级键 `network.extension.http.downgrade.bundleids`，按逗号拆成数组，默认不设置。到扩展后按进程名匹配（`AGProxyServer::checkAppHttpDowngrade`，`0x6d4a4`；列表里有空字符串则全部命中），结果写进会话参数 +402。但没找到读这个标志的代码（相邻的 +400 / +401 / +407 / +409 都在 `preparePF` 里被读），这个开关在本版本里等于空转（10.2） |
| `setLocalDnsProxyPort:` | `DnsConfig.listeningPort ?? 0` |
| `setLocalDnsProxyExclusions:` | 仅当上面端口非 0 且 `DnsConfig.networkExtensionMode == 1` 时设置：高级键 `network.extension.dns.redirect.exclude.bundleids` 按逗号拆分 + 一个内置数组 |
| `setFilterDnsTransparently:` | `DnsConfig.filterDnsTransparently`（12.3） |
| `setFilterEvCertificates:` | `!ignoreEvSslCertificates` |
| `setAlwaysFilterEvDomainList:`、`setMode: 0`、`setWhitelist:`、`setBlacklist:` | HTTPS 过滤的域名例外与模式 |
| `setCertificatesCache:`、`setRootCertificate:`、`setRootCertificateKey:` | 证书缓存目录、根证书、**解密后的私钥**（14.2） |
| `setEnableTLS13:`、`setOcspCheckEnabled:`、`setEnforceCertificateTransparency:` | TLS 1.3、OCSP、CT（高级键 `network.https.ocsp.check` / `enforce.certificate.transparency`） |
| `setFilterSecureDns:`（同时 `setLocalDnsProxyTcpPort:`） | 是否接管 DoH，以及本地 DNS 的 TCP 端口 |
| `setEchClient:` | ECH 客户端配置（`network.https.ech.enabled`） |
| `setHttp3FilteringEnabled:` | HTTP/3 过滤（`network.https.filter.http3.enabled`） |

### 12.2 名单类配置：谁会被过滤

**"要过滤的应用"名单**。`-[AANFilteringConfiguration setFilterApps:]`（app `0x100040980`）在开关打开时填充四样东西：`processPaths = +[ADDefaultsUtils processPathsToFilter]`、`processNames = processNamesToFilter`、`processesBundleIds = localizedAppNamesByBundleId 的所有键`、`filteringHosts = appFilteringHosts`；开关关闭时全部为空。

- `+[ADDefaultsUtils listOfApplicationsToFilter]` = `SecureDefaults` 里 `FilteringProcessesV2` 数组中 `enabled == YES` 的项。每项的键：`bundleId`、`enabled`、`filteringBundleIds`、`filteringHosts`、`filteringProcessNames`。
- `processPathsToFilter` = 其中 `bundleId` 是本地可执行文件路径的项（`+[FilteredAppHelper isLocalUnixExecutable:]` 为真）的 `filteringPaths` 并集。
- 本机偏好设置里只有旧键 `FilteringProcessesV2Old`（58 项，56 项启用；停用的是 `net.librewolf.librewolf`、`org.torproject.torbrowser`），新的 `FilteringProcessesV2` 不存在〔推断：主应用启动时迁移，新值写在别处或尚未写回；实际生效的名单内容未能读到〕。

**扩展侧的两道匹配**。配置到达扩展后分成 `_filteredPaths`（路径模式，`AGMacUtils::executablePathMatchesAnyOfPatterns` 做 glob 匹配）和 `_netExtFilteredApps`（应用名集合，`containsObject:`）。4.5 的判定逻辑就是这两道匹配加上 DNS 特例。

**几个相关的名单**：

| 名单 | 来源 | 作用 |
|---|---|---|
| `_netExtDnsProxyExclusions` | `NetworkExtensionDnsRedirectionExcludeApps` + 高级键 `network.extension.dns.redirect.exclude.bundleids` + 内置数组 | 不做 DNS 接管的应用 |
| 域名排除 | `NetworkExtensionExcludeDomains`（默认 `apple.com, icloud.com`） | NE 规则层面放行 |
| 端口排除 | `NetworkExtensionPortExclusions` + 高级键 `network.extension.exclude.ports` | TCP 不接管的端口 |
| 路由排除 | `NetworkExtensionRouteExclude` + 高级键 `network.extension.route.exclude` | 不接管的网段 |

### 12.3 DNS 配置的组装

`sub_1001E39CC`（app）组装 `AGDnsProxyConfig`，调用的 setter 全集：`setBlockedResponseTtlSecs:`、`setDnsCacheSize:`、`setOptimisticCache:`、`setEnableDNSSECOK:`、`setEnableRetransmissionHandling:`、`setEnableRouteResolver:`、`setBlockEch:`、`setEnableParallelUpstreamQueries:`、`setEnableFallbackOnUpstreamsFailure:`、`setEnableServfailOnUpstreamsFailure:`、`setEnableHttp3:`、`setHelperPath:`、`setUpstreamTimeoutMs:`、`setEnablePostQuantumCryptography:`、`setBlockH3Alpn: !enableHttp3`、`setIpv6Available:`、`setBlockIpv6:`、`setAdblockRulesBlockingMode:`、`setHostsRulesBlockingMode:`、`setCustomBlockingIpv4:` / `setCustomBlockingIpv6:`、`setFilters:`、`setListeners:`、`setOutboundProxy:`、`setFallbackDomains:`、`setDetectSearchDomains:`、`setUpstreams:`、`setFallbacks:`。

`filterDnsTransparently` 的取值条件：上游列表为空 **且** 有回退地址 **且** 当前提供商是 "System default" **且** 高级键 `network.extension.filter.system.dns.transparently.enabled` 为真；四个条件缺一个就是 false。

端口：`DnsConfig.networkExtensionMode == 1` 时需要本地监听端口，`sub_1001E242C` 调 `+[ACNUtils getFreeListeningPortFrom:poolCount:]`（app `0x1006300f8`）——`socket(AF_INET, SOCK_STREAM)`，从起始端口开始 `bind(0.0.0.0:port)`，`EADDRINUSE` 就加一试下一个，成功后 `getsockname` 取实际端口并 `close`。所以 63229 这样的端口每次启动都可能不同。

### 12.4 高级设置键清单

主应用的"高级设置"（`AdvancedSettingsObject`，改动时发 `AUIAdvancedSettingsChangedNotification`）实际是一批低层开关，经 `SecureDefaults`（NSUserDefaults 封装）读取，未设置即 false：

| 组 | 键 |
|---|---|
| NE | `network.extension.exclude.domains`、`exclude.ports`、`route.exclude`、`http.downgrade.bundleids`、`monterey.force.split.tunnel`、`dns.redirect.exclude.bundleids`、`filter.system.dns.transparently.enabled` |
| DNS | `network.dns.filter.secure.request`、`network.dns.filter.secure.request.transparently.enabled`；`dns.proxy.adblockrules.blocking.mode`、`block.encrypted.client.hello.response.parameters`、`bootstrap.ips`、`detect.search.domains`、`fallback.domains`、`fallback.ips`、`fallback.on.upstreams.failure.enabled`、`hostrules.blocking.mode`、`http3.enabled`、`parallel.upstream.queries.enabled`、`postquantum.cryptography.enabled`、`private.relay.sequoia.workaround.enabled`、`servfail.on.upstreams.failure.enabled` |
| HTTPS | `network.https.ocsp.check`、`ech.enabled`、`enforce.certificate.transparency`、`filter.http3.enabled` |
| TCP | `network.tcp.keepalive.enabled`、`interval.seconds`、`timeout.seconds` |
| 过滤范围 | `network.filtering.localhost`、`localnetwork`；`network.http.compress.body` |
| AntiDPI | `stealth.antidpi.clienthello.split.fragment.size`、`http.space.juggling`、`http.split.fragment.size`、`increase.first.packet.size.enabled`、`split.delay.millisecond` |

另有一个 `Adguard/FirewallMonitor.swift`：主应用定期跑 `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`，监视系统防火墙状态。

### 12.5 运行中改配置

`-[ANNEProxyServer reconfig:]`（`0x43e6c`）的顺序：`+[ANNEUdpFlow closeAllFlows]`（先关掉所有 UDP flow，让 QUIC 连接重建）→ 更新路由 / 端口 / 域名排除 → `applyDnsProxyOptions:` → `-[ANProxyServerBase reconfigWithPrepareBlock:prepareBlock:]`（`0x1e9b0`）→ 成功则 `[_dnsChange start]`。后者读取 `manualProxyPort`、`processNames`、`filterLocalNetworks`、`filterLoopbackConnections`、`netExtForceUDP`、`netExtMontereyForceSplitTunnel`、`forciblyFilteredIpAddressesWithPorts`，走 `adg_proxy_prepare_for_reconfig` → 新建配置 → `adg_proxy_reconfig_filtering`，可能出现的错误信息："Failed to reconfig: the server is not started"、"Failed to prepare for reconfig"、"Reconfig: failed to start a new proxy server"、"Can't apply kext rules or config"、"Reconfig: failed to initialize a new proxy server"（错误域 `ANProxyServerErrorDomain`）。只改过滤规则时走轻量的 `reconfigFiltering:`（`0x43d68`）。

### 12.6 配置怎样送进扩展：bootstrap RPC

第一轮把这条通道写成了"`MainProxyConfig` 经 `SystemExtensionSync` 下发"，是错的。实际流程如下，全部来自逐行阅读（地址为 `AdguardCore` 偏移）：

1. **主应用先建好一个匿名监听**。`-[ANServiceManager startServiceWithOptions:callbacks:completionHandler:]` 的异步块（`0x3525c`）连接 XPCGate，调用 `+[NSXPCListener anonymousListener]` 建一个匿名监听并 `resume`；接着 `[NSUUID UUIDString]` **现生成一个协议 ID**，日志 `"Bootstrap protoID: %@"`，用 `setEndpoint:protoID:` 把端点登记到 Gate 上，然后才调 `startNetworkExtensionWithOptions:error:` 去启动扩展。所以 4.4 表里那两个 UUID 不是常量，而是每次启动各不相同的随机值（日志里 20:40:26、20:40:32 各出现一次，就是启动了两次）；这个 ID 经 NE 选项交给扩展，别人不知道它就取不到端点。
2. **配置对象的组装**（app `0x1001da228`，由 `createConfig(dnsConfig:)` 的异步路径调用）。外层是一个 `ANServiceConfig`，里面包着两份配置和一批运行参数：

| 字段 | 内容 |
|---|---|
| `proxyServerConfig` | `MainProxyConfig.createConfig(dnsConfig:)` 产出的 `ANProxyServerConfig`（12.1） |
| `dnsProxyConfig` | `AGDnsProxyConfig`（12.3）；另带 `dnsHelperConfig`（`helperPath`、`helperWorkingDirectory`、`servers`），即 `adguard-tun-helper` 的路径与工作目录 |
| `userId` / `groupId` | `geteuid()` / `getegid()`——让 root 扩展知道该以哪个用户身份落文件【推断：按字段名】 |
| `networkExtensionBundleId`、`networkExtensionVpnEntryName`、`networkExtensionVpnServerAddress` | 扩展的 bundle ID 与它在系统设置里的 VPN 条目 |
| `kextPacServiceExecutablePath`、`pacHelperExecutablePath`、`connectionResolverExecutablePath` | PAC 服务、PAC helper、连接解析器（`adguard-connresolver`）三个可执行文件的路径【推断：按字段名】 |
| `tcpkillConfig` | `adguard-tcpkill` 的配置（5.7） |
| `bootstrapServiceName`、`bootstrapServicePrivileged`（= 1） | Gate 的 MachService 名与"需要特权连接"标志 |

3. **扩展反连回来**。`-[ANNEAppProxyProvider startProxyWithOptions:completionHandler:]` 的异步块（`0x28404`）从 NE 选项里取 `BootstrapServiceName` / `BootstrapServicePrivileged` / `BootstrapProtoId`，连上 Gate，`endpointForProtocol:` 拿到第 1 步登记的端点，`initWithListenerEndpoint:` 建立直连（`0x28940`）。注意角色：监听是主应用建的，但连上之后**在这条连接上扩展才是 XPC 服务端**：`setExportedInterface:` 为 `ANRPCServiceRootObject`，远端接口为 `ANRPCClientRootObject`，`resume` 后调一次 `noop`。
4. **主应用送配置**。`-[ANServiceManager handleBootstrapResult]`（`0x34b3c`）日志 `"Accepting XPC connection from service: %@"`，随后调用 `serviceWithConfig:callbacks:completionHandler:`，实参就是第 2 步的 `ANServiceConfig` 和一个 `ANServiceCallbacks` 回调对象。
5. **扩展建服务**。`-[ANNEAppProxyProvider serviceWithConfig:callbacks:completionHandler:]`（`0x295bc`）→ `serviceWithConfig:callbacks:error:`（`0x29740`）→ `ANNEService initWithConfig:callbacks:error:provider:` → `ANServiceBase initWithConfig:callbacks:error:`（建 DNS 代理 `AGDnsProxyXPCImpl`、`ANDnsHelper`、`ANAppNameXpcListener`）→ `ANNEProxyServer initWithConfig:callbacks:error:`，应答返回一个实现 `ANService` 协议的代理对象。之后主应用经这个对象启停、重配（12.5）。

接口定义在 `+[ANRPCServiceRootObjectWrapper xpcInterface]`（`0x578bc`）：协议 `ANRPCServiceRootObject` 只有 `serviceWithConfig:callbacks:completionHandler:` 一个方法，第 0 个参数的允许类来自 `+[ANRPCObject allowedClasses]`，回调参数与应答分别用 `ANServiceCallbacksWrapper`、`ANServiceBase` 的接口描述。日志里另外两句相关的错误信息：`"VPN should be started from application"`（选项为空时）、`"Bootstrap failed with error: %@"`、`"Failed to bootstrap XPC connection to the service"`。

与 `SystemExtensionSync` 的分工见 16.2：这条通道只传配置对象，过滤器文件、核心数据目录走那条。

## 13. DNS 深度

### 13.1 数据路径

```mermaid
flowchart TD
    A(["应用发出 DNS 查询"]) --> B{"目标端口 = 53<br/>且应用不在 DNS 排除名单"}
    B -->|"否"| X(["不按 DNS 处理"])
    B -->|"是 · 重定向模式"| R["远端端点改写为 127.0.0.1:动态端口<br/>flow 进入处理链，数据被送往本地监听"]
    B -->|"是 · 透明模式"| T["端点不变，flow 进入处理链<br/>由 DNS 单元按端口 53 识别报文"]
    R --> P["内嵌 dnsproxy<br/>与扩展同进程"]
    T --> P
    P --> F{"命中 DNS 过滤规则<br/>规则库 + 用户规则"}
    F -->|"阻断"| BLK["合成阻断应答<br/>默认 A → 0.0.0.0，AAAA → ::"]
    F -->|"放行"| UP["查缓存 → 上游<br/>系统 DNS / DoH / DoT / DoQ / DNSCrypt"]
    BLK --> OUT(["应答写回应用"])
    UP --> OUT
```

两种模式到达 dnsproxy 的入口不同：重定向模式下 flow 的目标被改成 `127.0.0.1:端口`，数据真的被送到 dnsproxy 的 UDP + TCP 监听上（本机能看到一批 `127.0.0.1:5xxxx → 63229` 的 TCP 连接，就是被改写的 DNS-over-TCP flow）；透明模式下目标地址不变，由处理链里的 DNS 单元把报文以事件形式交给 dnsproxy。

### 13.2 dnsproxy 的形态

`AGDnsProxy.framework` 对外只暴露 ObjC 类，没有 `adg_dns_*` 之类的 C 接口：`AGDns64Settings`、`AGDnsAppProxyFlowManager`、`AGDnsAppProxySocketEntry`、`AGDnsAppProxyTCPFlowHandler`、`AGDnsAppProxyUDPFlowHandler`、`AGDnsFilterParams`、`AGDnsFilteringLogAction`、`AGDnsListenerSettings`、`AGDnsLogger`、`AGDnsMessageInfo`、`AGDnsOutboundProxyAuthInfo`、`AGDnsOutboundProxySettings`、`AGDnsProxy`、`AGDnsProxyConfig`、`AGDnsProxyEvents`、`AGDnsProxySettingsOverrides`、`AGDnsProxyXPCImpl`、`AGDnsRequestProcessedEvent`、`AGDnsRuleTemplate`、`AGDnsStamp`、`AGDnsTunListener`、`AGDnsUpstream`、`AGDnsUtils`、`AGDnsXPCObject`。其中有 `AGDnsAppProxyFlowManager` 和两个 `FlowHandler`，说明 dnsproxy 自带一套"直接处理 NE flow"的封装；`AGDnsTunListener` 对应 TUN 模式；`AGDnsStamp` 负责 `sdns://` 解析。

### 13.3 客户端可见的改写：ECH 与 HTTP/3

`ag::dns::SvcbHttpsHelpers` 里有两个动作，作用在 HTTPS（type 65）记录上：

- `RemoveEchAction::duringProcessing`（dnsproxy `0x2bac8`）：把 SvcParam 里 key = 5（`ech`）的那一项删掉。
- `RemoveH3AlpnAction::duringProcessing`（dnsproxy `0x2bb28`）：从 key = 1（`alpn`）的列表里去掉 `"h3"`。

前者让客户端拿不到 ECH 配置（不加密 SNI），后者让客户端不去协商 HTTP/3。

### 13.4 回退与兜底

- dnsproxy 自身的回退配置：`fallbacks`（`setFallbacks:`）、`fallbackDomains`、`detectSearchDomains`、`enableFallbackOnUpstreamsFailure`、`enableServfailOnUpstreamsFailure`，对应高级键 `dns.proxy.fallback.ips` / `fallback.domains` / `fallback.on.upstreams.failure.enabled` / `servfail.on.upstreams.failure.enabled`。
- "跟随系统 DNS"时的回退地址从哪来：`-[ANDnsFallbacksHelper fallbacks]`（`0x530b0`）用 `NSTask` 运行 `helperPath`（= `adguard-tun-helper`，工作目录 `helperWorkingDirectory`），参数 `--slot 80-adguard --fallbacks`，把 stdout 按行拆开，去掉空行和 `127.0.0.1`；一个都不剩才用 `tls://1.1.1.1`、`tls://8.8.8.8`。`--slot` 是给多个实例区分状态文件用的【推断】。
- `bootstrap.ips`：解析 DoH / DoT / DoQ 上游主机名时用的引导地址。
- **dnsproxy 内置的回退域名**（同一份默认配置里的 44 项，`DEFAULT_PROXY_SETTINGS` 的 `fallback_domains`，字符串在 dnsproxy `0x41e0d6`–`0x41e3a9`）。按字段名，对这些名字的查询不走过滤器，直接交给回退上游【推断：按字段名与名单内容归纳，没有逐行读 `DnsForwarder` 的分支】。名单内容如下——路由器管理页、运营商 VoWiFi 接入点、局域网设备，都是"过滤开了也必须能解析"的名字：

| 类别 | 域名 |
|---|---|
| 局域网与服务发现（5） | `*.local`、`*.lan`、`*.service.arpa`、`b._dns-sd._udp.*.in-addr.arpa`、`lb._dns-sd._udp.*.in-addr.arpa` |
| 运营商 VoWiFi / EPDG（12） | `epdg.epc.aptg.com.tw`、`epdg.epc.att.net`、`epdg.mobileone.net.sg`、`primgw.vowifina.spcsdns.net`、`swu-loopback-epdg.qualcomm.com`、`vowifi.jio.com`、`weconnect.globe.com.ph`、`wlan.three.com.hk`、`wo.vzwwo.com`、`epdg.epc.*.pub.3gppnetwork.org`、`ss.epdg.epc.*.pub.3gppnetwork.org`、`dengon.docomo.ne.jp` |
| 路由器与随身 WiFi 管理页（27） | `dlinkap`、`dlinkrouter`、`edimax.setup`、`fritz.box`、`*.fritz.box`、`gateway.2wire.net`、`miwifi.com`、`my.firewall`、`my.keenetic.net`、`netis.cc`、`pocket.wifi`、`router.asus.com`、`repeater.asus.com`、`routerlogin.com`、`routerlogin.net`、`tendawifi.com`、`tendawifi.net`、`tplinklogin.net`、`tplinkwifi.net`、`tplinkrepeater.net`、`oppowifi.com`、`myrepeater.net`、`mywifi.net`、`setup.pix-link.net`、`tplinkdeco.net`、`tplinkextender.net`、`www.asusrouter.com` |

### 13.5 DoH 的就地代答

开关 `setFilterSecureDns:` 打开后，处理链里的 `AGDohProcessingUnit`（11.2）会把浏览器直接发给网站的 DoH 请求截下来代答。它和 dnsproxy 的配合点是：DoH 单元通过 `sendRequest` 把 DNS 报文交给本地 DNS 引擎，拿到的就是过滤后的应答。同一开关还设置了 `LocalDnsProxyTcpPort`——本地 DNS 监听的 TCP 端口，所以本机 `127.0.0.1:63229` 上同时有 UDP 和 TCP 两个监听。

### 13.6 阻断应答与它的副作用

- 模式：`adblockRulesBlockingMode` 与 `hostsRulesBlockingMode` 可分别配置。`ag::dns::ResponseHelpers::create_blocking_response`（dnsproxy `0x27e44`）按取值分四种：

| 取值 | 应答 |
|---|---|
| 0 | REFUSED |
| 1 | NXDOMAIN，附一条 SOA（TTL 900） |
| 2 | 自定义地址：`customBlockingIpv4` / `customBlockingIpv6`（`create_address_or_soa_response`，`0x2da98`） |
| 3 | 默认地址：A → `0.0.0.0`，AAAA → `::` |

- **库内默认值**（`__GLOBAL__sub_I_dnsproxy.cpp`，dnsproxy `0x227ac`，构造 `ag::dns::DEFAULT_PROXY_SETTINGS`）：`blocked_response_ttl_secs = 3600`，广告规则阻断模式 = 3，hosts 规则阻断模式 = 2，`optimistic_cache`、`enable_fallback_on_upstreams_failure`、`enable_post_quantum_cryptography` 为真，`block_ech`、`block_h3_alpn`、`enable_http3`、`enable_servfail_on_upstreams_failure` 为假。主应用的 `convertConfig`（dnsproxy `0xc360`）先拷贝这份默认值再用 `AGDnsProxyConfig` 的字段覆盖，所以没设的项就是这些值。本机实测 `0.0.0.0` / `::`、TTL 3600，与默认值吻合。
- **副作用（本机实测）**：`curl https://www.google-analytics.com/analytics.js` 时，curl 显示 `Connected to … (::) port 443` 然后没有任何 TLS 输出。原因是 DNS 返回了 `::`，客户端就去连本机的 `[::]:443`，而本机恰好有别的服务监听在 `*.443` / `*.80` 上。也就是说，`0.0.0.0` / `::` 这种"NULL 地址"阻断模式会把所有被拦截域名的请求**送进本机 80 / 443 端口上的任何服务**，请求里的 Host / SNI 正是被拦截的域名。本机这两个端口上是谁在监听没有查。

## 14. HTTPS 与证书

### 14.1 TLS 中间人的流程

```mermaid
sequenceDiagram
    autonumber
    participant C as 被过滤的进程
    participant P as ProtocolFilters<br/>SSLFilter
    participant V as 上游证书校验<br/>AGCertificateVerifierAsync
    participant O as 真实服务器

    C->>P: ClientHello（SNI 明文）
    P->>O: 另起一条 TLS 连接
    O-->>P: 证书链
    P->>V: verifyCertificate
    V-->>P: onVerifyComplete（异步，处理链处于 ASYNC）
    alt 通过且不在例外里
        P->>P: obtainCertificate 用根 CA 现签叶子证书
        P-->>C: 伪签的证书链，握手完成
    else 命中例外
        P->>P: 切到 SSL_BYPASS，原样转发
    end
    C->>P: HTTP 请求（已解密）
    P->>P: 交给 AGHttpFilteringUnit
    P->>O: 转发请求
    O-->>P: HTTP 响应
    P-->>C: 过滤后的响应
```

对应函数：`ProtocolFilters::SSLFilter::tcp_packet`（`0x19c5e4`）、`processNewConnectionData`（`0x1979a0`）、`tlsParseALPN`（`0x1977c8`）、`obtainCertificate`（`0x19ff6c`）、`verifyCertificate`（`0x1a061c`）、`onVerifyComplete`（`0x1a0e10`）；`ProtocolFilters::ProxyFilter::tcp_packet`（`0x1934f4`）、`udp_packet`（`0x193c8c`）、`isHTTPConnectRequest`（`0x192f80`）、`updateHttpsCmdBuffer`（`0x19310c`）、`updateSocksCmdBuffer`（`0x193284`）；桥接类 `AGPFAccessor`，初始化在 `AGProxyServer::initProtocolFilters`（`0x68f34`）。校验不通过时 TCP 路径怎么处理（断开还是直通）没有逐行确认；QUIC 路径是向客户端发 Stateless Reset。

### 14.2 根 CA 的生命周期与 `.enckey`

**生成与安装**（主应用 `sub_1001EB494`，类 `RootCertificateManager`）：

1. `+[ANProxyUtils generateCACertKeyPairWithCN:certificate:pkey:]` 生成根证书和私钥。
2. `+[ADProductInfo salt]`（app `0x1000479e0`）取产品信息字典里的 `salt`——这是编译进程序的常量，不是每台机器随机生成的。
3. `+[ACCryptoUtils AES128KeyFromString:salt:]`（app `0x100639b30`）= `MD5( utf8(口令) ‖ salt )`，得到 16 字节；没有迭代，也不是 PBKDF2。口令实参在伪代码里不依赖任何变量，是二进制里的常量字符串〔函数里没有对应的字面量指针，应当是不超过 15 字节、直接编码在指令里的内联小字符串〕。
4. `-[NSData AES128EncryptWithData:]`（app `0x10063c4a4`）= `CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 16, iv, …)`，而 key 和 iv 传的是**同一块缓冲区的前 16 字节**——即 AES-128-CBC，密钥就是 IV。
5. `sub_100205978`（app）写出 `Adguard Personal CA.cer` 和 `Adguard Personal CA.enckey`，再 `SecCertificateCreateWithData` + `CertUtils.addCertificate(_:named:"Adguard Personal CA", toDomain:)`。
6. `handler.installCertificateWithCertData:pkeyData:` 把证书和加密后的私钥交给 helper。

**helper 落盘与信任**（`installCert:pkey:completion:`，`0x100006020` → `sub_100005F04` → `installCertificate(certData:pkeyData:inFolder:domain:)`，`0x10000af38`，源文件 `com_adguard_mac_adguard_helper/RootCertificate.swift`）：目录是 `[ADLocations sharedAdguardCoreDirectory]`，domain = 1（`kSecTrustSettingsDomainAdmin`）。顺序：确保目录存在 → 先 `removeCertificate(domain)`（`0x10000a990`）→ 写 `Adguard Personal CA.cer` 与 `Adguard Personal CA.enckey` → `SecCertificateCreateWithData` → `sub_10004BB70`：`sub_10005C1B4(domain)` 取对应钥匙串 → `sub_10004CF7C`（`SecItemAdd` + `kSecAttrLabel = "Adguard Personal CA"`）→ `sub_10004CB58`（`SecTrustSettingsSetTrustSettings(cert, domain, nullptr)`，即显式设为始终信任）。

**使用**（主应用 `sub_1001EA49C`）：`Data(contentsOf:)` 读 `.enckey` → `+[ADProductInfo salt]` → `AES128KeyFromString:salt:` → `AES128DecryptWithData:` → 明文私钥 → `createConfig` 里 `setRootCertificateKey:` 下发给扩展。`AdguardCore` 里没有任何 `CCCrypt` 调用——解密只发生在主应用和 helper，扩展拿到的就是明文。

**卸载**：`sub_100205F7C`（app）调 `CertUtils.removeCertificate(named:fromDomain:)` 并删除 `.enckey`；helper 侧是 `removeCert:`（→ `sub_1000062F8` → `sub_10000A990`）。

**评价**：这套"加密"对任何拿到同版本安装包的人都不构成保密——口令和 salt 都是常量，MD5 一次即可还原密钥，而且 key = IV。它的实际作用接近"避免明文私钥躺在磁盘上"。真正的保护边界是文件权限，而 `…/AdguardCore/` 目录是 `drwxrwxrwx root:admin`（第 8 章）。

### 14.3 上游证书校验

可选项（都经 `MainProxyConfig` 传入）：TLS 1.3（`enableTLS13`）、OCSP（`ocspCheckEnabled`，`third-party/ocsp`，日志字符串 "OCSP Response Status"、"Revocation Reason"）、证书透明度（`enforceCertificateTransparency`）、CRLite（Rust 接口 `ag_crlitedb_load / update / query / push_http_response`，数据来自 `crlite-attach.adtidy.org`、`crlite-records.adtidy.org`）、EV 证书（`filterEvCertificates` = `!ignoreEvSslCertificates`，`alwaysFilterEvDomainList`，判定函数 `+[ACCryptoX509Utils extendedValidationCertificate:]`）、白 / 黑名单、证书缓存目录（"AdguardCore certificates cache"）。校验是异步的，处理链在此期间处于 ASYNC 状态。各检查的先后顺序与失败处理没有逐行读。

### 14.4 ECH

两条腿：

- **对客户端**：dnsproxy 剥掉 HTTPS 记录里的 `ech` 参数（13.3），客户端因此不会在 ClientHello 里加密 SNI，中间人仍能按域名匹配规则。
- **对上游**：扩展自己取真实的 ECHConfigList，用 BoringSSL 的 ECH 客户端能力连服务器，让服务器与链路上的观察者看到的行为和真实浏览器一致。相关函数：`AGEchConfigFactory::get / put`（`0xaab90` / `0xab408`，带 `LruTimeoutCache`）、`AGEchConfigListFetcher`（源文件 `proxy/main/src/AGEchConfigFetcher.cpp`）、`AGDnsUtils::extractEchConfig`（`0xaa690`）、`AGProxyServer::lookupEchConfigList`（`0x6cafc`）/ `handleEchConfigListLookupResult`（`0x6ce38`）/ `cacheEchConfigList`（`0x6cd18`）/ `cacheRetryEchConfigList`（`0x6cc00`）。

配置是 `ANProxyHttpsFilteringEchClientConfig`，只有一个字段 `localDnsProxyTcpPort`；日志字符串 "Encrypted client hello is enabled but no proxy port specified" 说明 ECHConfigList 是**经本地 DNS 代理的 TCP 端口**发 HTTPS 类型查询拿到的。其它日志字符串印证了流程："DNS response is invalid or does not contain an ECHConfigList"、"ClientHello has encrypted client hello"、"certificate verified, caching ECH retry config"、"SSL_set1_ech_config_result"。

### 14.5 例外

- `ssl_exclusions.json`：4301 条，规则语法，可带 `$app=`（9 条）和 IP 字面量（如 `194.105.148.87`）；运行时由 `AGSslDomainFilter::checkDomain` 判定，命中后 `AGPFProcessingUnit` 切到 `SSL_BYPASS`。
- `OM_SSL_BYPASS` 与 `OM_SSL_BYPASS_NO_FILTER` 的区别按名字理解是"只跳过 TLS 解密"和"连过滤也跳过"，没有逐行确认；HTTPS 例外在握手的哪个时刻被查询也没有确认。
- 用户在界面里加的 HTTPS 例外经 `setWhitelist:` / `setBlacklist:` 传入。

## 15. 过滤引擎与规则库管理要点

### 15.1 规则类型位

`-[ANFilterRule setCRule:]`（`0xfa5c`）把 C 规则的类型映射成位掩码，`-[ANAppliedRules setCRules:]`（`0x107a0`）再按类型分装成 17 组。位值如下（未出现的位没有列出）：

| 位 | 类型 | 位 | 类型 |
|---|---|---|---|
| `0x2` | Whitelist | `0x20000` | Cookie |
| `0x8` | GenericBlock | `0x40000` | Redirect |
| `0x10` | Popup | `0x80000` | RemoveParam |
| `0x20` | Replace | `0x100000` | SpecificHide |
| `0x40` | GenericHide | `0x200000` | RemoveHeader |
| `0x80` | Elemhide | `0x400000` | Hls |
| `0x100` | JsInject | `0x800000` | JsonPrune |
| `0x200` | Content | `0x1000000` | Permissions |
| `0x400` | UrlBlock | `0x2000000` | ReferrerPolicy |
| `0x2000` | Csp | `0x4000000` | Xmlprune |
| `0x8000` | Extension | `0x8000000` | UrlTransform |
| `0x10000` | Stealth | | |

### 15.2 资源类型位

| 位 | 类型 | 位 | 类型 |
|---|---|---|---|
| `0x1` | other | `0x40` | media |
| `0x2` | image | `0x80` | font |
| `0x4` | script | `0x100` | document |
| `0x8` | stylesheet | `0x200` | websocket |
| `0x10` | object | `0x400` | ping |
| `0x20` | xmlhttprequest | `0x800` | subdocument |

`any` 是一个独立的布尔标志，不占位（`0xf3a4`）。

### 15.3 AdGuardFLM（规则库管理）

- **形态**：Rust 动态库，只依赖 `libsqlite3` / `libiconv`。导出 `flm_init_protobuf`、`flm_call_protobuf`、`flm_default_configuration_protobuf`、`flm_free_handle`、`flm_free_response`、`flm_generate_random_key_protobuf`、`flm_get_constants`（内部符号里还有 blake3）。主应用与它之间是 protobuf 消息（app 包里带着 SwiftProtobuf）。schema 没有还原。
- **依赖**（`cargo` 注册表路径）：tokio 1.45、reqwest 0.12 / hyper 1.6 / h2 0.4、rusqlite 0.30、serde_json、regex、miniz_oxide、native-tls。构建路径 `/Users/admin/build-dir/CL-FLMBFM-JOB1/`，crate 在 `crates/filter-list-manager`。
- **过滤器元数据表**的列（`filter_repository.rs` 里的 SQL）：`checksum`、`integrity_signature`、`expires`、`download_url`、`subscription_url`、`last_update_time`、`last_download_time`、`description`、`homepage`、`is_enabled`、`is_installed`；另有 `body_hash`、`custom_filter`、`filter_count_signature`。
- **索引文件指令**：`[checksum]`、`[expires]`、`[diff_updates]`、`[filter_count_signature]`。也就是下载后校验 checksum 和 `integrity_signature`，并支持差异更新。签名算法与公钥位置没有查。

### 15.4 注入脚本的主机名

处理链注入到页面里的脚本、样式等资源由 AdGuard 自己的服务器提供，主机名不是写死的：

- `AGFilteringUtils::getInjectionHost(bool alt)` 返回全局变量 `AGFS_INJECTIONS_HOST` / `AGFS_ALT_INJECTIONS_HOST`，由 `_AGFSSetInjectionsHost`（`0x15b9f8`）、`_AGFSSetAltInjectionsHost`（`0x15bc30`）设置；主应用侧对应 `defaultInjectionsHost` 和 `setInjectionsHost:`。
- `_AGFSSetInjectionsHostIps`（`0x15bb18`）保存解析出来的 IP，`AGProxyServer::periodicResolve`（`0x6af08`）周期性重新解析，结果就是 5.1 里 NE 规则 B 组的 `_injectionDomainIps`。
- `AGFilteringUtils::isInjectionsDomain`（`0x15e730`）判断某域名是否属于注入域。
- Local API 也走一个固定域名：`AGPFProcessingUnit::connectToLocalApiServer`（`0x96348`）用 `local.adguard.org`，日志字符串 "Can't re-apply NF rules after local.adguard.org address has been changed"——这个域名被解析到本机，浏览器扩展 / 注入脚本通过它访问 Local API【推断】。

二进制里出现的对应域名：`injections.adguard.com`、`injections.adguard.org`、`local.adguard.com`、`local.adguard.org`（6.6）。

### 15.5 Safe browsing 与 CRLite 的 Rust 接口

- `ag_safebrowsing_{new, parameters_new, parameters_set_data_url, parameters_set_db_path, parameters_set_hash_url, parameters_set_max_age, add_list, lookup, maintenance, make_data_request, next_data_request, process_data_response, process_hash_response, empty, list_id, free, request_free, parameters_free, error_free}`：本地库 + 数据 URL / 哈希 URL 的增量更新 + `lookup`——形态上与 Google Safe Browsing 的哈希前缀协议相同〔推断〕。阻断页面模板内嵌在 `AdguardCore` 里（多语言，占位符 `%host%`、`%reports_url%`、`%support_url%`）。
- `ag_crlitedb_{load, update, query, push_http_response, free, error_free}`：CRLite 数据库的加载、增量更新与查询（14.3）。
- `ag_cssutils_parse_userstyle_sections`：解析用户样式文件的段落。

### 15.6 Local API（BrowserAPI）：路由与鉴权

这是扩展里给浏览器助手、注入脚本、阻断页面用的本机 HTTP 接口，第一轮只确认了端口，这次把路由表和校验逻辑读了出来（均为 `AdguardCore` 偏移）。

**监听**。`AGLocalApiServer::Server::listen`（`0x16fa20`）用 `evconnlistener_new_bind` 绑在 `AF_INET` 的 `127.0.0.1:<LocalApiServerPort>` 上（backlog 10，`SO_REUSEADDR`），成功后日志 `"{}: listening on port {}"`。端口为 0 时由系统分配，本机是 63263。

**分发**。`AGBrowserApi::processRequest`（`0x175890`）把查询串解析成 `AGQueryParameters`，然后：

1. 路径（`?` 之前）查 `DOC_HANDLERS`：命中就直接处理，不做任何校验——`/cert` → `dochandlerCertHtml`（`0x1755b4`，证书安装页）；`/cert.cer` → `dochandlerCertCer`（`0x175810`，根证书 DER）。
2. 否则取 `type` 参数查 `COMMAND_ACTIONS`，按命令分发（下表）；通过后还会处理 `Origin`、`Access-Control-Request-*` 头以生成 CORS 响应头。
3. 都不是：`sendInvalidRequestResponse`（`0x176aa8`），正文 `invalid request`。另有 `"unsupported request"`、`"invalid request path"` 两种拒绝文案。

**命令表**（静态初始化 `__GLOBAL__sub_I_AGBrowserApi.cpp`，`0x17f6bc`；键在 `0x9ff168`，处理函数按命名对应）：

| `type` | 处理函数 | 作用【按函数名】 |
|---|---|---|
| `content-script` | `getContentScript` `0x1737dc` | 取要注入页面的脚本 |
| `sfbr-script` | `getSbScript` `0x173a88` | 取安全浏览相关脚本 |
| `sfbr-tmp-exception` | `turnOnSbExcept` `0x173610` | 对某站点临时关闭安全浏览拦截 |
| `user-script` | `getUserScript` `0x173f64` | 取用户脚本 |
| `check-password` | `checkPcPassword` `0x174094` | 校验家长控制密码 |
| `add-to-allowlist` | `addToAllowList` `0x1743a8` | 把站点加入允许列表 |
| `add` / `remove` | `cmdAdd` `0x174530` / `cmdRemove` `0x1749c4` | 添加 / 删除用户规则 |
| `notblock` | `cmdNotblock` `0x1747ac` | 取消对某请求的拦截 |
| `is-filtered` | `cmdIsFiltered` `0x174c04` | 查询某 URL 是否会被过滤 |
| `change-filtering-state` | `cmdChangeFilteringState` `0x174dcc` | 切换过滤状态 |
| `gm-xml-http-request` | `cmdGmXmlHttpRequest` `0x175058` | 用户脚本发起的跨域请求 |
| `gm-set-value` / `gm-delete-value` | `cmdGmSetVal` `0x1750f0` / `cmdGmDelVal` `0x1752ec` | 用户脚本的键值存储 |
| `send-abuse` | `cmdSendAbuse` `0x1754c0` | 上报站点 |

**鉴权**。没有固定口令，靠的是每次启动随机生成的四个令牌（`_AGFSUpdateAuthTokens`，`0x15b7b0`）：`USCRIPT_AUTH_TOKEN = generate_uuid()`，`LEFT_AUTH_TOKEN`、`RIGHT_AUTH_TOKEN` 各取一次 `AGFilteringUtils::getToken()`，`LIFETIME_AUTH_TOKEN = generateNonce()`。这些令牌只出现在 AdGuard 自己生成的页面和脚本里（调用 `_AGFSInit` 的是阻断页生成、注入脚本配置、用户脚本初始化这几处），所以只有 AdGuard 注入到页面里的代码才知道该怎么签名。

- **普通命令**：`sn` 参数必须等于 `hash(LEFT ‖ type [‖ url] ‖ RIGHT)`。`add-to-allowlist` 和 `sfbr-tmp-exception` 把 `url` 一并签进去，其余只签 `type`；比较不区分大小写。不匹配时日志 `"{}: {}invalid token: incorrect value for '{}' query parameter"`（字段名常量 `SIGN_NAME_FIELD`）并回 `invalid request`。
- **6 个敏感命令**（集合 `FILTER_COMMANDS`，键在 `0x9ff108`：`sfbr-tmp-exception`、`sfbr-script`、`content-script`、`user-script`、`check-password`、`add-to-allowlist`）走单独的分支：`content-script` 不额外校验；`sfbr-script` 要求 `ltt` 等于 lifetime 令牌（否则 "invalid lifetime token"）；`user-script` 要求 `ust` 等于 uscript 令牌；带 `Referer` 的请求还要求它的主机名与 `Host` 头一致（否则 "invalid referer"）。逐个命令对应到哪条分支，是按分支里的字面量比较归纳的。

**实测**（18.3）：`/cert.cer` 免鉴权返回 812 字节的根证书；`/cert` 返回 171,580 B 的页面；未知路径和签名不对的命令都是 `400 invalid request`。所有应答都带 `Access-Control-Allow-Origin: *` 与 `Cross-Origin-Resource-Policy: cross-origin`。配置里那段"疑似 token"的字节串（10.2 初稿）与这里的校验无关，不再列为未知。

## 16. 特权组件与外围进程

### 16.1 helper 守护进程

- **启动**：`start`（helper `0x10000321c`）创建两个 `NSXPCListener`，对应 LaunchDaemon 里的两个 MachService：`com.adguard.mac.adguard.helper.xpc`（Helper 协议）和 `com.adguard.mac.adguard.helper.xpcgate`（XPCGate）。KeepAlive，由 launchd 常驻。
- **每次开机跑一次的工具**：`maybeRunPacTunHelpers()` 把内核启动时间（`kern.boottime`）存进偏好；偏好里没有或与当前不一致时执行 PAC / TUN helper。日志："There is no system boottime in preferences" → "Save system boottime 1795138502"，正是本机的内核启动时间 2026-11-20 09:35:02。
- **`HelperProtocol` 的方法**：`getVersionWithCompletion:`、`installCert:pkey:completion:`（`0x100006020`，流程见 14.2）、`removeCert:`（→ `sub_1000062F8` → `sub_10000A990`）、`resetLog`、`setLogLevel:`、`startRemovalMonitoringWithPath:appId:completion:`（→ `sub_100006B60`）、`stopRemovalMonitoringWithCompletion:`。这是 helper 唯一导出成 ObjC 协议的一个（`-[Helper configureConnection:forListener:]` 用 `interfaceWithProtocol:` 把它设成 exportedInterface）。二进制里另有 Swift 协议 `CertHelperProtocol`、`RemovalHelperProtocol` 和结果枚举 `CertHelperResult`、`RemovalHelperResult`，按命名分别是证书类方法（`installCert` / `removeCert`）与卸载监视类方法（`start` / `stopRemovalMonitoring`）的分组【推断：未核对协议见证表】。主应用一侧的客户端类是 `HelperClient`（`installCertWithCertData:pkeyData:`、`removeCert`、`startRemovalMonitoring`、`stopRemovalMonitoring`、`getVersion`、`setLogLevel:`、`resetLog`）。
- **自卸载监视，以及卸载上报**：helper 监视 `/Applications/Adguard.app`（日志 "New monitored path is /Applications/Adguard.app"、"Start removal monitor /Applications/Adguard.app|fcb214c9f8a9 -> true"）。相关字符串："Uninstall the helper itself"、"Remove the helper preferences"、`/Library/LaunchDaemons`、`/Library/Preferences/`、`/usr/bin/systemextensionsctl`，以及打开系统设置的网络扩展面板的 URL。也就是应用被删后 helper 会自己清掉 launchd plist、偏好并停用系统扩展〔推断：按字符串归纳〕。同一段代码里还有 `sendBackendRequest(appId:)`：向 `https://api.adguard.org/api/1.0/uninstall.html` 发 `application/x-www-form-urlencoded` 请求（"Send the Uninstall request to backend"、"Uninstall backend request failed: "、"Backend response code: "、"AppId is nil. Can  not send backend uninstall request"），也就是**应用被删除后 helper 会向 AdGuard 的服务器上报一次卸载事件**〔推断：按字符串与函数名归纳，请求体字段没有读〕。日志里的 "No app info in KeyChain. Cancel starting initial removal monitoring." 说明被监视应用的信息存在钥匙串里。
- **日志**：共享日志 `/Library/Logs/com.adguard.mac.adguard/Adguard-shared.log`，每 5.5 分钟检查一次轮转。
- **XPC 客户端校验**：见第 8 章。helper 启动时建的两个监听要求不同（`start`，helper `0x10000321c`）：XPCGate 是 `anchor apple generic`（`-[XPCGate initWithCodeSigningRequirement:]`）；Helper 协议监听由 `-[Helper codeSigningRequirementForListener:]` 给出，是 `anchor apple generic and identifier "com.adguard.mac.adguard" and info["CFBundleVersion"] = "2633"`（helper `0xb10e0`）——**只有同一 build 的主应用能调用特权接口**。此外每个协议还可以有自己的要求（`codeSigningRequirementForProtocol:`，helper 里有格式串 `certificate leaf[subject.OU] = %@`）。日志里对应的几行："Helper resumed with name com.adguard.mac.adguard.helper.xpc"、"XPCGate resumed with name com.adguard.mac.adguard.helper.xpcgate"、"Helper 2633 has been initialized"。

### 16.2 XPC 拓扑与 `SystemExtensionSync`

```mermaid
flowchart LR
    subgraph USER["用户态"]
        direction TB
        APP["Adguard 主应用"]
        NM["adguard-nm"]
        SVC["adguard_service"]
    end
    BROWSER(["浏览器 / 网页"]) -.-> NM
    SAFARI(["Safari 扩展"]) -.-> SVC
    subgraph ROOT["root 域"]
        direction TB
        SE["network-extension"]
        HELPER["helper.xpc<br/>XPCGate"]
    end
    APP -.-> HELPER
    SE -.-> HELPER
    APP -.-> SE
    NM -.-> HELPER
```

虚线都是 XPC（4.4 的协议表）。`adguard-nm` 不直接连主应用或扩展，而是经 XPCGate 拿到 `BrowserAPI` 的端点。

`SystemExtensionSync` 的方向容易搞反（本文第二版的初稿就写反了），这里按第一手证据写清楚：**扩展是调用方，主应用是发送方**。

| 角色 | 类 | 动作 |
|---|---|---|
| 扩展 | `SyncFiles.receiveDataFromMainApp()`（SE `0x10001576c`） | 每次启动代理都调用。先清空扩展容器里的目标目录，用 `SystemExtensionSync.FolderReceiver.init(receiveBase:req:)` 建一个 `NSXPCListener`，取 `listener.endpoint`，然后对主应用的远程代理调 `sendDnsFiltersTo:completionHandler:`（SE `0x10001874c`）或 `sendCoreDataFolderTo:completionHandler:`（SE `0x1000162dc`），实参就是这个端点 |
| 主应用 | `SystemExtensionSyncService`（app `0x1001f2970`） | 实现 `SystemExtensionSyncProtocol` 的六个方法：`sendDnsFiltersTo:completionHandler:`（app `0x1001f4dc0`）、`sendCoreDataFolderTo:…`、`sendCertFolderTo:…`，以及 `coreDataFolderReceiverStart / Cancel / Finish WithCompletionHandler:` |
| 主应用 | `SystemExtensionSync.SendClient`（app `0x100201bb0`） | 收到端点后连上去（`+[XPCClient clientWithEndpoint:delegate:]`），用 `FileTransfer` 把文件逐个 `send(url:)` 推进扩展的监听 |
| 反方向 | `coreDataFolderReceiverStart…` 等（SE 调用点 `0x1000174a0` / `0x1000177fc` / `0x100017d04`）+ `SyncFiles.sendDataToMainApp()`（SE `0x100015a28`） | 主应用在 `+[ADLocations adguardCoreDirectory]` 上建 `FolderReceiver`（app `0x1001f4178`），由扩展把核心数据目录推给主应用 |

启动路径上的硬性依赖：`-[AppProxyProvider startProxyWithOptions:completionHandler:]`（SE `0x100012cd0`）→ `sub_100014120`，选项非空时**先**调 `SyncFiles.receiveDataFromMainApp()`；失败就构造 `NSError(…, code: 100)` 交给 completionHandler，不再往下走——主应用不在或不推送时，扩展的代理起不来。另有 `SyncFiles.handleAppMessage(_:)`（SE `0x100015960`），对应 NE 的 `handleAppMessage`——主应用经 `sendProviderMessage` 发来消息时，内部同样走一遍同步〔具体触发哪一种没有读〕。

两侧都有 `FolderReceiver.codeSigningRequirement(for:)` 做对端校验。推送的是两类目录：DNS 过滤器、核心数据（`sendCertFolderTo:` 主应用有实现，但扩展里没有找到调用点）。不让扩展自己读的原因，应当是扩展运行在自己的沙箱容器里，读不到主应用容器中的过滤器与核心数据〔推断〕。

### 16.3 外围可执行文件

| 文件 | 身份 | 证据与行为 |
|---|---|---|
| `install_adguard` | 安装器，`com.adguard.mac.adguard.install-adguard` | 源文件 `Adguard/install_adguard/HelperInstaller.swift`，类 `HelperInstaller`。字符串："Copying Helper service from"、"Error copying %@ to root utilities folder"、"Error setting root:wheel to %@"、"Error chmod on %@"、"Error set trust settings"、"Failed to add certificate"。主应用经 `+[AASRootComponentsManager callInstallerScript]` / `runProcessAsAdministrator:withArguments:error:` 调它 |
| `adguard-nm` | 浏览器原生消息宿主 | 源文件 `adguard-nm/main.swift`。类：`ExtensionBrowserApiClient`、`ExtensionBrowserApiClientDelegate`、`EBAAppState`、`EBACurrentFilteringState`、`ProtoBinder`、`HTTPHeaderSanitizer`、`FMDatabase*`（SQLite）。字符串："Browser APi proxy error"、"Can't convert browser message to dictionary"、"Can't write to stdout"、`BrowserExtensionFeedbackAction`、`originalCertIssuer` / `originalCertStatus`、`ADG_APP_STATE_RESPONSE_MESSAGE_FAKE_ID`、浏览器识别正则 `Chrome/([0-9.]+)`、`Firefox/([0-9.]+)`。通过 XPCGate 的 `BrowserAPI:2023/03/30` 与主应用 / 扩展通信；自带 Sentry |
| `adguard_service` | `com.adguard.mac.adguard.filtering-service` | 源文件只有 `adguard_service/SharedResources.swift`、`SharedResources.Sentry.swift`、`Logger+AGCore.swift`。字符串：`AppStateManager`、`app.state`、`AppExclusions` / `inAppExclude`、`app_identifier`、`containerURLForSecurityApplicationGroupIdentifier:`、`com.adguard.mac.adguard.safari-assistant`、`ADC_SAFARI_FAMILY_BUNDLEIDS`、打开"系统设置 → 扩展 → 网络扩展"面板的 URL。为 Safari 扩展在 app-group 容器里维护保护状态【推断】 |
| `restart_adguard` | launchd label `com.adguard.mac.adguard.restart` | 用途未查明 |
| `AdGuardLoginHelper.app` | 登录项 | 开机启动主应用 |
| `AdGuard Assistant.appex` | Safari Web 扩展 | 页面内助手；资源 `assistant.js`（731 KB） |

### 16.4 setuid 工具的内部实现

- **`adguard-tcpkill`**：libnet 构造并发送原始报文（`/dev/bpf`、`SOCK_RAW`、`IP_HDRINCL`），读 `net.inet.tcp.pcblist_n` / `net.inet.udp.pcblist_n` 找连接，伪造"正向 + 反向 RST"和 ICMP unreachable 把连接打断。`-p PID` 只杀该进程的连接，`-P port` 只杀匹配远端端口的，`-e` 杀除指定进程以外的全部；不给 `-p` / `-e` 就什么都不杀。调用方是 `-[ANServiceManager startTcpkillWithProcessList:config:exclusionFlag:error:]`。
- **`adguard-connresolver`**：以 root 读 PCB 表，把本地地址映射到 PID，供 `adg_proxy_set_process_id_callback` 使用。
- **`adguard-pac`**：不带参数 = 从文件恢复先前保存的系统代理设置并删除该文件；带 `pac_url` = 先把当前设置存进文件，再把系统代理的 PAC URL 设成它（`SCPreferencesCreateWithAuthorization`、`SCPreferencesPathSetValue` / `RemoveValue`、`SCPreferencesCommitChanges` / `ApplyChanges`、`applyProxySettingsForAllServices:`、`ANProxyAutoconfig`）。主应用在 `-[AAService restoreIfPossibleSettingChangedBy…]` 里调用。
- **`adguard-tun-helper`**：`--fallbacks` 模式输出系统 DNS 列表（13.4）；TUN 模式见 5.7。

## 17. 安全观察汇总

以下是分析过程中注意到的设计点。它们不是已确认的漏洞，都**没有做利用尝试**；列出它们是因为每一条都直接影响这个软件的实际安全边界。

1. **`.enckey` 的加密不提供保密性**（14.2）。口令与 salt 都是常量，`MD5(口令 ‖ salt)` 一次得到密钥，且 key = IV。任何装了同版本软件的人都能还原私钥。
2. **`…/AdguardCore/` 目录对所有本地用户可写**（`drwxrwxrwx root:admin`），其中的根证书与私钥文件所有用户可读。helper 以 root 身份往这里写证书并设置系统信任。结合上一条，本地低权限用户既有读权限也有写权限；特权进程是否信任被替换后的文件没有验证。
3. **代理监听在所有网卡上**（`[::]:动态端口`），本机防火墙关闭时局域网可达。从本机实测它不是开放代理，但 `Host` 指向本机 / 局域网地址的请求会被转发——这条路径放不放行取决于"目标是什么"，与连接来自哪个进程无关；来自局域网其它机器的请求是否同样被转发，没有从另一台机器验证。
4. **NULL 地址阻断的副作用**（13.6）：被拦截域名解析到 `0.0.0.0` / `::`，请求会打到本机 80 / 443 端口上的任何服务，并把被拦截域名的 Host / SNI 一并带过去。
5. **fail-closed**：`_proxyFilter` 为空时新 flow 一律返回 3；根证书 / 私钥无效时代理服务拒绝启动。好处是不会"悄悄退化成不过滤"，代价是故障表现为断网。
6. **所有 TCP 都经过扩展进程**：NE 规则全量交付，扩展再按进程名单决定处理还是放行。即使流量最终原样放行，连接元数据（进程、目标地址、端口）也已经在扩展里过了一遍。
7. **用户可见的行为改写**：DNS 应答里的 `ech` 参数被剥掉（浏览器不会用 ECH）、HTTP/3 关闭时 `h3` ALPN 被剥掉、gQUIC 一律被拒、浏览器自带 DoH 被就地代答。这些都是有意为之，但对用户和网站来说都是可观察的差异。
8. **XPC 校验链**（第 8 章）：对每个连接校验 designated requirement、Team ID 与 Hardened Runtime；主应用的要求精确到 build 号，意味着主应用升级后 helper 必须同步升级，否则调用会被拒。
9. **bootstrap 端点靠一次性随机 ID 保护**（12.6）：主应用每次启动服务都用 `NSUUID` 现生成协议 ID，经 NE 选项交给扩展。XPCGate 只按协议 ID 查端点，不知道 ID 的进程取不到。
10. **扩展启动硬依赖主应用**（16.2）：过滤器与核心数据目录要等主应用推过来，主应用不在时代理不启动——同样属于 fail-closed。
11. **Local API 的信任模型**（15.6）：只绑回环，命令用每次启动随机的令牌签名，校验不看 `Host`。好处是不怕 DNS 重绑定——网页把域名解析到 `127.0.0.1` 也拿不到令牌；代价是安全性完全取决于令牌会不会泄漏给页面。令牌是下发给 AdGuard 自己生成的页面与脚本的，而代理式注入没有浏览器扩展那样的隔离世界，页面脚本理论上能碰到注入脚本里的东西〔推断：没有验证令牌是否真的出现在注入脚本的文本里，也没有做任何利用尝试〕。`/cert.cer` 无鉴权，根证书本身是公开信息。
12. **卸载上报**（16.1）：helper 在检测到应用被删除后，除了自卸载，还会向 `api.adguard.org/api/1.0/uninstall.html` 发一个带 AppId 的请求〔推断：按字符串归纳〕。这是一次 root 守护进程主动发起的外联，用户在界面上看不到开关。
13. **默认放行一批域名**（13.4）：dnsproxy 内置 44 个不走过滤的回退域名。对普通用户是便利，但其中包含若干通配（`*.local`、`*.lan`、`*.fritz.box`、`*.service.arpa`）和大量路由器管理页主机名——名单是编译期固定的，出问题时只能靠升级。

## 18. 运行期观察

### 18.1 扩展进程的套接字

主应用（pid 1742）和 helper（pid 1682）没有任何 INET 套接字，只用 XPC 的 unix socket。全部 32 个 INET 套接字都属于扩展进程（pid 2077）。两次检查（相隔约一小时）端口没有变化。

| 套接字 | 含义 | 可达范围 |
|---|---|---|
| `udp4 127.0.0.1:63229` | 本地 DNS（重定向模式的目标） | 仅本机 |
| `tcp4 127.0.0.1:63229 LISTEN` | 本地 DNS 的 TCP 监听 | 仅本机 |
| `tcp4 127.0.0.1:63263 LISTEN` | Local API | 仅本机 |
| `tcp46 *:63264 LISTEN` | 代理监听（`ListenPort = 0` → 系统分配） | 所有网卡、双栈 |
| `127.0.0.1:5xxxx → 127.0.0.1:63229`（十余条 ESTABLISHED） | 被改写了远端端点的 DNS-over-TCP flow | — |
| `127.0.0.1:5xxxx → 127.0.0.1:7890`（约 13 条 ESTABLISHED） | 被接管的浏览器 flow 的上游连接（FlClash 的系统代理端口） | — |
| `198.18.0.1:x → 8.8.8.8:53` / `198.18.0.2:53`（CLOSE_WAIT） | 第一轮 TCP DNS 探测留下的上游连接，本地地址是 FlClash 的 `utun4` 地址 | — |

### 18.2 helper 共享日志时间线

`/Library/Logs/com.adguard.mac.adguard/Adguard-shared.log`（96 行）：

| 时间 | 事件 |
|---|---|
| 20:39:17 | `maybeRunPacTunHelpers()`：偏好里没有系统启动时间 → 保存 `1795138502`；`Helper resumed with name …helper.xpc`；`XPCGate resumed with name …helper.xpcgate`；`Helper 2633 has been initialized`；`(Helper_Removal) No app info in KeyChain. Cancel starting initial removal monitoring.` |
| 20:39:42 | `(RemovalMonitor) New monitored path is /Applications/Adguard.app`；主应用注册 `Logging` / `SendCrashes` / `BrowserAPI` 端点 |
| 20:40:23 | `(CertUtils) Deleting certs from system keychain by name: Adguard Personal CA` → "could not be found in the keychain"（安装前的清理，此时还没有证书） |
| 20:40:26 / 20:40:32 | 主应用登记 `SystemExtensionSync:2025/04/02` 端点，以及 `5D2B2996-…`、`F467023F-…` 两个 bootstrap 端点（协议 ID 每次启动现生成，所以是两个不同的 UUID，12.6） |
| 20:40:xx | 扩展注册 `ANAppNameXpcListenerBootstrapProtoId`、`ANAppNameXpcListenerExBootstrapProtoId`；查找并找到 `Logging`、`SystemExtensionSync` 与两个 UUID 协议的端点 |
| 20:41:04 | 短命进程（pid 2336）找到 `BrowserAPI:2023/03/30` 端点——按 16.3 的结论应是 `adguard-nm` |
| 常驻 | 日志每 5.5 分钟检查一次轮转 |

### 18.3 黑盒探测汇总

| 探测 | 结果 | 解释 |
|---|---|---|
| `dig` UDP / TCP → 系统 DNS `198.18.0.2`，查 `doubleclick.net` | `0.0.0.0` / `::`，TTL 3600，不带 EDNS | AdGuard 接管并阻断（7.6） |
| `dig` TCP → `8.8.8.8:53` | `0.0.0.0`，TTL 3600 | 放行范围以外的 TCP 全被接管，53 端口对 `dig` 这种名单外进程同样按 DNS 处理 |
| `dig` UDP → `1.1.1.1` / `8.8.8.8` | fake-IP `198.18.3.x` | 不在 NE 规则内，由 FlClash 的 TUN 接手 |
| `dig` → 路由器 `192.168.31.1` | `0.0.0.0`，TTL 10，带 EDNS | 局域网在放行范围内，是路由器自己的过滤 |
| `curl https://example.com/` | 真实证书（Cloudflare TLS Issuing ECC CA 3），HTTP/2 | `curl` 不在"要过滤的应用"名单里，HTTPS 不被中间人 |
| `curl https://www.google-analytics.com/analytics.js` | `Connected to … (::) port 443` 后无 TLS 输出 | DNS 返回 `::`，客户端去连本机 `[::]:443`（13.6） |
| `GET / HTTP/1.1` + `Host: localhost` → `127.0.0.1:63264` | 被转发到本机 80 端口上的另一个 Web 应用（返回它的 404） | 代理端口按 Host 连本地目标 |
| 同上，`Host: 192.168.31.8` | AdGuard 的 `502 Bad Gateway` 页面（"blocking-pages v1.2.15"，171,670 B） | 【推断】连不上目标时返回的错误页 |
| 同上，`Host: example.com` / `neverssl.com`、绝对 URI 请求、`CONNECT` | 8 秒内无任何应答 | 不是开放代理 |
| 用局域网地址 `192.168.31.8` 连 `63264` | 连通 | 监听在所有网卡，且防火墙关闭 |
| `GET / HTTP/1.1` → `127.0.0.1:63263` | `400 Bad request`、`Access-Control-Allow-Origin: *`、`Cross-Origin-Resource-Policy: cross-origin`、正文 `invalid request` | Local API 对未知路径的应答（15.6） |
| `GET /?type=is-filtered&url=example.org&sn=0` → `127.0.0.1:63263` | `400`，正文 `invalid request` | 签名不对的命令被拒 |
| `GET /cert.cer` → `127.0.0.1:63263` | `200`，`Content-Type: application/x-x509-ca-cert`，812 B | 免鉴权下发根证书（只记了状态与长度，没有保存内容） |
| `GET /cert` → `127.0.0.1:63263` | `200`，171,580 B | 证书安装页 |

### 18.4 与 FlClash、路由器的共存

- **DNS**：系统全局 DNS 是 FlClash 的 fake-IP `198.18.0.2` / `fdfe:dcba:9876::2`。AdGuard 的 NE 规则把它列为"系统 DNS 服务器地址"并接管发往它的 UDP 53，应答要么是自己的阻断应答，要么是经上游（也就是 FlClash）拿到的 fake-IP。两层过滤叠在一起，但各自独立。
- **TCP**：浏览器走系统代理 `127.0.0.1:7890`（FlClash），所以浏览器 flow 的原始目标其实是本机的 FlClash。AdGuard 接管这些 flow 之后，向 `127.0.0.1:7890` 新建上游连接——这就是扩展进程里那十几条到 7890 的连接。再往外走就进了 FlClash 的 TUN。这一段是对观察结果的解释，没有逐行确认（10.2）。
- **路由器 `192.168.31.1`**：在放行的局域网网段里，发往它的流量不经过 AdGuard；它自己也在过滤 DNS（`doubleclick.net` → `0.0.0.0`，TTL 10）。

## 附录 A　方法与工具

| 步骤 | 工具 |
|---|---|
| 目录树、文件大小 | `find`、`ls`、`du` |
| Mach-O 依赖与架构 | `otool -L`、`lipo -info` |
| 签名、entitlements、provisionprofile | `codesign -d --entitlements`、`codesign -dvvv`、`security cms -D` |
| plist / JSON 资源 | `plutil`、`plistlib`、`jq` |
| 证书 | `security find-certificate -p` + `openssl x509` |
| 字符串与字面量 | `strings` + perl 过滤 |
| 反编译 | IDA Pro 9.5 idalib（Hex-Rays），批量脚本 `~/.rea/tools/idalib-batch.py`；全量导出脚本 `idalib-dump.py`、检索脚本（`dq.py`、`dqswift.py`、`machosv.py`、`objc-classes.py` 等）和本文档的构建管线（`md-html/`）也都保存在 `~/.rea/tools/` |
| 全量反编译与检索（第二轮） | 用 idalib 把 16 个二进制的每个函数都导出成伪代码（约 16.9 万个函数、585 万行），配一份"地址 / 大小 / 行号 / 函数名"的 TSV 索引；再写几个小脚本按函数名、地址、正则检索，并把 Swift 字符串字面量标注回伪代码 |
| 读数据区里的常量表 | 自写脚本按 Mach-O 段表把地址换算成文件偏移，读出 `(指针, 长度)` 数组或原始字符串（15.6 的路由表、13.4 的回退域名、16.1 的签名要求都是这样从二进制里直接读的） |
| 运行期套接字 | `netstat -anv -p tcp/udp`（非 root 也能看到进程列，列名是 `名字:pid`）；`lsof` 以普通用户身份看不到 root 进程的套接字 |
| 本机状态 | `systemextensionsctl list`、`scutil --dns`、`scutil --proxy`、`launchctl`、`ps`、`sysctl kern.boottime`、`socketfilterfw --getglobalstate` |
| DNS 探测 | `dig`（随机子域保证未缓存） |
| HTTP 探测 | `curl -sv`、`nc`（向代理端口和 Local API 端口发原始请求） |

## 附录 B　规则库中带 `$network` 修饰符的 IP 规则（去重 684 条）

格式：`规则    # 所在过滤器 ID`。`@@` 开头的是放行规则。

~~~~~
/139.45.197.24\d/$network    # 2
/193.200.64.24:/$network    # 1,23
/62.76.25.2(7|8)/$network    # 1,23
1.0.218.230$network    # 250,259
1.14.61.188$network    # 249
100.20.104.229$network    # 250,259
100.20.13.49$network    # 250,259
100.28.19.138$network    # 250,259
103.155.214.207$network    # 250,259
103.167.92.73$network    # 250,259
103.169.90.205$network    # 250,259
103.174.102.240$network    # 250,259
103.19.128.222$network    # 250,259
103.224.182.210$network    # 2
103.224.182.251$network    # 250,259
103.233.216.77$network    # 250,259
103.29.182.53$network    # 250,259
103.67.200.64$network    # 250,259
104.128.199.228$network    # 250,259
104.155.51.226:443$network    # 2
104.206.252.90$network    # 250,259
104.21.82.132$network    # 250,259
106.86.172.194$network    # 250,259
107.148.45.21$network    # 2
107.161.189.164$network    # 250,259
107.173.176.183$network    # 250,259
108.170.31.123$network    # 250,259
108.170.52.156$network    # 250,259
108.61.242.65$network    # 250,259
108.61.99.63$network    # 250,259
108.62.157.10$network    # 250,259
109.201.135.46$network    # 250,259
109.206.163.112$network    # 250,259
109.206.163.116$network    # 250,259
109.206.168.16$network    # 250,259
109.206.168.17$network    # 250,259
109.206.175.252$network    # 250,259
109.206.175.85$network    # 250,259
109.206.176.75$network    # 250,259
109.206.181.2$network    # 250,259
109.206.191.198$network    # 250,259
109.230.237.116$network    # 250,259
110.167.64.171$network    # 250,259
110.241.119.159$network    # 250,259
110.89.11.167$network    # 250,259
110.89.59.135$network    # 250,259
110.89.8.126$network    # 250,259
111.224.199.91$network    # 250,259
112.252.132.185$network    # 250,259
112.27.124.108$network    # 250,259
112.30.110.58$network    # 250,259
112.30.4.52$network    # 250,259
112.31.211.135$network    # 250,259
113.116.89.1$network    # 250,259
113.233.215.135$network    # 250,259
114.38.176.185$network    # 250,259
115.194.38.143$network    # 250,259
115.204.119.237$network    # 250,259
115.50.110.163$network    # 250,259
115.50.2.119$network    # 250,259
115.52.17.123$network    # 250,259
115.52.240.69$network    # 250,259
115.55.54.234$network    # 250,259
115.56.137.49$network    # 250,259
115.56.169.134$network    # 250,259
115.56.31.133$network    # 250,259
115.59.197.46$network    # 250,259
116.17.210.157$network    # 250,259
116.179.138.68$network    # 250,259
117.196.49.21$network    # 250,259
117.198.240.157$network    # 250,259
118.75.87.102$network    # 250,259
119.102.7.115$network    # 250,259
119.113.248.74$network    # 250,259
119.179.84.145$network    # 250,259
119.183.146.191$network    # 250,259
119.250.236.122$network    # 250,259
120.12.138.133$network    # 250,259
120.4.141.185$network    # 250,259
121.61.48.170$network    # 250,259
122.159.29.192$network    # 250,259
122.192.106.84$network    # 250,259
122.192.177.176$network    # 250,259
122.6.254.201$network    # 250,259
123.10.224.135$network    # 250,259
123.10.225.196$network    # 250,259
123.10.65.201$network    # 250,259
123.110.176.246$network    # 250,259
124.163.130.175$network    # 250,259
124.91.237.188$network    # 250,259
125.106.63.93$network    # 250,259
125.120.13.184$network    # 250,259
125.43.211.184$network    # 250,259
125.44.43.45$network    # 250,259
125.47.205.109$network    # 250,259
125.47.243.187$network    # 250,259
13.140.171.211$network    # 250,259
13.248.148.254$network    # 250,259
132.148.220.142$network    # 249,250,259
134.122.115.190$network    # 250,259
134.209.136.174$network    # 250,259
138.128.161.250$network    # 250,259
138.128.161.251$network    # 250,259
138.128.161.252$network    # 250,259
138.128.161.253$network    # 250,259
138.68.252.54$network    # 250,259
139.28.37.49$network    # 250,259
139.45.195.9$network    # 250,259
139.45.197.106$network    # 250,259
139.45.197.151$network    # 2
139.45.197.152$network    # 2
139.45.197.153$network    # 2
139.45.197.154$network    # 2
139.45.197.167$network    # 250,259
139.45.197.168$network    # 250,259
139.45.197.236$network    # 250,259
139.45.197.239$network    # 250,259
139.45.197.244$network    # 250,259
139.45.197.245$network    # 250,259
139.45.197.249$network    # 250,259
139.99.239.47$network    # 250,259
139.99.254.243$network    # 250,259
139.99.254.244$network    # 250,259
139.99.254.245$network    # 250,259
139.99.254.246$network    # 250,259
141.8.226.34$network    # 250,259
142.147.98.208$network    # 250,259
142.250.185.244:80$network,app=com.mobond.mindicator    # 11
144.76.0.242$network    # 250,259
144.76.1.130$network    # 250,259
146.19.169.98$network    # 250,259
146.19.169.99$network    # 250,259
146.19.248.143$network    # 250,259
146.59.240.191$network    # 250,259
146.70.78.43$network    # 250,259
147.135.16.27$network    # 250,259
147.135.253.55$network    # 250,259
147.93.63.211$network    # 250,259
149.30.232.154$network    # 250,259
15.197.244.48$network    # 250,259
15.204.140.239$network    # 250,259
15.204.160.216$network    # 250,259
151.236.60.142$network    # 250,259
151.243.18.53$network    # 250,259
151.77.100.133$network    # 250,259
153.3.3.226$network    # 250,259
154.199.255.184$network    # 2
154.204.32.99$network    # 250,259
154.223.16.232$network    # 250,259
156.245.23.49$network    # 250,259
157.90.183.248$network    # 2
157.90.33.79$network    # 250,259
157.90.71.190$network    # 250,259
158.222.7.116$network    # 250,259
158.222.7.83$network    # 250,259
158.247.212.220$network    # 250,259
158.94.209.86$network    # 250,259
158.94.209.87$network    # 250,259
158.94.209.88$network    # 250,259
158.94.209.89$network    # 249,250,259
158.94.209.90$network    # 250,259
159.148.186.228$network    # 250,259
159.223.137.164$network    # 250,259
159.89.10.102$network    # 250,259
160.202.163.100$network    # 250,259
162.19.71.16$network    # 250,259
162.241.124.200$network    # 250,259
162.241.194.206$network    # 249
163.125.31.46$network    # 250,259
163.172.41.31$network    # 250,259
163.179.168.44$network    # 250,259
165.227.168.212$network    # 250,259
165.231.251.197$network    # 250,259
165.231.4.90$network    # 250,259
167.235.163.216$network    # 250,259
167.71.252.38$network    # 250,259
167.99.196.225$network    # 249
167.99.249.47$network    # 250,259
168.90.205.46$network    # 250,259
171.112.177.90$network    # 250,259
171.35.161.209$network    # 250,259
171.37.29.87$network    # 250,259
171.40.0.127$network    # 250,259
171.80.219.160$network    # 250,259
172.232.7.47$network    # 250,259
172.234.216.100$network    # 250,259
172.237.146.46$network    # 250,259
172.240.108.68$network    # 2,250,259
172.240.108.76$network    # 2,250,259
172.240.108.84$network    # 2,250,259
172.240.127.234$network    # 2,250,259
172.240.253.132$network    # 2,250,259
172.240.41.129$network    # 250,259
172.240.41.32$network    # 250,259
172.240.41.33$network    # 250,259
172.240.41.64$network    # 250,259
172.240.41.65$network    # 250,259
172.240.41.96$network    # 250,259
172.240.41.97$network    # 250,259
172.245.1.36$network    # 250,259
172.245.1.38$network    # 250,259
172.255.6.107$network    # 250,259
172.255.6.147$network    # 250,259
172.255.6.219$network    # 250,259
172.255.6.225$network    # 250,259
172.67.158.57$network    # 250,259
172.88.199.9$network    # 250,259
173.208.96.42$network    # 250,259
173.208.96.43$network    # 250,259
173.208.96.44$network    # 250,259
173.208.96.45$network    # 250,259
173.208.96.46$network    # 250,259
173.239.53.20$network    # 250,259
173.255.194.134$network    # 250,259
175.0.95.85$network    # 250,259
176.111.174.118$network    # 250,259
176.113.115.191$network    # 250,259
176.117.68.141$network    # 250,259
178.128.142.109$network    # 250,259
178.162.203.202$network    # 250,259
178.162.203.211$network    # 250,259
178.162.203.226$network    # 250,259
178.162.217.107$network    # 250,259
178.238.235.145$network    # 250,259
178.63.248.53$network    # 250,259
178.63.5.120$network    # 250,259
18.142.131.147$network    # 250,259
18.202.86.139$network    # 250,259
182.116.104.6$network    # 250,259
182.117.231.182$network    # 250,259
182.121.191.201$network    # 250,259
182.121.8.240$network    # 250,259
182.122.196.203$network    # 250,259
182.122.252.69$network    # 250,259
182.123.141.17$network    # 250,259
182.59.69.21$network    # 250,259
183.15.90.156$network    # 250,259
183.188.192.55$network    # 250,259
183.92.123.145$network    # 250,259
185.100.157.222$network    # 250,259
185.106.94.139$network    # 250,259
185.107.74.103$network    # 250,259
185.107.74.69$network    # 250,259
185.149.120.161$network    # 250,259
185.149.120.163$network    # 250,259
185.149.120.173$network    # 2,250,259
185.149.120.175$network    # 250,259
185.155.184.57$network    # 250,259
185.155.184.98$network    # 250,259
185.155.186.24$network    # 250,259
185.158.250.239$network    # 250,259
185.169.99.112$network    # 250,259
185.176.220.31$network    # 250,259
185.196.9.214$network    # 250,259
185.196.9.222$network    # 250,259
185.216.143.121$network    # 2
185.243.56.167$network    # 250,259
185.246.188.124$network    # 2,250,259
185.246.188.125$network    # 2,250,259
185.38.149.111$network    # 250,259
185.53.177.50$network    # 250,259
185.53.177.51$network    # 250,259
185.53.177.52$network    # 250,259
185.53.177.53$network    # 250,259
185.53.177.54$network    # 250,259
185.53.178.50$network    # 250,259
185.53.178.51$network    # 250,259
185.53.178.52$network    # 250,259
185.53.178.53$network    # 250,259
185.53.178.54$network    # 250,259
185.56.234.205$network    # 250,259
185.68.16.189$network    # 250,259
185.7.99.190$network    # 250,259
185.87.148.199$network    # 250,259
188.120.50.98$network    # 250,259
188.42.129.108$network    # 250,259
188.42.129.116$network    # 250,259
188.42.141.100$network    # 250,259
188.42.141.92$network    # 250,259
188.72.219.35$network    # 250,259
188.72.219.36^$network    # 2
190.238.183.5$network    # 250,259
191.96.224.140$network    # 250,259
192.142.110.10$network    # 250,259
192.142.110.11$network    # 250,259
192.142.110.7$network    # 250,259
192.142.110.8$network    # 250,259
192.142.110.9$network    # 250,259
192.169.69.25$network    # 250,259
192.186.132.66$network    # 250,259
192.186.156.13$network    # 250,259
192.186.156.14$network    # 250,259
192.186.156.27$network    # 250,259
192.186.156.3$network    # 250,259
192.186.156.8$network    # 250,259
192.243.59.12$network    # 2,250,259
192.243.59.13$network    # 2,250,259
192.243.59.20$network    # 2,250,259
192.243.61.225$network    # 2,250,259
192.243.61.227$network    # 2,250,259
192.3.110.170$network    # 250,259
192.3.194.242$network    # 250,259
193.124.185.42$network    # 250,259
193.143.1.214$network    # 249,250,259
193.143.1.217$network    # 249,250,259
193.143.1.45$network    # 249,250,259
193.188.192.196$network    # 250,259
193.200.64.20$network    # 1,23
193.200.64.30$network    # 2
193.200.64.31$network    # 2
193.200.65.61$network    # 2
193.200.65.61^$network    # 1,23
193.29.12.90$network    # 250,259
193.32.161.58$network    # 250,259
193.32.161.61$network    # 250,259
193.32.161.62$network    # 250,259
193.32.161.63$network    # 250,259
193.34.144.235$network    # 250,259
193.37.152.80$network    # 250,259
194.110.247.242$network    # 250,259
194.180.36.92$network    # 250,259
194.180.36.93$network    # 250,259
194.180.36.94$network    # 250,259
194.180.36.95$network    # 250,259
194.180.36.96$network    # 250,259
194.63.140.103$network    # 2,250,259
194.63.143.61$network    # 2,250,259
194.63.143.96$network    # 2,250,259
194.87.138.20$network    # 250,259
195.201.253.130$network    # 250,259
195.201.253.131$network    # 250,259
195.201.92.254$network    # 250,259
195.242.152.122$network    # 249
196.196.153.151$network    # 250,259
196.242.16.29$network    # 250,259
196.245.152.139$network    # 250,259
198.12.86.90$network    # 250,259
198.134.116.17$network    # 250,259
198.134.116.30$network    # 250,259
198.199.120.251$network    # 250,259
198.23.198.110$network    # 2
198.23.255.14$network    # 250,259
198.251.82.186$network    # 250,259
198.58.118.167$network    # 250,259
199.168.185.4$network    # 250,259
199.59.243.222$network    # 250,259
202.12.80.74$network    # 250,259
203.188.171.156$network    # 250,259
205.185.126.200$network    # 250,259
206.119.178.163$network    # 250,259
206.54.181.250$network    # 1,23
207.148.44.179$network    # 224
208.88.225.116$network    # 250,259
208.88.225.117$network    # 250,259
208.88.225.119$network    # 250,259
208.91.189.203$network    # 250,259
208.91.196.46$network    # 250,259
209.141.51.49$network    # 250,259
209.74.107.131$network    # 250,259
212.117.190.201$network    # 2
212.117.190.202$network    # 2
212.117.190.210$network    # 2
212.117.190.211$network    # 2
212.117.190.212$network    # 2
212.117.190.213$network    # 2
212.129.11.38$network    # 250,259
212.129.3.145$network    # 250,259
212.129.6.248$network    # 250,259
212.192.241.72$network    # 250,259
212.224.107.120$network    # 249
212.27.60.108$network    # 249,250,259
212.83.189.206$network    # 250,259
212.83.189.252$network    # 250,259
212.83.190.41$network    # 250,259
213.202.211.30$network    # 250,259
213.202.211.38$network    # 250,259
213.209.143.119$network    # 250,259
213.227.145.147$network    # 250,259
213.227.149.208$network    # 250,259
213.227.149.211$network    # 250,259
213.227.149.216$network    # 250,259
216.21.13.14$network    # 250,259
216.21.13.15$network    # 250,259
216.245.211.18$network    # 250,259
216.245.216.178$network    # 250,259
216.245.216.179$network    # 250,259
216.245.216.180$network    # 250,259
216.245.216.181$network    # 250,259
216.245.216.182$network    # 250,259
216.246.30.80$network    # 250,259
216.246.30.81$network    # 250,259
216.246.30.82$network    # 250,259
216.246.30.83$network    # 250,259
216.246.30.84$network    # 250,259
217.145.226.0$network    # 250,259
219.155.105.98$network    # 250,259
219.155.26.50$network    # 250,259
219.157.21.37$network    # 250,259
221.208.4.56$network    # 250,259
222.142.183.194$network    # 250,259
223.29.226.200$network    # 250,259
23.109.82.144$network    # 250,259
23.109.82.41$network    # 250,259
23.109.82.43$network    # 250,259
23.109.82.65$network    # 250,259
23.109.82.66$network    # 250,259
23.109.87.169$network    # 250,259
23.109.87.207$network    # 250,259
23.109.87.208$network    # 250,259
23.111.31.137$network    # 250,259
23.111.88.207$network    # 250,259
23.170.252.196$network    # 250,259
23.229.68.43$network    # 250,259
23.229.68.44$network    # 250,259
23.229.68.45$network    # 250,259
23.229.68.46$network    # 250,259
23.229.68.47$network    # 250,259
23.229.69.124$network    # 250,259
23.229.70.48$network    # 250,259
23.81.64.183$network    # 250,259
23.82.169.37$network    # 250,259
23.82.169.38$network    # 250,259
23.82.169.39$network    # 250,259
23.82.169.40$network    # 250,259
23.82.169.41$network    # 250,259
23.94.26.138$network    # 250,259
23.94.86.123$network    # 250,259
2600:1f18:43d1:2a02:169f:dcbb:85f9:3c56$network    # 250,259
2600:1f18:43d1:2a02:b6ee:327b:545e:e578$network    # 250,259
2600:1f18:43d1:2a02:c3bd:35f3:da0a:4041$network    # 250,259
2600:1f18:43d1:2a02:c6f9:e151:e2e1:732d$network    # 250,259
2600:1f18:43d1:2a04:ee05:261e:d408:7ba1$network    # 250,259
2600:1f1c:57F:b502:dd8:9588:11e6:282$network    # 250,259
2600:3c06::f03c:95ff:fed9:ce5e$network    # 250,259
2600:3c06::f03c:95ff:fedc:7282$network    # 250,259
2604:2dc0:100:4ed8::$network    # 250,259
2604:2dc0:104:da00::$network    # 250,259
2604:9e00:1:129::2:b10$network    # 250,259
2606:4700:3033::6815:5644$network    # 250,259
27.194.115.185$network    # 250,259
27.206.181.208$network    # 250,259
27.213.60.53$network    # 250,259
27.220.253.78$network    # 250,259
27.222.220.164$network    # 250,259
27.40.101.191$network    # 250,259
27.45.103.240$network    # 250,259
27.45.119.22$network    # 250,259
27.45.14.109$network    # 250,259
27.47.73.159$network    # 250,259
2a00:1178:1:4b::e$network    # 250,259
2a00:8860:10d:1::2:b01$network    # 250,259
2a01:4f8:2201:388a::2$network    # 250,259
2a01:4f8:c0:2343::2$network    # 250,259
2a01:4f8:c0:2a5c::1$network    # 250,259
2a01:4f8:c0:33d8::1$network    # 250,259
2a01:4f8:e0:19cb::1$network    # 250,259
2a02:128:7:4910::2$network    # 250,259
2a02:128:7:4931::2$network    # 250,259
2a02:128:7:4966::2$network    # 250,259
2a02:128:7:5241::2$network    # 250,259
2a02:128:7:5427::2$network    # 250,259
2a02:128:7:5905::2$network    # 250,259
2a02:128:7:5940::3$network    # 250,259
2a02:1668:1034::2$network    # 250,259
2a02:26f0:1700:11::b856:6790$network    # 250,259
2a02:b48:207:1::2$network    # 250,259
2a02:b48:207:1::3$network    # 250,259
2a02:b48:207:1::6$network    # 250,259
2a02:b48:207:1::7$network    # 250,259
2a02:b48:207:1::8$network    # 250,259
2a14:2d81:0:27::1$network    # 250,259
3.216.243.46$network    # 250,259
3.220.51.12$network    # 250,259
3.226.8.132$network    # 250,259
3.231.116.86$network    # 250,259
3.231.137.120$network    # 250,259
3.33.130.190$network    # 250,259
31.220.27.134$network    # 250,259
34.110.179.148$network    # 250
34.117.199.78$network    # 250,259
34.195.224.242$network    # 250,259
34.200.46.148$network    # 250,259
34.201.22.10$network    # 250,259
34.204.214.165$network    # 250,259
34.230.160.215$network    # 250,259
34.80.59.191$network    # 250,259
35.168.147.213$network    # 250,259
35.175.38.64$network    # 250,259
35.194.188.37$network    # 250,259
35.244.133.240$network    # 250
35.71.155.166$network    # 250,259
37.0.10.83$network    # 250,259
37.1.223.231$network    # 250,259
37.34.176.37$network    # 250,259
37.48.80.112$network    # 250,250,259,259
38.180.96.244$network    # 249,250,259
39.65.72.211$network    # 250,259
39.68.172.210$network    # 250,259
39.80.147.239$network    # 250,259
39.81.117.73$network    # 250,259
39.81.68.45$network    # 250,259
39.83.80.247$network    # 250,259
42.235.183.74$network    # 250,259
42.238.151.197$network    # 250,259
42.53.240.249$network    # 250,259
43.100.125.58$network    # 250,259
43.128.142.70$network    # 250,259
43.157.122.86$network    # 250,259
43.157.46.83$network    # 250,259
43.159.140.215$network    # 250,259
43.162.119.45$network    # 250,259
43.164.196.209$network    # 250,259
44.223.210.42$network    # 250,259
44.228.230.225$network    # 250,259
44.236.213.34$network    # 250,259
45.136.49.35$network    # 250,259
45.148.120.171$network    # 250,259
45.148.120.80$network    # 250,259
45.150.108.213$network    # 250,259
45.150.34.21$network    # 250,259
45.202.32.3$network    # 250,259
45.224.171.130$network    # 250,259
45.33.18.44$network    # 250,259
45.33.2.79$network    # 250,259
45.33.20.235$network    # 250,259
45.33.23.183$network    # 250,259
45.33.30.197$network    # 250,259
45.5.209.75$network    # 250,259
45.56.79.23$network    # 250,259
45.79.19.196$network    # 250,259
45.8.92.138$network    # 250,259
45.82.68.79^$network    # 1,23
45.87.249.13$network    # 250,259
45.90.109.196$network    # 250,259
45.90.58.90$network    # 250,259
45.95.169.115$network    # 250,259
46.101.81.149$network    # 250,259
47.76.132.29$network    # 250,259
5.188.62.36$network    # 250,259
5.45.123.44$network    # 250,259
5.79.71.205$network    # 250,259
5.79.71.225$network    # 250,259
5.8.34.26$network    # 250,259
5.8.47.3$network    # 250,259
50.112.124.170$network    # 250,259
51.15.3.223$network    # 250,259
51.178.76.105$network    # 250,259
51.68.87.229$network    # 250,259
51.91.211.94$network    # 250,259
51.91.66.125$network    # 250,259
52.15.34.25$network    # 250,259
52.202.53.245$network    # 250,259
52.204.19.219$network    # 250,259
52.207.126.104$network    # 250,259
52.216.146.90$network    # 249
52.24.156.12$network    # 250,259
52.25.6.134$network    # 250,259
52.53.243.52$network    # 250,259
52.72.216.6$network    # 250,259
52.9.43.57$network    # 250,259
54.174.156.141$network    # 250,259
54.204.83.105$network    # 250,259
54.205.83.61$network    # 250,259
54.209.22.226$network    # 250,259
54.210.193.115$network    # 250,259
54.219.218.169$network    # 250,259
54.225.185.110$network    # 250,259
54.229.21.199:3480$network    # 2
54.237.193.255$network    # 250,259
54.246.248.134:3480$network    # 2
54.36.118.105$network    # 250,259
54.37.5.34$network    # 250,259
54.85.113.62$network    # 250,259
54.91.125.197$network    # 250,259
57.128.71.215$network    # 2,250,259
58.249.74.79$network    # 250,259
59.47.187.147$network    # 250,259
60.13.60.19$network    # 250,259
60.16.255.36$network    # 250,259
60.7.133.200$network    # 250,259
61.52.79.32$network    # 250,259
61.52.8.62$network    # 250,259
61.52.97.35$network    # 250,259
61.52.99.109$network    # 250,259
62.122.168.42$network    # 250,259
62.210.11.203$network    # 250,259
62.210.6.153$network    # 250,259
62.210.7.209$network    # 250,259
62.210.9.92$network    # 250,259
62.76.25.27^$network    # 1,23
62.76.25.28^$network    # 1,23
63.33.119.172$network    # 250,259
64.28.236.188$network    # 250,259
66.85.156.85$network    # 250,259
66.85.156.86$network    # 250,259
68.197.33.124$network    # 250,259
69.16.230.226$network    # 250,259
69.162.70.109$network    # 250,259
69.162.80.56$network    # 250,259
69.172.200.185$network    # 250,259
69.49.231.244$network    # 250,259
69.64.49.203$network    # 250,259
69.64.52.249$network    # 250,259
72.11.130.164$network    # 250,259
72.11.130.170$network    # 250,259
72.11.130.171$network    # 250,259
72.11.130.173$network    # 250,259
72.11.130.174$network    # 250,259
72.14.178.174$network    # 250,259
72.14.185.43$network    # 250,259
72.51.127.213$network    # 250,259
72.9.157.254$network    # 250,259
74.119.239.234$network    # 249
74.208.27.239$network    # 250,259
76.223.15.82$network    # 250,259
77.220.214.153$network    # 250,259
77.91.96.188$network    # 250,259
78.36.32.242$network    # 250,259
79.133.46.252$network    # 250,259
79.143.181.251$network    # 250,259
8.8.4.4^$network,app=com.zhiliaoapp.musically|com.zhiliao.musically.livewallpaper|com.ss.android.ugc.aweme    # 11
8.8.8.8^$network,app=com.zhiliaoapp.musically|com.zhiliao.musically.livewallpaper|com.ss.android.ugc.aweme    # 11
82.147.85.156$network    # 250,259
85.159.213.158$network    # 249,250,259
85.17.31.122$network    # 250,259
85.17.31.152$network    # 250,259
85.17.31.82$network    # 250,259
85.17.80.16$network    # 250,259
85.239.33.9$network    # 250,259
87.120.254.39$network    # 250,259
88.208.22.1$network    # 250,259
88.214.50.173$network    # 250,259
88.255.216.16$network    # 250,259
91.121.67.60$network    # 250,259
91.195.240.12$network    # 250,259
91.202.233.143$network    # 250,259
91.204.226.224$network    # 2
91.212.166.16$network    # 250,259
91.229.23.200$network    # 250,259
91.240.118.172$network    # 250,259
91.241.19.38$network    # 250,259
91.243.121.19$network    # 250,259
92.204.160.240$network    # 250,259
92.42.104.146$network    # 249
93.93.51.223$network    # 250,259
94.130.167.163$network    # 7
94.130.185.237$network    # 250,259
94.130.186.231$network    # 250,259
94.130.197.238$network    # 250,259
94.156.232.201$network    # 250,259
94.156.64.129$network    # 250,259
94.156.65.204$network    # 249
94.232.249.235$network    # 250,259
94.232.249.61$network    # 250,259
94.232.249.69$network    # 250,259
94.232.249.75$network    # 250,259
94.237.103.119$network    # 250,259
94.237.84.54$network    # 250,259
94.237.93.242$network    # 250,259
94.237.99.118$network    # 250,259
95.168.170.165$network    # 250,259
95.181.157.36$network    # 250,259
95.181.172.204$network    # 250,259
95.211.229.247$network    # 250,259
95.211.26.202$network    # 250,259
95.214.26.78$network    # 250,259
95.85.89.98$network    # 250,259
96.126.123.244$network    # 250,259
96.47.230.67$network    # 250,259
96.47.230.68$network    # 250,259
96.47.230.69$network    # 250,259
96.47.230.70$network    # 250,259
@@127.0.0.1:10111$network    # 2
@@178.248.233.239$network    # 2
@@185.88.236.76:443$network    # 2
@@185.88.236.77:443$network    # 2
@@212.103.68.8:443$network    # 2
@@5.148.189.203:443$network    # 2
@@5.148.189.204:443$network    # 2
@@5.148.189.205:443$network    # 2
@@77.88.21.122$network,app=ru.yandex.rasp    # 11
@@77.88.21.73$network,app=ru.yandex.rasp    # 11
||103.179.189.35^$network    # 2
||88.208.46.222^$network    # 2
~~~~~

## 附录 C　规则库中全部 IP 目标（去重 2,462 个）

<details>
<summary>展开查看</summary>

~~~~~
0.0.0.0, 0.0.0.1, 1.0.218.230, 1.1.1.1, 1.14.61.188, 1.61.203.231, 1.92.101.221, 1.92.136.152
1.94.221.183, 1.95.51.146, 2.26.252.72, 2.27.203.59, 2.27.248.149, 2.54.81.12, 2.54.85.90, 2.54.89.92
2.54.238.31, 2.55.81.169, 2.55.126.179, 2.56.10.3, 2.57.122.121, 2.136.63.232, 2.136.203.189, 2.187.248.206
3.33.130.190, 3.37.104.109, 3.216.243.46, 3.220.51.12, 3.226.8.132, 3.231.116.86, 3.231.137.120, 5.8.34.26
5.8.47.3, 5.26.174.234, 5.35.124.133, 5.42.33.36, 5.45.79.15, 5.45.86.39, 5.45.123.44, 5.45.126.35
5.61.55.143, 5.63.157.201, 5.79.71.205, 5.79.71.225, 5.83.134.80, 5.89.102.77, 5.148.189.203, 5.148.189.204
5.148.189.205, 5.149.184.170, 5.165.228.242, 5.188.62.36, 5.250.157.166, 8.8.4.4, 8.8.8.8, 8.131.63.6
8.138.96.41, 8.153.207.91, 8.163.15.89, 8.211.13.146, 8.218.138.77, 8.219.85.120, 8.219.108.63, 8.219.155.47
8.219.169.170, 8.219.201.139, 8.219.210.218, 8.219.215.66, 8.219.239.117, 8.219.241.116, 8.222.160.231, 8.222.179.91
8.222.247.229, 13.71.2.244, 13.140.171.211, 13.248.148.254, 14.142.209.198, 14.161.6.225, 14.224.205.246, 15.197.244.48
15.204.140.239, 15.204.160.216, 18.142.131.147, 18.176.47.246, 18.202.86.139, 18.228.7.109, 23.81.64.183, 23.82.169.37
23.82.169.38, 23.82.169.39, 23.82.169.40, 23.82.169.41, 23.83.67.164, 23.83.114.131, 23.94.26.138, 23.94.86.123
23.94.145.112, 23.95.228.20, 23.109.82.41, 23.109.82.43, 23.109.82.44, 23.109.82.65, 23.109.82.66, 23.109.82.74
23.109.82.104, 23.109.82.119, 23.109.82.144, 23.109.82.173, 23.109.82.222, 23.109.87.14, 23.109.87.15, 23.109.87.42
23.109.87.47, 23.109.87.71, 23.109.87.74, 23.109.87.101, 23.109.87.118, 23.109.87.123, 23.109.87.127, 23.109.87.139
23.109.87.169, 23.109.87.170, 23.109.87.182, 23.109.87.192, 23.109.87.207, 23.109.87.208, 23.109.87.213, 23.109.87.217
23.109.121.125, 23.109.121.254, 23.109.150.101, 23.109.150.208, 23.109.150.253, 23.109.170.19, 23.109.170.60, 23.109.170.198
23.109.170.212, 23.109.170.228, 23.109.170.241, 23.109.170.255, 23.109.248.14, 23.109.248.20, 23.109.248.29, 23.109.248.125
23.109.248.129, 23.109.248.130, 23.109.248.135, 23.109.248.139, 23.109.248.149, 23.109.248.174, 23.109.248.183, 23.109.248.229
23.109.248.247, 23.111.31.137, 23.111.88.207, 23.132.164.15, 23.132.164.72, 23.140.244.57, 23.170.252.196, 23.172.112.215
23.195.91.195, 23.224.89.2, 23.224.199.74, 23.224.199.96, 23.229.68.43, 23.229.68.44, 23.229.68.45, 23.229.68.46
23.229.68.47, 23.229.69.124, 23.229.70.48, 23.231.151.252, 23.238.39.247, 23.239.12.230, 24.37.71.230, 24.234.159.5
27.24.87.31, 27.25.71.38, 27.37.102.186, 27.37.231.85, 27.40.101.191, 27.44.144.143, 27.44.145.53, 27.44.145.227
27.44.147.91, 27.44.147.208, 27.44.147.214, 27.45.14.109, 27.45.103.240, 27.45.119.22, 27.47.73.159, 27.72.159.162
27.96.228.235, 27.125.169.235, 27.147.225.2, 27.156.139.134, 27.193.51.129, 27.194.115.185, 27.202.112.18, 27.205.158.224
27.206.181.208, 27.209.84.150, 27.210.89.227, 27.210.169.183, 27.213.60.53, 27.215.110.113, 27.215.121.8, 27.215.176.193
27.215.182.212, 27.219.118.7, 27.219.186.191, 27.220.121.135, 27.220.253.78, 27.222.220.164, 31.0.222.123, 31.0.241.65
31.14.252.148, 31.55.236.199, 31.56.209.11, 31.56.209.73, 31.56.209.86, 31.57.184.249, 31.129.2.46, 31.173.70.100
31.184.194.114, 31.186.54.111, 31.204.128.150, 31.220.3.140, 31.220.27.134, 31.222.113.214, 32.219.189.94, 34.27.98.117
34.45.47.180, 34.70.102.215, 34.80.59.191, 34.102.137.201, 34.110.179.148, 34.117.199.78, 34.146.186.175, 34.195.224.242
34.200.46.148, 34.201.22.10, 34.204.214.165, 34.215.155.61, 34.230.160.215, 35.71.155.166, 35.168.147.213, 35.175.38.64
35.194.188.37, 35.232.188.118, 35.244.133.240, 36.36.197.26, 36.50.134.86, 36.64.210.218, 36.66.139.36, 36.66.168.49
36.67.66.178, 36.88.6.203, 36.88.109.138, 36.88.180.115, 36.89.62.19, 36.92.24.250, 36.92.68.241, 36.92.110.187
36.95.137.155, 36.110.15.211, 36.138.125.70, 36.154.188.50, 36.158.34.122, 36.255.97.68, 37.0.10.83, 37.1.201.32
37.1.205.47, 37.1.206.95, 37.1.207.65, 37.1.209.213, 37.1.213.100, 37.1.217.113, 37.1.223.231, 37.16.75.37
37.34.176.37, 37.34.230.9, 37.48.80.112, 37.57.33.51, 37.142.77.163, 37.157.212.138, 37.193.132.190, 37.220.26.135
37.220.26.136, 37.220.26.137, 37.220.36.15, 37.233.63.185, 37.252.66.188, 37.252.69.10, 38.54.37.216, 38.55.99.215
38.180.96.244, 38.180.162.39, 38.242.194.12, 38.242.198.170, 39.65.72.211, 39.68.172.210, 39.73.144.63, 39.74.47.172
39.74.101.68, 39.75.161.67, 39.80.147.239, 39.81.37.15, 39.81.68.45, 39.81.117.73, 39.83.80.247, 39.86.250.41
39.87.37.204, 39.88.129.230, 39.88.227.19, 39.90.144.65, 39.100.33.142, 39.105.223.127, 40.160.135.244, 41.78.75.186
41.87.80.123, 41.160.234.219, 41.162.188.251, 41.190.69.6, 41.219.187.180, 42.4.97.14, 42.4.127.9, 42.5.9.216
42.5.16.160, 42.6.56.231, 42.6.79.147, 42.6.101.155, 42.7.100.85, 42.7.122.114, 42.7.200.212, 42.52.20.56
42.52.192.164, 42.52.233.42, 42.53.2.94, 42.53.12.33, 42.53.240.249, 42.54.110.21, 42.55.12.91, 42.55.37.26
42.55.71.61, 42.56.140.178, 42.57.20.190, 42.57.42.2, 42.57.180.68, 42.57.184.73, 42.57.202.127, 42.57.246.110
42.59.247.94, 42.85.120.118, 42.85.134.168, 42.85.162.250, 42.85.165.214, 42.86.53.125, 42.86.75.61, 42.86.117.7
42.87.145.61, 42.87.210.20, 42.177.29.94, 42.177.163.57, 42.178.31.252, 42.178.220.88, 42.179.97.86, 42.180.78.75
42.224.77.32, 42.224.88.202, 42.224.120.224, 42.224.145.69, 42.225.63.96, 42.227.203.38, 42.230.34.249, 42.230.132.102
42.231.174.164, 42.231.232.118, 42.231.251.190, 42.232.227.88, 42.234.165.238, 42.235.183.74, 42.237.253.32, 42.238.130.61
42.238.151.197, 42.238.241.44, 42.238.248.174, 42.239.78.50, 42.239.159.114, 42.239.224.109, 42.239.255.151, 43.100.125.58
43.128.142.70, 43.132.12.146, 43.132.13.252, 43.134.2.126, 43.134.178.58, 43.156.0.130, 43.156.7.24, 43.157.46.83
43.157.122.86, 43.159.37.67, 43.159.39.69, 43.159.140.215, 43.162.119.45, 43.164.196.209, 43.226.39.44, 43.228.157.73
43.229.20.42, 43.230.44.36, 43.240.156.118, 43.249.54.246, 44.208.147.17, 44.223.210.42, 44.228.85.26, 44.228.230.225
44.236.213.34, 45.5.209.75, 45.8.92.138, 45.13.186.37, 45.32.105.134, 45.33.2.79, 45.33.18.44, 45.33.20.235
45.33.23.183, 45.33.30.197, 45.56.79.23, 45.66.228.93, 45.74.3.24, 45.74.31.151, 45.76.122.186, 45.77.254.180
45.79.19.196, 45.82.68.79, 45.87.249.13, 45.90.58.90, 45.90.109.196, 45.95.169.115, 45.112.126.123, 45.118.79.103
45.125.44.137, 45.129.231.1, 45.135.194.96, 45.135.194.116, 45.136.49.35, 45.137.201.81, 45.141.56.28, 45.144.52.239
45.148.120.80, 45.148.120.171, 45.148.148.31, 45.148.148.89, 45.150.34.21, 45.150.108.213, 45.163.85.239, 45.177.32.104
45.183.184.74, 45.186.210.138, 45.198.224.88, 45.198.224.102, 45.198.224.131, 45.202.32.3, 45.207.157.28, 45.224.171.130
45.231.145.15, 45.234.234.14, 45.236.116.198, 46.8.158.80, 46.8.158.94, 46.8.158.101, 46.10.44.157, 46.19.140.40
46.101.81.149, 46.105.62.117, 46.141.62.238, 46.151.56.42, 46.151.182.111, 46.151.182.131, 46.151.182.159, 46.151.182.208
46.163.181.104, 46.166.167.16, 46.175.139.20, 46.216.199.241, 46.236.65.12, 46.236.65.19, 46.236.65.106, 46.236.65.235
46.236.65.252, 46.250.54.75, 47.49.114.179, 47.76.71.217, 47.76.132.29, 47.76.159.198, 47.84.123.75, 47.89.173.214
47.100.0.249, 47.102.102.45, 47.104.31.7, 47.104.96.89, 47.105.36.109, 47.105.74.195, 47.115.37.164, 47.120.32.72
47.120.34.30, 47.121.138.211, 47.121.184.138, 47.201.14.128, 47.212.193.38, 47.236.28.220, 47.236.51.52, 47.236.70.102
47.236.122.72, 47.236.146.147, 47.237.167.249, 47.239.127.71, 47.242.66.123, 47.243.78.246/12, 47.245.84.42, 47.245.89.183
47.245.99.183, 47.245.111.51, 49.51.43.12, 49.204.232.47, 49.205.173.192, 49.232.126.36, 50.7.161.20, 50.17.161.250
50.43.160.231, 50.65.169.30, 50.112.124.170, 51.15.3.223, 51.68.87.229, 51.77.227.96, 51.77.227.97, 51.77.227.98
51.77.227.99, 51.77.227.100, 51.77.227.101, 51.77.227.102, 51.77.227.103, 51.79.124.111, 51.89.115.13, 51.89.187.136
51.89.187.137, 51.89.187.138, 51.89.187.139, 51.89.187.140, 51.89.187.141, 51.89.187.142, 51.89.187.143, 51.91.66.125
51.91.211.94, 51.178.76.105, 51.178.195.171, 51.195.115.102, 51.255.46.245, 52.9.43.57, 52.15.34.25, 52.20.22.249
52.24.156.12, 52.25.6.134, 52.53.243.52, 52.72.216.6, 52.87.215.72, 52.202.53.245, 52.204.19.219, 52.207.126.104
52.210.16.150, 52.216.146.90, 52.248.41.253, 54.36.118.105, 54.37.5.34, 54.85.113.62, 54.91.125.197, 54.169.80.245
54.174.156.141, 54.204.83.105, 54.205.83.61, 54.209.22.226, 54.210.193.115, 54.219.218.169, 54.222.186.106, 54.224.107.126
54.225.185.110, 54.229.21.199, 54.237.193.255, 54.246.248.134, 57.128.71.215, 58.22.19.96, 58.37.101.152, 58.47.111.79
58.49.210.250, 58.98.230.152, 58.145.168.170, 58.182.146.104, 58.205.218.4, 58.208.147.148, 58.216.207.82, 58.249.74.79
59.3.45.42, 59.47.187.147, 59.56.110.227, 59.58.114.244, 59.96.140.120, 59.96.142.1, 59.97.249.134, 59.110.9.189
59.110.28.230, 59.180.138.228, 60.7.133.200, 60.13.60.19, 60.13.84.124, 60.16.255.36, 60.18.37.74, 60.18.101.216
60.18.212.26, 60.18.213.171, 60.22.8.194, 60.22.23.50, 60.22.51.222, 60.23.193.169, 60.23.236.153, 60.23.239.109
60.184.122.182, 60.190.139.164, 60.211.46.158, 60.217.161.244, 61.10.2.86, 61.52.8.62, 61.52.79.32, 61.52.97.35
61.52.99.43, 61.52.99.109, 61.53.73.21, 61.53.88.238, 61.53.132.141, 61.54.43.231, 61.54.182.188, 61.69.169.69
61.137.150.107, 61.156.171.18, 61.160.215.114, 61.162.131.138, 61.166.61.44, 61.183.16.127, 61.184.10.103, 61.238.223.97
61.244.254.110, 62.56.225.99, 62.60.226.140, 62.76.25.2, 62.76.25.27, 62.76.25.28, 62.122.96.124, 62.122.168.42
62.197.62.195, 62.210.6.153, 62.210.7.209, 62.210.9.92, 62.210.11.203, 62.212.73.45, 63.33.119.172, 63.245.153.71
64.28.236.188, 64.89.160.48, 64.89.160.96, 64.89.160.97, 64.89.160.185, 64.89.161.130, 64.89.161.187, 64.89.163.22
64.89.163.63, 64.89.163.224, 64.176.85.4, 64.224.17.115, 64.234.95.70, 65.49.44.84, 65.99.181.12, 65.109.238.16
66.29.129.111, 66.71.242.67, 66.71.242.68, 66.71.242.69, 66.71.242.70, 66.71.249.146, 66.85.156.85, 66.85.156.86
66.116.196.142, 66.116.243.130, 66.185.26.66, 66.196.62.177, 66.228.52.30, 67.177.204.82, 67.228.151.70, 67.230.186.41
68.107.218.106, 68.148.10.182, 68.195.40.192, 68.197.33.124, 68.224.70.241, 68.226.36.150, 69.16.230.226, 69.46.43.35
69.48.143.20, 69.49.231.244, 69.64.49.203, 69.64.52.249, 69.75.168.226, 69.162.70.109, 69.162.80.56, 69.169.99.158
69.172.200.185, 70.45.151.28, 70.86.24.120, 70.95.233.160, 70.166.118.40, 70.190.199.152, 71.198.110.126, 72.9.157.254
72.11.130.164, 72.11.130.170, 72.11.130.171, 72.11.130.173, 72.11.130.174, 72.14.178.174, 72.14.185.43, 72.51.127.213
72.132.64.183, 74.55.82.102, 74.62.255.234, 74.113.234.62, 74.119.239.234, 74.194.191.52, 74.208.27.239, 75.125.41.29
75.144.208.234, 76.53.38.126, 76.76.195.174, 76.94.199.139, 76.130.209.104, 76.223.15.82, 77.46.170.18, 77.53.231.107
77.79.160.210, 77.88.21.73, 77.88.21.122, 77.89.245.118, 77.91.96.188, 77.91.202.130, 77.105.142.75, 77.162.125.199
77.171.119.16, 77.172.14.72, 77.211.28.150, 77.220.214.153, 77.226.241.197, 77.237.29.219, 77.238.209.82, 77.240.38.12
77.247.178.41, 78.20.115.5, 78.25.123.5, 78.26.81.99, 78.26.180.129, 78.36.11.185, 78.36.32.242, 78.38.123.220
78.46.19.203, 78.46.107.144, 78.138.126.253, 78.140.32.219, 78.140.134.198, 78.140.149.216, 78.153.140.16, 78.160.205.52
79.1.229.42, 79.106.74.167, 79.124.8.44, 79.125.117.123, 79.133.46.252, 79.143.181.251, 80.11.25.16, 80.11.36.4
80.14.38.66, 80.24.87.77, 80.28.228.106, 80.94.92.128, 80.110.37.104, 80.147.155.189, 80.249.6.118, 81.12.157.98
81.16.242.236, 81.16.247.81, 81.16.249.96, 81.22.42.232, 81.42.247.62, 81.42.249.132, 81.45.183.125, 81.133.96.61
81.227.54.149, 81.229.105.156, 81.230.148.181, 81.236.234.16, 82.22.23.132, 82.65.122.176, 82.77.57.16, 82.102.74.238
82.114.178.6, 82.114.181.233, 82.114.200.50, 82.139.95.202, 82.146.62.232, 82.147.85.156, 82.148.194.54, 82.156.56.214
83.136.210.173, 83.149.17.194, 83.168.69.95, 83.217.16.24, 83.219.1.198, 83.222.115.150, 83.233.56.26, 83.233.104.113
84.86.236.173, 84.200.33.163, 84.236.147.129, 84.243.234.56, 85.12.205.35, 85.15.114.111, 85.17.31.82, 85.17.31.122
85.17.31.152, 85.17.76.181, 85.17.80.16, 85.25.72.70, 85.105.125.15, 85.114.133.62, 85.128.114.72, 85.130.160.219
85.137.54.178, 85.140.44.96, 85.159.213.158, 85.187.82.120, 85.203.4.64, 85.215.226.225, 85.239.33.9, 86.89.95.77
86.106.101.159, 86.106.155.155, 87.97.161.106, 87.120.254.39, 87.138.104.129, 87.199.203.53, 87.227.140.66, 87.230.55.113
87.236.176.142, 87.247.202.34, 87.249.142.126, 88.8.20.75, 88.28.218.163, 88.42.84.136, 88.85.75.147, 88.85.77.92
88.86.246.233, 88.88.191.25, 88.115.204.4, 88.116.62.226, 88.135.26.83, 88.150.149.92, 88.180.236.68, 88.190.74.159
88.208.22.1, 88.208.46.222, 88.214.50.173, 88.255.216.16, 89.35.233.220, 89.121.250.206, 89.184.185.198, 89.231.14.137
90.8.83.87, 90.8.145.102, 90.63.192.161, 90.180.227.121, 90.224.208.190, 90.228.239.131, 91.92.34.63, 91.92.82.180
91.92.242.236, 91.116.142.114, 91.121.67.60, 91.137.217.64, 91.147.91.21, 91.188.254.62, 91.189.183.211, 91.195.240.12
91.197.122.35, 91.202.233.143, 91.204.154.197, 91.204.226.224, 91.207.192.31, 91.208.197.43, 91.212.166.16, 91.224.92.16
91.229.23.200, 91.230.121.24, 91.231.190.163, 91.240.118.172, 91.240.165.44, 91.241.19.38, 91.241.60.117, 91.243.121.19
92.42.104.146, 92.66.30.68, 92.118.39.62, 92.127.156.174, 92.150.82.148, 92.203.169.41, 92.204.160.240, 92.248.175.43
93.39.215.44, 93.43.53.67, 93.55.251.246, 93.82.169.218, 93.88.74.236, 93.93.51.223, 93.116.56.78, 93.118.112.68
93.126.1.30, 93.182.76.169, 93.182.77.20, 94.19.130.58, 94.26.90.90, 94.28.39.38, 94.43.139.153, 94.76.156.101
94.130.167.163, 94.130.185.237, 94.130.186.231, 94.130.197.238, 94.156.64.129, 94.156.65.204, 94.156.166.84, 94.156.232.201
94.203.254.14, 94.232.249.61, 94.232.249.69, 94.232.249.75, 94.232.249.235, 94.237.84.54, 94.237.93.242, 94.237.99.118
94.237.103.119, 94.251.5.51, 95.43.75.2, 95.43.76.100, 95.47.248.146, 95.54.82.154, 95.62.202.150, 95.85.89.98
95.93.227.58, 95.154.194.17, 95.155.243.196, 95.158.175.214, 95.168.170.165, 95.170.113.242, 95.170.116.28, 95.170.119.100
95.181.157.36, 95.181.172.204, 95.211.26.202, 95.211.125.226, 95.211.229.247, 95.214.26.78, 95.230.215.65, 95.237.154.159
95.255.114.11, 96.11.145.107, 96.47.230.67, 96.47.230.68, 96.47.230.69, 96.47.230.70, 96.62.71.5, 96.62.71.22
96.66.24.241, 96.125.189.7, 96.126.123.244, 98.36.141.73, 98.70.13.131, 98.103.171.36, 98.197.230.147, 99.118.215.24
100.20.13.49, 100.20.104.229, 100.28.19.138, 101.23.121.201, 101.23.127.18, 101.35.56.7, 101.43.49.183, 101.59.79.119
101.74.154.151, 101.108.6.212, 101.126.11.168, 101.200.193.211, 101.200.220.118, 102.23.89.5, 102.53.15.18, 102.68.74.45
102.212.61.41, 102.216.105.81, 102.220.160.93, 102.220.160.142, 102.220.161.39, 102.220.163.170, 103.8.164.18, 103.19.128.222
103.29.182.53, 103.36.80.114, 103.41.167.237, 103.59.134.98, 103.67.200.64, 103.68.95.197, 103.70.114.35, 103.78.81.106
103.90.206.87, 103.101.81.142, 103.101.85.165, 103.101.85.173, 103.106.250.161, 103.116.190.93, 103.125.163.10, 103.152.100.5
103.155.214.207, 103.163.119.220, 103.164.117.74, 103.164.200.170, 103.167.92.73, 103.168.67.55, 103.169.90.205, 103.170.217.170
103.172.221.97, 103.173.173.98, 103.174.102.240, 103.179.189.35, 103.179.240.227, 103.193.179.78, 103.204.13.68, 103.205.253.251
103.206.139.61, 103.209.67.34, 103.217.215.238, 103.224.182.210, 103.224.182.251, 103.226.124.232, 103.226.249.227, 103.231.13.161
103.233.216.77, 103.240.211.121, 103.245.10.51, 103.245.237.10, 103.247.164.242, 104.21.82.132, 104.128.199.228, 104.155.51.226
104.199.8.250, 104.206.252.90, 105.186.199.209, 105.187.30.24, 105.224.56.184, 105.225.25.165, 106.14.58.169, 106.15.6.205
106.15.183.184, 106.40.243.83, 106.54.220.107, 106.54.223.106, 106.86.172.194, 106.225.235.90, 106.254.250.98, 107.128.101.219
107.148.45.21, 107.161.189.164, 107.172.206.125, 107.173.176.183, 107.175.82.242, 107.175.88.71, 107.175.91.154, 107.180.89.159
107.198.40.184, 108.61.99.63, 108.61.166.232, 108.61.242.65, 108.62.157.10, 108.163.251.91, 108.170.31.123, 108.170.52.156
108.170.136.155, 109.25.123.70, 109.69.79.44, 109.74.204.206, 109.87.223.241, 109.92.143.90, 109.108.84.121, 109.123.233.251
109.160.87.2, 109.163.231.44, 109.193.105.79, 109.201.135.46, 109.206.163.112, 109.206.163.116, 109.206.168.16, 109.206.168.17
109.206.175.85, 109.206.175.252, 109.206.176.75, 109.206.181.2, 109.206.191.198, 109.207.216.197, 109.207.217.114, 109.230.237.116
109.235.7.1, 109.236.44.237, 109.236.44.241, 109.236.46.199, 109.236.92.205, 109.238.87.111, 109.248.59.27, 110.42.232.120
110.89.8.126, 110.89.11.167, 110.89.59.135, 110.93.143.144, 110.167.64.171, 110.186.230.140, 110.227.197.204, 110.241.119.159
111.14.169.186, 111.59.254.165, 111.74.21.155, 111.75.255.103, 111.90.150.10, 111.90.150.149, 111.90.159.132, 111.179.174.242
111.185.171.111, 111.224.199.91, 111.235.143.155, 112.4.110.22, 112.4.110.28, 112.4.110.42, 112.27.124.108, 112.30.4.52
112.30.110.58, 112.31.211.135, 112.82.137.139, 112.109.210.146, 112.198.130.140, 112.198.194.175, 112.198.195.68, 112.198.238.18
112.225.100.68, 112.225.105.182, 112.229.244.155, 112.246.23.237, 112.248.81.107, 112.248.102.140, 112.248.114.87, 112.248.252.138
112.252.132.185, 113.45.17.8, 113.45.253.80, 113.105.248.169, 113.116.89.1, 113.160.251.236, 113.206.97.32, 113.221.76.194
113.230.23.74, 113.230.24.226, 113.231.199.231, 113.231.217.129, 113.231.230.20, 113.231.232.203, 113.233.215.135, 113.236.36.200
113.236.142.253, 113.238.103.56, 113.238.173.112, 113.238.229.213, 113.239.65.72, 113.239.103.119, 113.254.36.153, 114.7.20.38
114.31.8.22, 114.38.176.185, 114.55.101.133, 114.55.106.136, 114.129.49.131, 114.132.77.127, 114.226.200.81, 114.227.61.86
114.227.63.225, 114.227.64.135, 114.239.44.32, 114.242.100.72, 115.28.114.149, 115.48.149.27, 115.49.29.100, 115.49.31.210
115.50.2.119, 115.50.91.72, 115.50.110.163, 115.50.202.231, 115.50.217.205, 115.52.17.123, 115.52.68.113, 115.52.188.61
115.52.240.69, 115.55.54.234, 115.55.240.176, 115.56.31.133, 115.56.137.49, 115.56.169.134, 115.57.82.253, 115.57.229.125
115.57.245.249, 115.59.197.46, 115.59.228.174, 115.61.17.142, 115.61.111.244, 115.62.157.255, 115.62.215.189, 115.63.8.20
115.96.229.130, 115.127.68.162, 115.159.149.113, 115.178.100.190, 115.190.250.28, 115.194.38.143, 115.204.119.237, 116.3.202.164
116.17.210.157, 116.58.51.90, 116.58.62.74, 116.72.16.185, 116.90.225.193, 116.90.236.250, 116.136.142.2, 116.138.106.90
116.138.107.83, 116.138.218.96, 116.139.178.34, 116.139.186.161, 116.139.221.175, 116.140.7.177, 116.171.106.3, 116.179.138.68
116.202.190.126, 116.205.168.247, 116.207.223.13, 117.26.72.241, 117.26.227.112, 117.60.146.16, 117.63.188.199, 117.72.181.104
117.82.160.238, 117.85.190.91, 117.102.208.80, 117.157.17.194, 117.196.49.21, 117.198.240.157, 117.216.139.127, 117.223.143.76
117.240.155.245, 117.245.138.57, 117.254.84.212, 118.25.68.152, 118.27.3.82, 118.69.157.212, 118.70.244.17, 118.71.250.6
118.75.87.102, 118.178.133.241, 118.179.121.235, 118.179.144.202, 118.179.203.50, 118.189.172.141, 118.212.35.175, 118.219.11.202
118.250.1.203, 118.253.80.15, 119.91.141.214, 119.99.250.231, 119.102.7.115, 119.113.248.74, 119.114.62.34, 119.115.254.82
119.116.35.92, 119.117.173.221, 119.117.251.43, 119.165.89.154, 119.179.30.73, 119.179.84.145, 119.183.102.216, 119.183.146.191
119.192.128.163, 119.193.158.215, 119.206.216.132, 119.250.236.122, 120.4.141.185, 120.12.138.133, 120.26.166.249, 120.28.68.44
120.28.135.254, 120.28.137.87, 120.28.153.108, 120.28.160.164, 120.28.167.203, 120.28.192.219, 120.28.194.130, 120.28.195.142
120.28.195.161, 120.28.215.36, 120.46.12.14, 120.76.143.184, 120.77.79.42, 120.77.237.174, 120.79.64.164, 120.84.212.9
120.84.212.131, 120.84.212.143, 120.84.214.178, 120.84.214.205, 120.84.215.56, 120.132.57.41, 120.193.219.210, 121.1.138.245
121.6.210.123, 121.43.104.75, 121.61.48.170, 121.101.79.178, 121.184.128.134, 121.202.142.68, 121.202.153.132, 121.202.196.93
121.202.204.227, 121.202.208.107, 121.202.208.193, 121.202.208.237, 121.202.209.31, 121.202.209.46, 121.202.211.217, 121.229.202.198
122.6.254.201, 122.159.29.192, 122.165.240.3, 122.170.8.40, 122.170.110.131, 122.179.136.112, 122.192.106.84, 122.192.177.176
122.201.25.95, 122.235.142.205, 123.5.14.37, 123.5.126.3, 123.7.221.183, 123.7.241.249, 123.10.65.201, 123.10.69.247
123.10.203.32, 123.10.224.135, 123.10.225.196, 123.12.25.193, 123.12.173.255, 123.12.225.135, 123.12.234.153, 123.12.244.201
123.13.30.219, 123.13.83.188, 123.14.40.123, 123.14.84.27, 123.14.145.195, 123.14.210.153, 123.57.51.183, 123.57.250.154
123.97.76.148, 123.110.176.246, 123.117.136.97, 123.129.32.65, 123.129.133.185, 123.132.181.11, 123.143.141.75, 123.148.143.61
123.153.38.114, 123.161.90.221, 123.173.109.117, 123.189.176.51, 123.189.205.161, 123.190.16.227, 123.232.43.185, 123.233.198.83
123.249.20.250, 124.6.167.113, 124.6.167.121, 124.6.169.54, 124.44.3.74, 124.67.254.109, 124.91.237.188, 124.123.123.15
124.129.119.149, 124.132.130.96, 124.163.130.175, 124.163.212.119, 124.223.105.161, 124.234.0.3, 125.42.32.7, 125.42.126.60
125.43.211.184, 125.44.43.45, 125.44.46.94, 125.45.67.122, 125.46.198.146, 125.47.205.109, 125.47.243.187, 125.106.63.93
125.120.13.184, 125.166.42.29, 125.253.125.72, 126.23.203.236, 127.0.0.1, 129.0.120.134, 129.152.20.82, 129.159.135.190
130.0.43.154, 130.12.180.212, 130.12.181.99, 130.12.182.19, 130.61.147.74, 130.162.240.8, 130.185.193.208, 130.204.154.237
132.148.78.83, 132.148.220.142, 132.247.103.239, 132.255.192.122, 133.130.120.21, 134.122.115.190, 134.122.137.206, 134.122.189.74
134.122.189.79, 134.122.189.98, 134.209.136.174, 134.249.141.119, 136.233.149.66, 137.175.73.220, 138.36.2.110, 138.68.252.54
138.122.43.76, 138.128.161.250, 138.128.161.251, 138.128.161.252, 138.128.161.253, 138.219.58.34, 139.28.37.49, 139.45.195.9
139.45.197.24, 139.45.197.106, 139.45.197.151, 139.45.197.152, 139.45.197.153, 139.45.197.154, 139.45.197.167, 139.45.197.168
139.45.197.236, 139.45.197.239, 139.45.197.244, 139.45.197.245, 139.45.197.249, 139.99.120.222, 139.99.239.47, 139.99.254.243
139.99.254.244, 139.99.254.245, 139.99.254.246, 139.159.233.200, 139.196.111.118, 139.198.15.223, 140.238.229.80, 141.8.226.34
141.98.82.232, 141.134.214.217, 141.147.43.219, 141.155.36.213, 142.91.159.107, 142.91.159.127, 142.91.159.136, 142.91.159.139
142.91.159.146, 142.91.159.147, 142.91.159.164, 142.91.159.169, 142.91.159.179, 142.91.159.220, 142.91.159.223, 142.91.159.244
142.147.98.208, 142.250.185.244, 143.20.154.42, 143.244.184.39, 144.2.111.169, 144.6.87.144, 144.6.89.62, 144.31.30.228
144.31.167.1, 144.76.0.242, 144.76.1.130, 144.172.71.105, 144.217.58.192, 146.0.42.82, 146.19.169.98, 146.19.169.99
146.19.248.143, 146.59.223.83, 146.59.240.191, 146.66.164.51, 146.70.78.43, 147.45.116.134, 147.93.63.211, 147.135.16.27
147.135.253.55, 148.113.205.94, 149.13.77.20, 149.30.232.154, 149.56.24.226, 149.62.200.106, 149.106.141.136, 149.255.10.46
150.95.27.35, 150.158.25.244, 150.187.25.242, 150.251.113.186, 151.77.100.133, 151.232.136.83, 151.236.60.142, 151.236.247.230
151.237.4.20, 151.242.30.165, 151.243.18.53, 151.243.24.225, 152.32.240.167, 152.42.178.130, 152.230.111.46, 153.3.3.226
153.37.77.156, 153.56.180.69, 153.122.138.236, 154.7.80.158, 154.68.30.214, 154.73.64.24, 154.83.85.63, 154.84.212.18
154.126.186.59, 154.199.255.184, 154.204.32.99, 154.223.16.232, 154.223.128.222, 155.2.213.252, 155.138.220.70, 156.200.99.139
156.233.32.123, 156.245.23.49, 156.246.93.156, 156.251.11.121, 157.10.63.251, 157.90.33.79, 157.90.71.190, 157.90.183.248
157.185.170.200, 158.69.120.31, 158.94.209.86, 158.94.209.87, 158.94.209.88, 158.94.209.89, 158.94.209.90, 158.222.7.83
158.222.7.116, 158.247.208.115, 158.247.212.220, 158.255.83.39, 158.255.83.206, 158.255.83.235, 159.89.10.102, 159.100.22.89
159.112.183.71, 159.148.186.228, 159.196.16.186, 159.223.137.164, 159.250.122.151, 160.16.86.134, 160.119.66.18, 160.119.66.206
160.202.163.100, 161.97.70.5, 161.97.106.129, 162.19.71.16, 162.215.130.152, 162.215.218.82, 162.215.218.94, 162.241.124.200
162.241.194.206, 162.252.214.4, 163.125.31.46, 163.142.78.62, 163.142.93.231, 163.142.95.133, 163.172.41.31, 163.179.168.44
164.90.210.228, 164.126.129.225, 164.132.74.156, 164.160.41.10, 165.73.108.6, 165.154.184.75, 165.227.168.212, 165.231.4.90
165.231.251.197, 166.62.7.206, 166.147.146.187, 167.71.252.38, 167.99.31.227, 167.99.71.200, 167.99.196.225, 167.99.249.47
167.206.10.148, 167.235.163.216, 167.250.158.32, 168.90.205.46, 168.121.168.84, 168.138.162.78, 170.55.7.234, 170.84.133.234
170.84.134.172, 170.210.81.101, 170.210.81.104, 170.254.10.219, 171.35.161.209, 171.37.29.87, 171.38.149.69, 171.40.0.127
171.80.219.160, 171.83.60.127, 171.112.177.90, 172.67.158.57, 172.88.199.9, 172.96.189.153, 172.105.241.146, 172.174.102.157
172.232.7.47, 172.234.216.100, 172.236.108.48, 172.237.146.46, 172.240.41.32, 172.240.41.33, 172.240.41.64, 172.240.41.65
172.240.41.96, 172.240.41.97, 172.240.41.129, 172.240.108.68, 172.240.108.76, 172.240.108.84, 172.240.127.234, 172.240.253.132
172.245.1.36, 172.245.1.38, 172.245.106.144, 172.255.6.2, 172.255.6.59, 172.255.6.107, 172.255.6.135, 172.255.6.137
172.255.6.139, 172.255.6.140, 172.255.6.147, 172.255.6.150, 172.255.6.152, 172.255.6.199, 172.255.6.217, 172.255.6.219
172.255.6.225, 172.255.6.228, 172.255.6.248, 172.255.6.252, 172.255.6.254, 172.255.103.118, 172.255.103.171, 173.192.147.21
173.208.96.42, 173.208.96.43, 173.208.96.44, 173.208.96.45, 173.208.96.46, 173.231.196.249, 173.239.53.20, 173.249.8.3
173.255.194.134, 174.71.237.86, 174.105.154.212, 174.123.15.43, 174.127.195.66, 174.127.195.98, 175.0.95.85, 175.11.53.167
175.31.228.93, 175.42.54.216, 175.146.7.79, 175.146.242.218, 175.147.156.226, 175.147.231.18, 175.147.248.105, 175.149.111.124
175.150.177.183, 175.151.180.248, 175.151.222.225, 175.160.112.104, 175.165.23.170, 175.165.44.137, 175.165.80.226, 175.165.83.112
175.165.84.138, 175.165.87.154, 175.165.106.206, 175.165.197.135, 175.166.11.6, 175.167.87.144, 175.170.11.184, 175.173.65.210
175.173.92.197, 175.174.15.183, 175.174.40.98, 175.174.99.21, 175.175.27.178, 175.175.197.28, 175.175.239.99, 176.31.68.242
176.65.139.35, 176.65.139.40, 176.65.139.41, 176.65.139.76, 176.65.139.77, 176.65.139.135, 176.65.139.136, 176.65.139.137
176.65.139.140, 176.65.139.151, 176.65.139.155, 176.65.139.157, 176.65.139.160, 176.65.139.166, 176.65.139.168, 176.65.139.169
176.65.139.195, 176.65.139.196, 176.65.139.197, 176.65.139.201, 176.65.139.204, 176.65.139.209, 176.65.139.211, 176.65.139.217
176.65.139.226, 176.65.139.229, 176.65.139.235, 176.65.139.242, 176.65.149.239, 176.77.46.141, 176.106.241.72, 176.111.174.118
176.113.115.191, 176.117.68.141, 176.119.30.88, 176.120.203.230, 176.125.243.211, 176.194.109.14, 176.221.111.222, 177.22.88.133
177.86.229.12, 177.247.2.226, 178.16.52.80, 178.16.52.221, 178.16.53.250, 178.16.54.90, 178.16.54.109, 178.32.140.64
178.61.160.6, 178.63.5.120, 178.63.248.53, 178.74.75.16, 178.128.142.109, 178.132.114.159, 178.132.198.200, 178.151.143.2
178.162.203.202, 178.162.203.211, 178.162.203.226, 178.162.217.107, 178.176.204.240, 178.176.204.250, 178.183.70.63, 178.183.208.134
178.198.246.24, 178.206.171.51, 178.210.83.9, 178.210.214.48, 178.211.135.170, 178.238.235.145, 178.248.233.239, 179.43.189.62
179.51.168.26, 179.60.216.19, 179.63.168.2, 179.214.0.18, 180.76.2.18, 180.76.52.207, 180.76.137.37, 180.76.153.78
180.92.225.138, 180.96.27.85, 180.103.139.206, 180.103.174.195, 180.148.33.24, 180.149.198.22, 180.188.142.1, 180.190.202.146
180.191.16.24, 180.191.40.108, 180.191.49.27, 180.191.228.88, 180.250.160.26, 181.49.47.190, 181.94.245.254, 181.129.177.162
181.129.182.138, 181.143.114.106, 181.211.252.34, 182.23.87.242, 182.52.51.239, 182.59.69.21, 182.72.167.124, 182.73.129.30
182.92.99.95, 182.93.83.124, 182.109.0.22, 182.112.93.63, 182.113.25.83, 182.113.206.3, 182.114.35.23, 182.116.36.138
182.116.49.51, 182.116.49.72, 182.116.104.6, 182.116.112.72, 182.117.31.73, 182.117.231.182, 182.119.221.187, 182.120.46.147
182.121.8.240, 182.121.9.51, 182.121.148.252, 182.121.154.159, 182.121.191.201, 182.121.221.214, 182.122.120.82, 182.122.196.203
182.122.199.178, 182.122.252.69, 182.123.141.17, 182.124.12.142, 182.124.186.9, 182.125.21.125, 182.126.82.136, 182.126.207.149
182.127.0.237, 182.127.64.151, 182.150.59.104, 182.160.102.188, 182.163.114.232, 182.240.194.49, 182.253.115.155, 182.253.115.156
183.15.90.156, 183.48.166.223, 183.83.186.77, 183.92.123.145, 183.102.83.247, 183.129.51.116, 183.188.192.55, 184.106.248.76
184.154.142.242, 184.164.88.220, 184.174.20.150, 184.185.30.182, 185.2.229.122, 185.4.64.128, 185.7.99.190, 185.8.233.160
185.12.78.161, 185.20.19.72, 185.32.179.229, 185.38.149.111, 185.43.16.137, 185.43.17.123, 185.43.45.171, 185.53.177.50
185.53.177.51, 185.53.177.52, 185.53.177.53, 185.53.177.54, 185.53.178.50, 185.53.178.51, 185.53.178.52, 185.53.178.53
185.53.178.54, 185.56.234.205, 185.63.253.247, 185.68.16.189, 185.71.69.198, 185.80.0.36, 185.87.148.199, 185.88.236.76
185.88.236.77, 185.99.135.134, 185.100.157.222, 185.103.130.250, 185.106.94.139, 185.107.74.69, 185.107.74.103, 185.145.131.204
185.147.34.126, 185.147.40.109, 185.149.120.161, 185.149.120.163, 185.149.120.173, 185.149.120.175, 185.152.219.150, 185.155.184.57
185.155.184.98, 185.155.186.24, 185.158.250.239, 185.165.169.108, 185.166.91.145, 185.169.99.112, 185.176.220.31, 185.191.89.120
185.191.89.122, 185.193.38.148, 185.196.9.214, 185.196.9.222, 185.205.226.191, 185.209.162.191, 185.216.143.121, 185.217.95.30
185.224.107.4, 185.233.94.151, 185.236.46.120, 185.242.3.87, 185.243.56.167, 185.246.188.124, 185.246.188.125, 185.253.75.188
186.2.175.5, 186.42.98.2, 186.87.82.140, 186.138.107.5, 186.149.204.12, 186.154.93.81, 186.235.86.129, 187.6.64.32
187.45.95.254, 187.247.242.34, 188.42.84.21, 188.42.84.23, 188.42.84.110, 188.42.84.137, 188.42.84.159, 188.42.84.160
188.42.84.162, 188.42.84.199, 188.42.129.108, 188.42.129.116, 188.42.141.92, 188.42.141.100, 188.44.110.215, 188.58.194.2
188.72.6.218, 188.72.219.35, 188.72.219.36, 188.82.127.68, 188.95.148.167, 188.118.38.161, 188.120.50.98, 188.124.151.9
188.134.8.43, 188.147.175.138, 188.166.182.72, 188.170.32.148, 188.212.158.75, 188.243.36.33, 188.246.178.42, 188.254.255.246
190.2.237.104, 190.12.99.194, 190.104.195.210, 190.104.213.45, 190.108.63.242, 190.113.124.155, 190.183.254.69, 190.185.119.13
190.186.28.36, 190.196.38.77, 190.238.183.5, 191.96.224.140, 192.3.47.188, 192.3.110.170, 192.3.140.105, 192.3.194.242
192.142.110.7, 192.142.110.8, 192.142.110.9, 192.142.110.10, 192.142.110.11, 192.151.218.66, 192.155.93.247, 192.162.199.149
192.162.199.246, 192.162.199.249, 192.168.0.1, 192.168.10.113, 192.169.69.25, 192.169.150.169, 192.176.50.190, 192.186.132.66
192.186.156.3, 192.186.156.8, 192.186.156.13, 192.186.156.14, 192.186.156.27, 192.227.210.190, 192.243.59.12, 192.243.59.13
192.243.59.20, 192.243.61.225, 192.243.61.227, 193.29.12.90, 193.32.161.58, 193.32.161.61, 193.32.161.62, 193.32.161.63
193.32.162.236, 193.34.144.235, 193.37.152.80, 193.90.12.80, 193.106.58.174, 193.111.117.135, 193.124.185.42, 193.135.9.84
193.142.147.230, 193.143.1.45, 193.143.1.214, 193.143.1.217, 193.148.56.155, 193.165.245.46, 193.169.146.186, 193.178.158.57
193.178.158.65, 193.178.158.107, 193.187.101.209, 193.187.101.227, 193.188.192.196, 193.200.64.20, 193.200.64.24, 193.200.64.30
193.200.64.31, 193.200.65.61, 194.26.232.61, 194.59.220.161, 194.63.140.103, 194.63.143.61, 194.63.143.96, 194.87.138.20
194.110.247.242, 194.163.183.129, 194.177.23.34, 194.180.36.92, 194.180.36.93, 194.180.36.94, 194.180.36.95, 194.180.36.96
194.183.186.164, 194.233.68.230, 195.26.97.59, 195.34.91.22, 195.34.102.234, 195.103.203.106, 195.133.60.89, 195.158.88.156
195.158.90.40, 195.178.110.204, 195.201.45.92, 195.201.92.254, 195.201.253.130, 195.201.253.131, 195.211.197.30, 195.242.152.122
195.250.173.158, 196.39.143.113, 196.188.141.17, 196.196.153.151, 196.242.16.29, 196.245.152.139, 196.251.107.186, 196.251.121.142
196.251.121.178, 196.251.121.185, 197.159.1.58, 197.248.25.27, 198.1.195.210, 198.12.86.90, 198.16.64.66, 198.23.177.220
198.23.198.110, 198.23.255.14, 198.58.118.167, 198.105.112.22, 198.134.116.17, 198.134.116.30, 198.166.72.242, 198.199.120.251
198.251.82.186, 199.19.203.46, 199.59.243.222, 199.116.177.156, 199.168.184.115, 199.168.185.4, 199.180.100.185, 200.14.250.72
200.29.120.130, 200.54.221.234, 200.61.163.235, 200.69.219.25, 200.72.40.46, 200.115.102.16, 200.122.211.138, 201.7.16.231
201.16.236.187, 201.94.181.7, 201.159.91.2, 201.182.25.51, 202.1.26.13, 202.3.248.178, 202.3.248.179, 202.4.101.78
202.5.50.108, 202.12.80.74, 202.40.178.238, 202.53.164.46, 202.53.164.90, 202.57.39.2, 202.57.43.234, 202.62.41.165
202.74.75.181, 202.78.201.3, 202.88.234.44, 202.95.11.181, 202.95.11.209, 202.102.26.253, 202.105.196.30, 202.110.70.60
202.129.16.172, 202.131.244.202, 202.139.20.12, 202.148.5.34, 202.148.18.218, 202.148.18.220, 202.148.18.221, 202.148.20.138
202.166.165.60, 202.175.181.210, 203.76.108.6, 203.83.186.62, 203.121.236.145, 203.160.9.182, 203.177.177.85, 203.177.251.31
203.187.227.112, 203.188.171.156, 203.192.211.119, 203.195.121.0, 203.195.121.1, 203.195.121.11, 203.195.121.24, 203.195.121.28
203.195.121.29, 203.195.121.34, 203.195.121.36, 203.195.121.40, 203.195.121.46, 203.195.121.70, 203.195.121.72, 203.195.121.73
203.195.121.74, 203.195.121.103, 203.195.121.119, 203.195.121.134, 203.195.121.184, 203.195.121.195, 203.195.121.209, 203.195.121.217
203.195.121.219, 203.195.121.224, 203.195.121.229, 203.202.232.203, 203.212.222.22, 203.221.8.159, 204.44.69.243, 204.44.92.187
204.194.50.3, 205.185.126.200, 205.209.138.102, 206.54.181.250, 206.119.178.163, 206.189.151.55, 206.209.210.20, 206.214.35.106
206.245.165.5, 207.148.44.179, 207.189.4.110, 208.88.225.116, 208.88.225.117, 208.88.225.119, 208.91.189.203, 208.91.196.46
208.102.160.191, 209.14.28.6, 209.74.107.131, 209.126.103.97, 209.141.51.49, 209.145.51.44, 209.162.229.229, 209.250.2.244
210.16.163.207, 210.40.130.91, 210.71.197.175, 210.91.88.90, 210.208.104.156, 210.208.106.68, 210.208.110.4, 210.208.110.20
210.208.110.21, 210.208.110.42, 210.208.110.51, 210.208.110.130, 210.208.110.147, 210.208.110.172, 210.208.110.221, 210.208.111.26
210.208.111.36, 210.208.111.100, 210.208.111.220, 210.208.116.107, 211.186.82.229, 211.194.20.7, 211.204.100.20, 211.219.49.173
212.3.211.157, 212.27.26.206, 212.27.60.108, 212.32.226.234, 212.47.219.162, 212.54.86.171, 212.73.75.84, 212.83.189.206
212.83.189.252, 212.83.190.41, 212.85.166.12, 212.86.121.238, 212.93.103.10, 212.98.186.8, 212.103.68.8, 212.107.232.167
212.117.186.252, 212.117.190.201, 212.117.190.202, 212.117.190.210, 212.117.190.211, 212.117.190.212, 212.117.190.213, 212.129.3.145
212.129.6.248, 212.129.11.38, 212.156.106.146, 212.192.14.116, 212.192.241.72, 212.224.107.120, 212.224.107.246, 212.232.22.87
213.5.19.99, 213.5.194.56, 213.6.74.138, 213.6.196.230, 213.8.137.51, 213.47.243.57, 213.60.255.191, 213.87.112.128
213.91.236.237, 213.96.13.100, 213.133.100.18, 213.202.211.30, 213.202.211.38, 213.206.98.70, 213.209.143.119, 213.227.145.147
213.227.149.208, 213.227.149.211, 213.227.149.216, 213.232.114.14, 216.9.226.120, 216.18.176.4, 216.21.13.14, 216.21.13.15
216.119.126.23, 216.126.74.218, 216.129.184.213, 216.155.92.203, 216.201.80.197, 216.219.94.112, 216.245.211.18, 216.245.216.178
216.245.216.179, 216.245.216.180, 216.245.216.181, 216.245.216.182, 216.246.30.80, 216.246.30.81, 216.246.30.82, 216.246.30.83
216.246.30.84, 216.249.4.20, 217.60.76.249, 217.60.102.5, 217.60.195.62, 217.60.195.161, 217.60.237.111, 217.75.193.34
217.92.214.15, 217.115.212.126, 217.145.226.0, 217.168.128.146, 217.218.235.202, 218.16.164.47, 218.24.252.208, 218.30.15.193
218.59.14.244, 218.200.94.63, 219.140.4.10, 219.154.182.123, 219.155.26.50, 219.155.105.98, 219.155.203.127, 219.155.234.19
219.156.19.56, 219.156.119.249, 219.157.8.85, 219.157.18.209, 219.157.21.37, 219.157.65.180, 219.157.238.6, 220.83.239.106
220.168.239.21, 220.177.11.230, 220.178.8.154, 220.180.99.71, 220.198.113.11, 220.198.113.126, 220.198.115.115, 220.198.115.233
220.246.34.66, 221.1.225.71, 221.3.87.188, 221.15.9.104, 221.15.94.127, 221.143.49.222, 221.194.101.213, 221.199.194.186
221.202.71.15, 221.202.215.132, 221.203.143.17, 221.203.206.182, 221.208.4.56, 221.235.139.104, 222.112.70.149, 222.127.50.108
222.127.71.33, 222.127.76.40, 222.127.152.103, 222.127.170.84, 222.127.186.27, 222.127.220.233, 222.137.20.110, 222.137.85.203
222.137.250.123, 222.138.78.42, 222.138.101.246, 222.138.116.13, 222.139.35.60, 222.141.133.234, 222.142.183.194, 222.219.74.191
222.220.145.39, 222.239.87.50, 222.252.31.94, 223.10.5.93, 223.29.226.200, 223.76.100.36, 223.82.83.143, 223.83.211.82
223.108.58.13
2600:1f18:43d1:2a02:169f:dcbb:85f9:3c56
2600:1f18:43d1:2a02:b6ee:327b:545e:e578
2600:1f18:43d1:2a02:c3bd:35f3:da0a:4041
2600:1f18:43d1:2a02:c6f9:e151:e2e1:732d
2600:1f18:43d1:2a04:ee05:261e:d408:7ba1
2600:1f1c:57F:b502:dd8:9588:11e6:282
2600:3c06::f03c:95ff:fed9:ce5e
2600:3c06::f03c:95ff:fedc:7282
2604:2dc0:100:4ed8::
2604:2dc0:104:da00::
2604:9e00:1:129::2:b10
2606:4700:3033::6815:5644
2a00:1178:1:4b::e
2a00:8860:10d:1::2:b01
2a01:4f8:2201:388a::2
2a01:4f8:c0:2343::2
2a01:4f8:c0:2a5c::1
2a01:4f8:c0:33d8::1
2a01:4f8:e0:19cb::1
2a02:128:7:4910::2
2a02:128:7:4931::2
2a02:128:7:4966::2
2a02:128:7:5241::2
2a02:128:7:5427::2
2a02:128:7:5905::2
2a02:128:7:5940::3
2a02:1668:1034::2
2a02:26f0:1700:11::b856:6790
2a02:b48:207:1::2
2a02:b48:207:1::3
2a02:b48:207:1::6
2a02:b48:207:1::7
2a02:b48:207:1::8
2a14:2d81:0:27::1
::
::ffff:b2a2:ecde
::ffff:d93c:ed6f
~~~~~

</details>

## 附录 D　复现命令

导出规则库中以 IPv4 字面量为目标的规则（近似统计，约 3.5 千条，与正文的严格分类相差十余条）：

```python
import re
import sqlite3
import sys

# 用法：python3 -I ip-target-rules.py <agflm_standard.db> [<agflm_dns.db> ...]
for db in sys.argv[1:]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    for fid, text in con.execute("SELECT filter_id, rules_text FROM rules_list"):
        for rule in (text or "").split("\n"):
            rule = rule.strip()
            if not rule or rule.startswith(("!", "#", "[")):
                continue
            if re.match(r"[@|/^]*\[?\d+\.\d+\.\d+\.\d+", rule):
                print(fid, rule)
```

查看全局 DNS 键（`ANDnsChange` 读的就是它，AdGuard 据此下发 DNS 服务器地址的 NE 规则）和系统扩展状态：

```sh
printf 'show State:/Network/Global/DNS\n' | scutil
systemextensionsctl list | grep adguard
```

## 附录 E　内置 DNS 提供商的 `sdns://` 标记

| 提供商 | `sdns://` 标记 |
|---|---|
| AdGuard DNS | `sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20` |
| AdGuard DNS Family | `sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNTo1NDQzILgxXdexS27jIKRw3C7Wsao5jMnlhvhdRUXWuMm1AFq6ITIuZG5zY3J5cHQuZmFtaWx5Lm5zMS5hZGd1YXJkLmNvbQ` |
| AdGuard DNS Non-filtering | `sdns://AQMAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t` |
| Cisco OpenDNS | `sdns://AQAAAAAAAAAADjIwOC42Ny4yMjAuMjIwILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ` |
| OpenDNS Family Shield | `sdns://AQEAAAAAAAAADjIwOC42Ny4yMjAuMTIzILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ` |
| Quad9 | `sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0` |
