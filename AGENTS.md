# AGENTS.md

本文件是仓库给代理（AI 与人）的协作约定，当前包含一节：**在 macOS 上用 [Mac.apk](https://github.com/kksimp/Mac.apk) 测试 AdShield 的 Android APK**。

> 本仓库其余约定见 [README.md](./README.md)、[doc/arch-governance/](./doc/arch-governance)、[.github/workflows/ci.yml](./.github/workflows/ci.yml)。

---

## 0. 结论先行（省时间的部分）

- **Mac.apk 能测的**：Android 目标下的原生 UI 渲染、导航、状态机、i18n、主题、纯 Rust 规则引擎（Rule Inspector 判定）、启动速度、崩溃日志。目标机型是 **Apple Silicon Mac**，不需要 Android Studio、不需要 adb、不需要 JDK。
- **Mac.apk 测不了的**：`AdShieldVpnService` 的 TUN 隧道。Mac.apk 在 macOS 上直接实现 Android 应用环境（无模拟器、无 Linux 内核、无 Android 内核网络栈），而 `VpnService` 依赖内核 TUN 路由分发，**预期不可用**。详见 [§6](#6-明确测不了的部分重要)。
- **取舍**：想看隧道/真实 DNS 过滤，用 macOS 原生 `.app`（[`./dev.sh`](./dev.sh) 或 [`./scripts/build-all.sh macos`](./scripts/build-all.sh)）或 Android 真机 + `adb`。Mac.apk 是**无 Android 设备时的 UI/行为验证通道**，不是 `nsh test` 的替代品。

---

## 1. 方案对比：为什么用 Mac.apk

| 通道 | 需要什么 | 本机现状 | 能验证什么 |
| :--- | :--- | :--- | :--- |
| **Mac.apk**（本节主角） | Apple Silicon + macOS ≥ 26.4 + 一个 **arm64** APK | ✅ 可直接用 | Android 目标的 UI/交互/规则引擎，**不含隧道** |
| `nsh test`（CI 同款，headless） | 仅 `nsh` | ✅ nsh 0.7.2 已装 | 逻辑与布局断言，**最快的回归手段，优先跑这个** |
| `nsh dev` / `./dev.sh`（macOS 原生宿主） | 仅 `nsh` | ✅ | macOS 侧代理、DNS、菜单栏、真实过滤 |
| Android Studio AVD | Android Studio + SDK + 模拟器镜像 | ❌ 本机无 adb / 无 JDK | 真隧道（但 ARM 镜像慢） |
| 真机 + `adb` | 手机 + SDK + JDK | ❌ 同上 | **唯一能验证 VpnService 真隧道的路径** |

本机探测结果（2026-12-01）：`arm64`、`macOS 27.2.1 (26B131)`、`nsh 0.7.2`、**无 `adb` / 无 `java` / 无 `ANDROID_HOME`**、Mac.apk 未安装。因此本机当前唯一可行的"装 APK 看界面"路径就是 Mac.apk。

---

## 2. 硬性前提

| 条件 | 要求 | 不满足时的症状 |
| :--- | :--- | :--- |
| CPU | **Apple Silicon**（M 系列）。Intel Mac 不支持，且不会支持 | 无法安装/运行 |
| macOS | **≥ 26.4 (Tahoe) 为硬性下限**（不是"建议"）。macOS 27 需 Mac.apk ≥ v1.0.1702 | 含原生代码的 APK 会**间歇性、误导性地失败**，Mac.apk 会主动拒绝运行原生代码 |
| APK ABI | 必须含 **`arm64-v8a`**（或 `armeabi-v7a`，走 ARM32 重编译）。**不要用 `x86_64` 的 APK** | 启动即失败 |
| 磁盘 | Mac.apk 自身 + runtime ≈ 280 MB；每个 App 约占其 APK 的 **1.5–3×**。本仓库当前 arm64 APK ≈ 51 MB → 每个安装预留 ~80–150 MB | 安装中途失败 |
| 许可 | Mac.apk 为 AGPL-3.0，**使用官方构建免费**；只有再分发修改版才涉及 AGPL 义务 | — |

---

## 3. 一次性安装 Mac.apk（四步）

最新版：<https://github.com/kksimp/Mac.apk/releases/latest>（撰写时 v1.0.2404）。Mac.apk 已由 Apple 签名并公证，正常双击即可打开，无需"右键 → 打开"。

1. 下载 [Releases](https://github.com/kksimp/Mac.apk/releases/latest) 中的磁盘映像（`.dmg`），把 **Mac.apk** 拖进 `/Applications`（`~/Applications` 亦可）。
2. 打开 Mac.apk：得到控制面板（拖放区 + 已安装 App 列表 + 左上角 `Runtime:` 指示）。
3. 点 `Runtime:` 旁边的 **Install**，解包 Android runtime（一次性、无需密码、几秒）。
4. 打开 **Settings（齿轮）→ File types → Make Default**，批准 macOS 弹窗。之后 `.apk / .apkm / .xapk / .apks / .apkx` 都归 Mac.apk。若 `.apk` 仍被别的工具（如 Keka）抢走：Finder 选中任一 `.apk` → `⌘I` → **Open with** 选 Mac.apk → **Change All…**。

> 校验（可选）：`spctl -a -vvv /Applications/Mac.apk` 应显示 notarized / accepted。

---

## 4. 构建一个"Mac.apk 能装"的 arm64 APK

Mac.apk 只需要 arm64 单架构产物；`nsh package` 默认同时打 `arm64-v8a` + `armeabi-v7a`，体积更大、装了也只用得上一个。**先跑一次构建，再单独出 arm64**：

```sh
# 1) Android VPN Service 的 Java 库（nsh.json 的 android.libraries 依赖它，缺了 APK 里就没有 AdShieldVpnService）
./scripts/build-android-vpn-jar.sh

# 2) 只需要 arm64 的 Rust 目标（nsh 会自行交叉编译 JNI .so）
rustup target add arm64-v8a
nsh component add android || true

# 3) 出单架构 APK，产物放 dist/（已在 .gitignore 中）
nsh package --target android --abi arm64-v8a --out dist/android-arm64

# 等价的一步到位（双 ABI，全量）：
./scripts/build-all.sh android
```

产物：`dist/android-arm64/*.apk`；全量构建则落在 [`.nsh/out/`](./.nsh)（同样被 gitignore）。

**装之前先自检**（和 CI 的检查项一致，见 [release.yml](./.github/workflows/release.yml) 的 `package-android`）：

```sh
APK="$(find dist/android-arm64 -maxdepth 2 -name '*.apk' | head -n 1)"

# a) 架构对不对：必须只出现 arm64-v8a，不能有 x86_64
unzip -Z1 "$APK" | grep '^lib/'

# b) VPN 服务进没进 dex（没进就别指望 Android 侧任何 VPN 行为）
for dex in $(unzip -Z1 "$APK" 'classes*.dex'); do
  unzip -p "$APK" "$dex" | strings | grep -F AdShieldVpnService && echo "OK: $dex" && break
done

# c) 记录体积与 hash，方便跟下一次对比
ls -lh "$APK"; shasum -a 256 "$APK"
```

---

## 5. 把 APK 装进 Mac.apk 并启动

三种方式，结果一样（App 最终成为一个真正的 Mac App，出现在 `/Applications` 与 Dock）：

```sh
# 先拿到刚构建出来的 APK（按你实际用的输出目录取其一）
APK="$(find dist/android-arm64 -maxdepth 2 -name '*.apk' | head -n 1)"   # §4 单架构构建
# APK="$(find .nsh/out -maxdepth 1 -name '*.apk' | head -n 1)"           # 或全量构建的产物

# 方式 A：交给默认关联（第 3 节第 4 步之后可用）
open "$APK"

# 方式 B：显式指定用 Mac.apk 打开（不依赖默认关联；若失败就用方式 C 拖拽）
open -a /Applications/Mac.apk "$APK"
```

方式 C：**把 APK 拖到 Mac.apk 窗口上**。

安装时 Mac.apk 会显示应用名与版本并要求确认。

> ⚠️ **首次启动慢是正常的**：大应用最多要一分钟（Mac.apk 在准备应用），**不是卡死**。之后启动很快。

---

## 6. 明确测不了的部分（重要）

### 6.1 默认怀疑对象：VpnService 隧道

AdShield 的 Android 拦截链路是 `AdShieldVpnService`（`BIND_VPN_SERVICE` + `specialUse` 前台服务）建立**仅 DNS 的虚拟 TUN**。Mac.apk 直接实现 Android 应用环境，没有 Android 内核，**TUN 路由这一层预期不可用**。

实测判定（2 分钟）：

1. 打开 **Protection** → 开启保护。
2. 观察三点：是否出现 Android 的 VPN 授权对话框（`VpnService.prepare` 流程）？是否出现前台通知？开关是否**停住**在已启用状态？
3. 去 **Activity** 看有没有 DNS 查询记录。

判定标准：

- 开关立刻回弹 / 报错 / 无授权弹窗 / Activity 永远空 → **符合预期**，是 Mac.apk 的边界，**不要当 AdShield 的 bug 报**。
- 若真的建立起来了 → 记录 Mac.apk 版本 + macOS 版本，这属于值得回写给上游的信息。

### 6.2 其它不在范围内的

| 想验证的东西 | Mac.apk 下 | 应该去哪测 |
| :--- | :--- | :--- |
| 真实 DNS 过滤、CNAME 解遮挡 | ❌ | Android 真机；或 macOS 原生 `.app` |
| 系统 DNS 是否被接管 | ❌ 系统 DNS 完全不经过 AdShield | macOS `.app`（`:5353` 监听 + `dig`） |
| 逐 App 分流（split tunnel） | ❌ | 真机 |
| iOS `NEPacketTunnelProvider` / Safari Content Blocker | ❌ 不在 Android 产物里 | `./scripts/build-all.sh ios-sim` |
| macOS Tier 1 `NETransparentProxyProvider`、菜单栏、`⌘⇧A`、系统代理 | ❌ 不在 Android 产物里 | `./scripts/build-all.sh macos` |
| 零证书 Layer 1 代理（`127.0.0.1:17890`）、Layer 2 根证书 | ❌ Android 目标不编译桌面代理 | macOS `.app` |

**一句话**：在 Mac.apk 里通过 = "Android UI 与纯 Rust 逻辑没坏"；隧道是否通，必须另找真机验证。

---

## 7. 冒烟测试清单（Mac.apk 里真能测的）

装好后按这个顺序走一遍，每项都点得到、看得见才算过：

| # | 位置 | 操作 | 期望 |
| :--: | :--- | :--- | :--- |
| 1 | 启动 | 双击 Dock 图标冷启动；再次启动 | 冷启动有可接受等待（首次可达 ~1 分钟）；之后明显更快 |
| 2 | 窗口 | 拖拽改变大小、最大化、切浅色/深色外观 | 布局自适应不破版；主题跟随系统 |
| 3 | 导航 | Protection · Filters · Activity · Settings 四个 Tab 来回切 | 状态保持，无白屏/黑屏 |
| 4 | **Protection** | 切换保护开关、`Use with my VPN` 流程 | 状态机与文案正确（**不等于**隧道生效，见 §6.1） |
| 5 | **Filters → Lists** | 添加一个 `https://` 列表 URL | 出现订阅条目；失败时有明确错误提示（不是静默） |
| 6 | **Filters → 自定义规则** | 写一条 `||tracker.example^`、一条 `@@` 例外 | 规则被接受并可持久化，重启 App 后仍在 |
| 7 | **Rule Inspector** | 输入域名查判定，Allow / Block 一键覆盖，再 **Undo** | 判定与覆盖正确、Undo 可回滚（这条是**纯 Rust 规则引擎**，Mac.apk 下结果可信） |
| 8 | **Activity** | 列表渲染、清空 | 不崩、不泄漏到磁盘 |
| 9 | **Settings** | 主题 / 5 种强调色 / 语言（含 简体中文·繁體中文·日本語·한국어）/ Reduce Motion / 清空本地数据 | 立即生效并持久化；Reduce Motion 下动画收敛 |
| 10 | 输入 | 鼠标点击、滚轮、键盘返回 | 无卡顿、无误触（游戏类 touch 映射问题是 Mac.apk 已知限制，与本项目无关） |
| 11 | 稳定性 | 连续切 Tab + 改设置 5 分钟 | 无崩溃；一旦崩溃立刻抓日志（§8） |

也别忘了回归主线：**`nsh test`**（CI 的 `e2e-ui-test` 就是它）+ `cargo test --locked --workspace --all-features`。Mac.apk 只是补一层"真渲染"的肉眼验证。

---

## 8. 排障

| 位置 | 路径 |
| :--- | :--- |
| App 日志（**首选**） | `~/Library/Logs/macapk/` |
| App 数据（每个包一份） | `~/Library/Application Support/MacApk/<package>`（本项目为 `com.adshield.app`） |
| 已安装 Mac App | `/Applications`（拖到废纸篓**不会**删数据） |

```sh
# 看最新日志（回帖/报 issue 前先自己看一遍，可能有你的域名与规则）
ls -lt ~/Library/Logs/macapk/ | head
tail -n 200 "$(ls -t ~/Library/Logs/macapk/* | head -n 1)"

# 数据目录占用
du -sh ~/Library/Application\ Support/MacApk/com.adshield.app 2>/dev/null
```

| 症状 | 处理 |
| :--- | :--- |
| 双击 APK 没用 / 被别的解压工具打开 | §3 第 4 步重新设默认，或 `open -a /Applications/Mac.apk <apk>`，或直接拖拽 |
| 首次启动长时间无反应 | 等到 1 分钟；确认不是"应用停在欢迎页"（那才需要看日志） |
| 白屏 / 黑屏 | 先升级到最新 Mac.apk；对照 [Known Issues](https://github.com/kksimp/Mac.apk/wiki/Known-Issues)；同类问题上游已知（如 FluffyChat 白屏） |
| 打开即退出 | 检查 APK 是否 x86_64（§4 自检 a）；检查 macOS 是否 < 26.4 |
| 装完新版行为没变 | 旧 App 实例还在跑；先从 Mac.apk 面板 Uninstall 再重装，或确认版本号（`nsh.json` 的 `version`/`build`）已改 |
| 想看更细的内部行为 | Mac.apk 的 **Developer menu** 与 **Flags**（见 [Flags](https://github.com/kksimp/Mac.apk/wiki/Flags)），改动前先记原值 |

**向上游报 issue 要带**：Mac.apk 版本、macOS 版本、APK 名称与来源、具体现象、`~/Library/Logs/macapk/` 里的对应日志 → <https://github.com/kksimp/Mac.apk/issues>（官方联系方式 `Kaleb@voltare.us`）。

---

## 9. 清理

```sh
# 1) 正规卸载：Mac.apk 面板里选中 AdShield → Uninstall（可勾选保留数据以便重装）
# 2) 彻底清干净：删数据目录
rm -rf ~/Library/Application\ Support/MacApk/com.adshield.app
# 3) 若改了默认关联且想还回去：Finder 选中 .apk → ⌘I → Open with → 改回去
```

不要把测试用的 APK 提交进仓库：`dist/`、`.nsh/`、`platform/android/libs/` 都已在 [.gitignore](./.gitignore) 中。

---

## 10. 命令速查

```sh
# --- 构建 ---
./scripts/build-android-vpn-jar.sh                                    # VPN Service jar（必须先行）
nsh package --target android --abi arm64-v8a --out dist/android-arm64   # arm64 单架构 APK
./scripts/build-all.sh android                                        # 双 ABI 全量 APK → .nsh/out/

# --- 自检 ---
APK="$(find dist/android-arm64 -maxdepth 2 -name '*.apk' | head -n 1)"
unzip -Z1 "$APK" | grep '^lib/'                                       # 期望只有 arm64-v8a，无 x86_64
for d in $(unzip -Z1 "$APK" 'classes*.dex'); do                                # dex 名不固定（本仓库在 classes2.dex）
  unzip -p "$APK" "$d" | strings | grep -F AdShieldVpnService && echo "OK: $d" && break
done

# --- 装进 Mac.apk ---
open -a /Applications/Mac.apk "$APK"                                  # 或拖拽到 Mac.apk 窗口

# --- 日志 ---
tail -n 200 "$(ls -t ~/Library/Logs/macapk/* | head -n 1)"

# --- 对照通道 ---
nsh test                                                              # headless UI 回归（CI 同款）
./dev.sh                                                              # macOS 原生宿主，热重载
./scripts/build-all.sh macos                                          # 签名前 .app
```

---

## 11. 参考

- Mac.apk 仓库：<https://github.com/kksimp/Mac.apk> · [最新 Release](https://github.com/kksimp/Mac.apk/releases/latest) · [COMPATIBILITY.md](https://github.com/kksimp/Mac.apk/blob/main/COMPATIBILITY.md)（手工实测 79 个应用的兼容表）
- 官方 Wiki：[Installation](https://github.com/kksimp/Mac.apk/wiki/Installation) · [Installing Apps](https://github.com/kksimp/Mac.apk/wiki/Installing-Apps) · [Known Issues](https://github.com/kksimp/Mac.apk/wiki/Known-Issues) · [Troubleshooting](https://github.com/kksimp/Mac.apk/wiki/Troubleshooting) · [Reporting Problems](https://github.com/kksimp/Mac.apk/wiki/Reporting-Problems) · [Flags](https://github.com/kksimp/Mac.apk/wiki/Flags) · [Developer Menu](https://github.com/kksimp/Mac.apk/wiki/Developer-Menu)
- 本项目：[README.md](./README.md) 的 *Building & Packaging* 与 *Platform Deployment Notes*；Android 侧装配见 [`nsh.json`](./nsh.json) 的 `android` 段与 [`platform/android/`](./platform/android)

---

## 12. 代理硬性规则

**做**

- 涉及 Android UI 的改动，默认先 `nsh test`；需要肉眼/真渲染确认时再用 Mac.apk。
- 汇报 Mac.apk 结果时**写明**：Mac.apk 版本、macOS 版本、APK 架构与文件路径（`ls -lh` 体积 + `shasum -a 256` 前 8 位）。
- 判断"能不能测"前先看 [§6](#6-明确测不了的部分重要)，别把平台边界当成代码缺陷。

**不做**

- ❌ 不要把"Mac.apk 里 VPN 没生效"写成 bug 或结论。
- ❌ 不要为了测试而把 `x86_64` 打进 APK（Mac.apk 只跑 ARM 代码）。
- ❌ 不要把 APK、`dist/`、`.nsh/`、`platform/android/libs/` 提交进 git。
- ❌ 不要在这台机器上跑到无人看的 Mac.apk 交互式流程后声称"已验证"——没有截图或日志证据就不算通过。
- ⚠️ Mac.apk 下的 APK **没有手机式沙箱**，以你的用户权限运行。只装自己构建或可信来源的 APK，**不要**拿它跑来源不明的第三方 APK。
