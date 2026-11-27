# 构建、打包与发布问题记录

## 1. Android APK 安装包体积过大（76.8 MiB / 80.49 MB）

- **状态**：已配置优化，待下次 Release 验证（Applied in `.github/workflows/release.yml`）
- **发现版本**：`v0.0.1`（`AdShield-0.0.1-android.apk`，Run `#45974286439`）
- **现象**：同版本其他平台产物均在 `13–16 MiB`（macOS / Windows / Linux / iOS / Web），唯独 Android APK 高达 **76.8 MiB（80.49 MB）**，约为其他平台的 5 倍。

### 拆包与 ELF 段表实测数据

```text
APK 总计：27 个文件 | 压缩后 80.46 MB | 解压后 80.77 MB

  47.90 MB (STORED, 0% 压缩)   lib/arm64-v8a/libnsh.so    (59.5%)
  31.98 MB (STORED, 0% 压缩)   lib/armeabi-v7a/libnsh.so  (39.7%)
   0.32 MB (DEFLATE)           classes.dex                ( 0.4%)
   0.26 MB                     图标与资源文件             ( 0.4%)
```

`lib/arm64-v8a/libnsh.so`（47.90 MB，stripped）主要 ELF 段分布：
- `.text`（机器码）：**31.73 MB**（`0x1e42900`）
- `.rodata` + `.data.rel.ro`：**~10 MB**
- `.eh_frame` + `.eh_frame_hdr`：**4.88 MB**（`0x4a7994`）

### 根因分析

1. **APK 内 `.so` 采用 `STORED`（0% 压缩）——直接放大 ×2.1 倍**
   - Windows `AdShield.exe` 原始体积同样约 38 MB，但经 `.zip` 压缩后仅 14.2 MiB；
   - Android APK 为兼容 `extractNativeLibs="false"`（支持系统直接 `mmap` 映射运行与 16 KB 页对齐），`.so` 未经 Deflate 压缩直接存入（GitHub Actions 将同一 APK 再打包为 artifact zip 后即降至 37.8 MB）。
2. **默认双 ABI Fat APK——再放大 ×1.67 倍**
   - `nsh package --target android` 默认将 `arm64-v8a`（47.9 MB）与 `armeabi-v7a`（32.0 MB）打入同一 APK，而绝大多数现代设备仅需 `arm64-v8a`。
3. **Android 构建沿用 Cargo 默认 `release` profile（无 LTO、`opt-level=3`、`codegen-units=16`、`panic=unwind`）**
   - NSH 在 `.nsh/rust/Cargo.toml` 中仅对 `[profile.web]` 启用了 `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`，未对 Android / 桌面端的 `[profile.release]` 做体积优化，导致 `.text` 膨胀至 31.73 MB 且保留了 4.88 MB 的 `.eh_frame` 展开表。
4. **NSH 0.7 生成模板硬编码开启了 9 个 AdShield 未使用的重型特性**
   - `.nsh/rust/rust-android/Cargo.toml` 固定向 `nsh-platform-android` 注入 `["shader", "editor", "emoji-picker", "highlight", "math", "plot", "rich-editor", "term", "websocket", "updater", "svg"]`，引入 `naga`、`syntect` + `two-face`（语法高亮表）、`ratex-layout`、`ropey`、Unicode emoji 表等；未开启 LTO 时无法跨 crate 消除未调用代码与只读表。

### 推荐优化方案（预计可将主流 `arm64-v8a` APK 从 76.8 MiB 压至 ~18–25 MiB）

1. **按 ABI 拆分发布**：在 `.github/workflows/release.yml` 中分别执行：
   - `nsh package --target android --abi arm64-v8a` → `AdShield-<ver>-android-arm64-v8a.apk`（主流 64 位设备，立减 32 MB）
   - `nsh package --target android --abi armeabi-v7a` → `AdShield-<ver>-android-armeabi-v7a.apk`（旧 32 位设备）
   - 更新 `nsh update-manifest` 的 `--link android=...` 指向 `arm64-v8a` APK 或 Release 页。
2. **通过 Cargo 环境变量开启 Release 体积优化与 LTO 死代码消除**（无需改动 NSH 源码，自动作用于 `.nsh/rust/`）：
   ```yaml
   env:
     CARGO_PROFILE_RELEASE_OPT_LEVEL: "z"
     CARGO_PROFILE_RELEASE_LTO: "fat"
     CARGO_PROFILE_RELEASE_CODEGEN_UNITS: "1"
     CARGO_PROFILE_RELEASE_STRIP: "symbols"
   ```
   - *注意*：`nsh-engine` 内部 `host_channel` 使用了 `std::panic::catch_unwind`，稳妥起见保留默认 `unwind`；若可接受极罕见宿主通道 panic 直接中止，额外设置 `CARGO_PROFILE_RELEASE_PANIC: "abort"` 可再减少约 4.9 MB（`.eh_frame`）。

---

## 2. Windows 打包耗时长（31m 26s）与 CI 缓存脱靶

- **状态**：已优化（Resolved in commit `1ed9050`）
- **根因**：
  1. `nsh package` 的 Phase 1（`.nsh/rust/describe`，`dev` profile 且依赖 `-O3`）与 Phase 2（`.nsh/rust/rust-windows`，`release` profile）存在两轮不复用编译；且根 `Cargo.toml` 原本把 `nsh-platform-*` 放在共享依赖并开启了 `nsh-base` 全部默认特性，导致 Phase 1 额外全量编了一遍 `windows v0.62`（52 个 Win32/WinRT 模块）与 `syntect`/`two-face`/`ropey`。
  2. `Swatinem/rust-cache@v2` 原本未通过 `CARGO_TARGET_DIR` 统一 `.nsh/rust` 构建目录。
  3. GitHub `windows-latest` 默认开启 Defender 实时扫描构建目录。
- **已落地方案与效果**：
  - `Cargo.toml` 关闭 `nsh-base` 默认特性并将 `nsh-platform-*` 迁入可选 `desktop-bin` feature；
  - `release.yml` 统一 `CARGO_TARGET_DIR: ${{ github.workspace }}/target`、排除 Windows Defender 扫描路径，并顺带收集 `AdShield-<ver>-windows-x86_64-setup.exe`；
  - 冷构建实测：Windows `31m 26s` → `20m 46s`（Phase 1 `16m 31s` → `8m 34s`），Linux `18m 14s` → `11m 58s`，macOS x86_64 `24m 19s` → `7m 35s`，且全平台已写入 666–955 MB 缓存供后续发版热命中。
