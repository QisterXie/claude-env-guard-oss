# AGENTS.md — `claude-env-guard-oss` 开源项目规范

## 1. 项目定位与目标
- **Claude Env Guard** 是一个零后台常驻、Fail-Closed（任一红线未通过即锁死放行入口）的跨平台出口环境门禁与隔离启动工具：
  - **Android 端**（包名 `io.github.qisterxie.claudeenvguard`，`minSdk 26` / `compileSdk 34` / `targetSdk 34`）：8 项并行环境核验 + 自定义多档案管理 + 应用内版本检测与 SHA-256 校验更新。
  - **macOS 端**（`Claude Env Guard.app`，SwiftUI + Foundation + Darwin + CryptoKit）：7 项并行环境核验 + 自定义多档案与 SOCKS5 代理端口 + 独立隔离 Chrome 启动 + 应用内版本检测与 SHA-256 原位自更新。

## 2. 目录结构约定
- `AGENTS.md`：本仓库规则文档（改规范先改文档，再改实现）。
- `LICENSE`、`README.md`、`CHANGELOG.md`：开源协议、使用说明与变更记录。
- `.github/workflows/ci.yml`：PR / Push 主分支双端持续集成（Android 单元测试与 APK 构建、macOS 编译与 `--self-test`）。
- `.github/workflows/release.yml`：Tag（`v*`）或手动触发的双端发布流水线，统一生成 `SHA256SUMS.txt` 并发布至 GitHub Releases。
- `app/`：Android 工程源码与 JVM 单元测试：
  - `Models.kt`（数据模型与状态定义）
  - `ProfileStore.kt`（自定义出口档案持久化）
  - `StunClient.kt`（RFC 5389 纯标准库 UDP STUN 客户端）
  - `WebRtcProbe.kt`（受控生命周期静默 WebView WebRTC 探针）
  - `EnvChecker.kt`（8 项并行检测、本机只读设备指纹自检与 Fail-Closed 综合裁决）
  - `AppUpdater.kt`（GitHub Releases 最新版检测、SHA-256 校验与系统安装器拉起）
  - `MainActivity.kt`（Material 3 UI、多档案 CRUD、更新弹窗与门禁放行）
- `macos/`：macOS 原生桌面端源码与打包脚本：
  - `macos/Sources/Models.swift`（版本元信息、自定义 `ExitProfile` 与 `ProfileStore`、策略函数）
  - `macos/Sources/StunClient.swift`（RFC 5389 STUN 与 SOCKS5 UDP ASSOCIATE 实测）
  - `macos/Sources/EnvChecker.swift`（7 项并行环境核验）
  - `macos/Sources/AppUpdater.swift`（GitHub Releases 检测、CryptoKit SHA-256 校验与原子原位更新）
  - `macos/Sources/AppMain.swift`（SwiftUI 深色界面、`--self-test`、`--cli-audit` 与隔离 Chrome 启动器）
  - `macos/build_mac_app.sh`（支持 `--version` / `--build` / `--universal` / `--no-install` / `--zip`）

## 3. 安全与隐私红线
- **严禁申请定位权限**（绝不出现 `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION`）。
- **严禁硬编码个人或敏感信息**：代码中绝不写死私人服务器 IP、订阅链接、Token、UUID、私钥、口令或个人邮箱；文档示例 IP 仅限 RFC 5737 保留段（如 `203.0.113.10`）。
- **强制 SHA-256 校验**：应用内自更新下载的 APK 与 macOS ZIP 必须先与同 Release 下的 `SHA256SUMS.txt` 匹配成功才允许安装或覆盖。
- **Fail-Closed 原则**：只要代理断连、出口 IP 不匹配当前选中档案、UDP STUN/WebRTC 串出不一致公网 IP、或发现中国运营商公网 IPv6 / 未接管国内 DNS，综合裁决必须为 `BLOCKED`，禁用一切放行按钮。

## 4. 验证命令
- Android 端（Gradle 8.7 + Android SDK 34）：
  - `gradle testDebugUnitTest assembleDebug`
- 无 Android SDK 时的静态校验：
  - 全部 `.xml` 文件使用 `xml.etree.ElementTree` 解析零错误；
  - 校验 `AndroidManifest.xml` 与 Kotlin 代码中引用的 `@id` / `@string` / `@color` / `@xml` / `R.*` 资源完整存在；
  - 权限与敏感词扫描零命中。
- macOS 端（`/usr/bin/swiftc`）：
  - 构建：`bash macos/build_mac_app.sh --no-install --version 1.0.0 --zip`
  - 单测：`macos/build/Claude Env Guard.app/Contents/MacOS/ClaudeEnvGuard --self-test`
  - 审计：`macos/build/Claude Env Guard.app/Contents/MacOS/ClaudeEnvGuard --cli-audit 203.0.113.10 --port 17899`
