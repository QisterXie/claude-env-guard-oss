# Claude Env Guard

跨平台 **Fail-Closed** 出口环境防泄露门禁与多账号浏览器隔离启动器，覆盖 **Android** 与 **macOS** 双端，开箱即用、零后台常驻、无任何硬编码私有服务器信息。

在访问 Claude（Web 或官方客户端）之前，一次点击完成代理连通性、目标出口 IP、双路原生 UDP STUN、WebRTC/IPv6/DNS 泄露与本地防火墙检查——**任一红线未通过即锁死放行入口**。

---

## 核心特性

### 1. 自定义多档案管理（无任何预设 IP）
- **Android 端**：自由新增、编辑、删除多个目标出口档案（例如 `主力节点 -> 203.0.113.10`），持久化保存于本机。
- **macOS 端**：每个档案可独立配置 **目标出口 IPv4**、**本地 SOCKS5 监听地址/端口**（默认 `127.0.0.1:17899`）与 **Chrome 独立资料目录名**，配合 `--user-data-dir` 物理隔离多账号 Cookie 与本地存储，防止串号。

### 2. 实时门禁检测矩阵

| 检查项 | Android 端 | macOS 端 | 拦截逻辑 |
| :--- | :--- | :--- | :--- |
| 代理/隧道就绪 | 检测系统活跃 `TRANSPORT_VPN` | 检测目标 SOCKS5 端口 TCP 监听 | 未就绪 → `FAIL` 禁止放行 |
| 目标出口 IP 核验 | 经系统隧道请求 `api.ipify.org` + `ipinfo.io` | 经 `socks5h://` 强制远端解析请求 `api.ipify.org` | 与选中档案不一致 → `FAIL` |
| 双路原生 UDP STUN | 标准库 RFC 5389 直测 Google / Cloudflare STUN | SOCKS5 `UDP ASSOCIATE` 双路 STUN | 任一路公网 IP 不一致 → `FAIL` |
| IPv6 泄露检查 | 扫描网卡前缀 + `api6.ipify.org` | `getifaddrs` 扫描网卡 + `socks5h://` `api6.ipify.org` | 发现运营商公网 IPv6 → `FAIL` |
| 系统底层 DNS 审计 | `LinkProperties.dnsServers` | `scutil --dns` 主解析器 | 未接管国内公共 DNS → `FAIL`/`WARN` |
| 浏览器/本地防线 | 默认浏览器识别 + 静默 WebView 真实 WebRTC 探测 | L3 `/etc/hosts` 拦截核验 + L4 系统防火墙扩展检查 | WebRTC 串 IP 或防线缺失 → `FAIL`/`WARN` |
| 官方状态与实时时钟 | `status.claude.com` + 无缓存时间戳误差检测 | 经代理核查 `status.claude.com` + 无缓存时间戳误差 | 时钟偏移过大或官方故障 → `WARN` |
| 安卓本机指纹体检 | WAPI、Widevine 等级、输入法及中文子类型、USB 调试 | — | 命中 App 暴露风险 → `WARN` 并二次弹窗引导改用网页版 |

### 3. 应用内检查更新与 SHA-256 强制校验
- 双端均内置 **「检查更新」** 入口，直接对比 GitHub Releases 最新版本与当前版本；
- 发现新版时弹窗展示更新日志，由用户自主选择 **「立即更新」** 或 **「暂不更新」**；
- 下载安装包后强制与同一 Release 中的 `SHA256SUMS.txt` 校验匹配，校验不通过立即删除文件并终止安装：
  - **Android 端**：校验通过后通过 `FileProvider` 调起系统安装器升级；
  - **macOS 端**：校验解压后在当前 `.app` 安装位置（`/Applications`、`~/Applications` 或任意可写目录）原位覆盖并自动重启新版。

---

## 安装与使用

### 从 GitHub Releases 下载
前往本仓库的 **Releases (`latest`)** 页面下载对应版本：
- Android：`ClaudeEnvGuard-android-vX.Y.Z.apk`
- macOS：`ClaudeEnvGuard-macos-vX.Y.Z.zip`（解压后把 `Claude Env Guard.app` 拖入「应用程序」或 `~/Applications` 即可；首次打开如遇未签名公证提示，在系统设置 → 隐私与安全性点击「仍要打开」或在终端执行 `xattr -dr com.apple.quarantine "/Applications/Claude Env Guard.app"`）。

### macOS 代理端推荐配合设置
1. 确保本地代理客户端开启一个专用的 SOCKS5 入站监听（默认 `127.0.0.1:17899`，可在档案编辑中修改为你的实际端口）并开启 UDP 转发；
2. 将域名规则中的 `api.ipify.org`、`ipv4.icanhazip.com`、`api6.ipify.org` 与 `ipinfo.io` 路由到与 `claude.ai` 相同的策略组，以确保门禁探测精确反映真实出口；
3. 点击 **「打开隔离 Claude Chrome」** 时，本应用会以独立 `--user-data-dir`、`--proxy-server=socks5://...`、`--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` 与 `--disable-features=AsyncDns` 启动 Chrome，防止本地 DNS 泄露。

---

## 本地构建与测试

### macOS 端（仅依赖 Xcode Command Line Tools）
```bash
bash macos/build_mac_app.sh --no-install --version 1.0.0 --zip
"macos/build/Claude Env Guard.app/Contents/MacOS/ClaudeEnvGuard" --self-test
"macos/build/Claude Env Guard.app/Contents/MacOS/ClaudeEnvGuard" --cli-audit 203.0.113.10 --port 17899
```

### Android 端（JDK 17 + Gradle 8.7 + Android SDK 34）
```bash
gradle testDebugUnitTest assembleDebug
```

### 发布 Release
推送形如 `v1.0.0` 的 Git Tag 或在 GitHub Actions 手动触发 `Release Build` Workflow，CI 将并行构建 Android APK、macOS Universal ZIP 并生成统一的 `SHA256SUMS.txt` 发布到 GitHub Releases。

---

## 隐私与开源协议
- 本项目**不申请任何定位权限**，不收集、不上传任何设备数据或网络配置；
- 基于 [MIT License](LICENSE) 开源。
