import AppKit
import Foundation
import SwiftUI

@main
enum ClaudeEnvGuardEntry {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.contains("--self-test") {
            let ok = SelfTestRunner.runAll()
            exit(ok ? 0 : 1)
        }
        if let idx = args.firstIndex(of: "--cli-audit") {
            let targetIp = (idx + 1 < args.count && !args[idx + 1].hasPrefix("--")) ? args[idx + 1] : ""
            var proxyHost = "127.0.0.1"
            var proxyPort = 17899
            if let hIdx = args.firstIndex(of: "--host"), hIdx + 1 < args.count {
                proxyHost = args[hIdx + 1]
            }
            if let pIdx = args.firstIndex(of: "--port"), pIdx + 1 < args.count, let p = Int(args[pIdx + 1]) {
                proxyPort = p
            }
            let exitCode = CliRunner.runAudit(targetIp: targetIp, proxyHost: proxyHost, proxyPort: proxyPort)
            exit(exitCode)
        }
        ClaudeEnvGuardApp.main()
    }
}

// MARK: - CLI & Self-Test Runners

enum SelfTestRunner {
    static func runAll() -> Bool {
        var passed = 0
        var failed = 0

        func assertTrue(_ name: String, _ cond: Bool, _ detail: String = "") {
            if cond {
                print("PASS: \(name)")
                passed += 1
            } else {
                print("FAIL: \(name) \(detail)")
                failed += 1
            }
        }

        // Test 1: STUN XOR-MAPPED-ADDRESS decode (RFC 5737 test IP)
        let txId: [UInt8] = Array(1...12).map { UInt8($0) }
        let cookie = StunClient.magicCookie
        let targetPort: UInt16 = 44180
        let targetIpInt: UInt32 = (203 << 24) | (0 << 16) | (113 << 8) | 10
        let xPort = targetPort ^ UInt16((cookie >> 16) & 0xFFFF)
        let xIp = targetIpInt ^ cookie

        var pkt: [UInt8] = [
            0x01, 0x01, 0x00, 0x0C,
            UInt8((cookie >> 24) & 0xFF), UInt8((cookie >> 16) & 0xFF),
            UInt8((cookie >> 8) & 0xFF), UInt8(cookie & 0xFF),
        ]
        pkt.append(contentsOf: txId)
        pkt.append(contentsOf: [
            0x00, 0x20, 0x00, 0x08,
            0x00, 0x01,
            UInt8((xPort >> 8) & 0xFF), UInt8(xPort & 0xFF),
            UInt8((xIp >> 24) & 0xFF), UInt8((xIp >> 16) & 0xFF),
            UInt8((xIp >> 8) & 0xFF), UInt8(xIp & 0xFF),
        ])
        let parsed = StunClient.parseBindingResponse(pkt, expectedTxId: txId)
        assertTrue(
            "stunXorMappedAddressDecodesCorrectly",
            parsed?.ip == "203.0.113.10" && parsed?.port == targetPort,
            "got=\(String(describing: parsed))"
        )

        // Test 2: SOCKS5 UDP packet wrap & unwrap
        let reqBytes = StunClient.buildBindingRequest(txId: txId)
        let wrapped = StunClient.buildSocks5UdpPacket(host: "stun.l.google.com", port: 19302, payload: reqBytes)
        let unwrapped = StunClient.unwrapSocks5UdpPacket(wrapped)
        assertTrue("socks5UdpWrapAndUnwrap", unwrapped == reqBytes)

        // Test 3: Chinese carrier IPv6, Domestic DNS, IPv4 & Hosts detection
        let ipv6Ok = EnvPolicies.isChineseCarrierIpv6("2409:8970:19ab:519::1")
            && EnvPolicies.isChineseCarrierIpv6("240e:3b0:1234::1")
            && EnvPolicies.isChineseCarrierIpv6("2408:8207:abcd::2")
            && !EnvPolicies.isChineseCarrierIpv6("2607:8700:5501::2")
            && !EnvPolicies.isChineseCarrierIpv6("fe80::1%en0")
        let dnsOk = EnvPolicies.isKnownDomesticDns("114.114.114.114")
            && EnvPolicies.isKnownDomesticDns("223.5.5.5")
            && !EnvPolicies.isKnownDomesticDns("1.1.1.1")
        let ipv4Ok = EnvPolicies.isValidIpv4("203.0.113.10")
            && !EnvPolicies.isValidIpv4("999.1.1.1")
            && !EnvPolicies.isValidIpv4("01.2.3.4")
        let hostsOk = EnvPolicies.hasHostsBlockForClaude("0.0.0.0 claude.ai\n")
            && !EnvPolicies.hasHostsBlockForClaude("# 0.0.0.0 claude.ai\n")
        assertTrue("policiesDetectCarrierIpv6DomesticDnsIpv4AndHosts", ipv6Ok && dnsOk && ipv4Ok && hostsOk)

        // Test 4: Fail-Closed verdict
        let blocked = EnvPolicies.computeVerdict([
            CheckResult(id: "a", title: "A", status: .pass, detail: "ok"),
            CheckResult(id: "b", title: "B", status: .fail, detail: "bad"),
            CheckResult(id: "c", title: "C", status: .warn, detail: "warn"),
        ])
        let warnPass = EnvPolicies.computeVerdict([
            CheckResult(id: "a", title: "A", status: .pass, detail: "ok"),
            CheckResult(id: "c", title: "C", status: .warn, detail: "warn"),
        ])
        let fullPass = EnvPolicies.computeVerdict([
            CheckResult(id: "a", title: "A", status: .pass, detail: "ok"),
        ])
        assertTrue(
            "failClosedVerdictBlocksOnAnySingleFailure",
            blocked == .blocked && warnPass == .warnPass && fullPass == .pass
        )

        // Test 5: Cloudflare trace timestamp parsing
        let parsedTs = EnvChecker.parseCloudflareTraceTimestamp("ip=203.0.113.10\nts=1796874609.250\nloc=US\n")
        assertTrue("parsesCloudflareTraceTimestamp", parsedTs == 1796874609.250)

        // Test 6: Version comparison, SHA-256 manifest, CryptoKit & ProfileStore
        let verOk = AppUpdater.isNewerVersion(remote: "v1.0.2", current: "1.0.1")
            && AppUpdater.isNewerVersion(remote: "1.1.0", current: "1.0.9")
            && !AppUpdater.isNewerVersion(remote: "1.0.0", current: "1.0.0")
            && !AppUpdater.isNewerVersion(remote: "0.0.0-ci", current: "1.0.0")
        let fakeHash = String(repeating: "a", count: 64)
        let manifest = "\(fakeHash)  ClaudeEnvGuard-macos-v1.0.2.zip\n"
        let shaOk = AppUpdater.parseSha256Manifest(manifest, filename: "ClaudeEnvGuard-macos-v1.0.2.zip") == fakeHash
            && AppUpdater.parseSha256Manifest(manifest, filename: "other.zip") == nil

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ceg-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        var cryptoAndStoreOk = false
        do {
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            let sampleFile = tmpDir.appendingPathComponent("sample.txt")
            try Data("abc".utf8).write(to: sampleFile)
            let computed = try AppUpdater.computeSha256(fileURL: sampleFile)
            let expectedAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

            let store = ProfileStore(fileURL: tmpDir.appendingPathComponent("profiles.json"))
            let sampleProfile = ExitProfile(name: "TestUS", targetIp: "203.0.113.10", proxyPort: 17899, chromeProfileDir: "TestUS")
            try store.save([sampleProfile])
            let reloaded = store.load()
            cryptoAndStoreOk = (computed == expectedAbc) && (reloaded == [sampleProfile])
        } catch {
            cryptoAndStoreOk = false
        }
        assertTrue("updaterVersionSha256AndProfileStore", verOk && shaOk && cryptoAndStoreOk)

        print("SUMMARY: passed=\(passed), failed=\(failed)")
        return failed == 0
    }
}

enum CliRunner {
    static func runAudit(targetIp: String, proxyHost: String, proxyPort: Int) -> Int32 {
        print("Claude Env Guard (macOS CLI) — 目标出口：\(targetIp)，代理监听：\(proxyHost):\(proxyPort)")
        let report = EnvChecker.runFullAuditSync(targetIp: targetIp, proxyHost: proxyHost, proxyPort: proxyPort)
        print("综合裁决：\(report.verdict.rawValue)")
        print(String(repeating: "-", count: 60))
        for item in report.checks {
            print("[\(item.status.rawValue)] \(item.title)")
            for line in item.detail.components(separatedBy: .newlines) {
                print("  \(line)")
            }
            if let hint = item.fixHint, !hint.isEmpty {
                print("  建议：\(hint)")
            }
        }
        return report.verdict == .blocked ? 2 : 0
    }
}

// MARK: - Chrome Launcher

enum ChromeLauncher {
    static let chromeAppPath = "/Applications/Google Chrome.app"

    static func launch(profile: ExitProfile, targetUrl: String) -> String? {
        let fm = FileManager.default
        guard fm.fileExists(atPath: chromeAppPath) else {
            return "未在 \(chromeAppPath) 找到 Google Chrome。"
        }

        let profileDir = profile.resolvedChromeProfilePath
        let defaultDir = (profileDir as NSString).appendingPathComponent("Default")
        let prefsFile = (defaultDir as NSString).appendingPathComponent("Preferences")

        if !fm.fileExists(atPath: prefsFile) {
            do {
                try fm.createDirectory(atPath: defaultDir, withIntermediateDirectories: true)
                let prefsJson = """
                {
                  "intl": {
                    "accept_languages": "en-US,en"
                  },
                  "webrtc": {
                    "ip_handling_policy": "disable_non_proxied_udp"
                  },
                  "dns_over_https": {
                    "mode": "off"
                  }
                }
                """
                try prefsJson.write(toFile: prefsFile, atomically: true, encoding: .utf8)
            } catch {
                return "创建独立资料目录失败：\(error.localizedDescription)"
            }
        }

        let chromeArgs = [
            "-na", chromeAppPath,
            "--args",
            "--user-data-dir=\(profileDir)",
            "--proxy-server=socks5://\(profile.proxyHost):\(profile.proxyPort)",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--lang=en-US",
            "--disable-features=AsyncDns",
            "--no-first-run",
            targetUrl,
        ]

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = chromeArgs
        do {
            try proc.run()
            proc.waitUntilExit()
            if proc.terminationStatus != 0 {
                return "/usr/bin/open 返回错误码 \(proc.terminationStatus)"
            }
            return nil
        } catch {
            return "启动 Chrome 失败：\(error.localizedDescription)"
        }
    }
}

// MARK: - Colors & Theme

enum GuardTheme {
    static let bgSurface = Color(red: 0x0F / 255.0, green: 0x14 / 255.0, blue: 0x1A / 255.0)
    static let cardSurface = Color(red: 0x18 / 255.0, green: 0x20 / 255.0, blue: 0x2A / 255.0)
    static let cardStroke = Color(red: 0x27 / 255.0, green: 0x34 / 255.0, blue: 0x44 / 255.0)
    static let textPrimary = Color(red: 0xF3 / 255.0, green: 0xF6 / 255.0, blue: 0xFA / 255.0)
    static let textSecondary = Color(red: 0x9F / 255.0, green: 0xB0 / 255.0, blue: 0xC3 / 255.0)
    static let accentBlue = Color(red: 0x3B / 255.0, green: 0x82 / 255.0, blue: 0xF6 / 255.0)

    static let passBg = Color(red: 0x12 / 255.0, green: 0x34 / 255.0, blue: 0x24 / 255.0)
    static let passFg = Color(red: 0x34 / 255.0, green: 0xD3 / 255.0, blue: 0x99 / 255.0)
    static let warnBg = Color(red: 0x3A / 255.0, green: 0x2C / 255.0, blue: 0x12 / 255.0)
    static let warnFg = Color(red: 0xFB / 255.0, green: 0xBF / 255.0, blue: 0x24 / 255.0)
    static let failBg = Color(red: 0x3B / 255.0, green: 0x16 / 255.0, blue: 0x1B / 255.0)
    static let failFg = Color(red: 0xF8 / 255.0, green: 0x71 / 255.0, blue: 0x71 / 255.0)
    static let neutralBg = Color(red: 0x1E / 255.0, green: 0x29 / 255.0, blue: 0x3B / 255.0)
    static let neutralFg = Color(red: 0x94 / 255.0, green: 0xA3 / 255.0, blue: 0xB8 / 255.0)
}

// MARK: - ViewModel

@MainActor
final class GuardViewModel: ObservableObject {
    @Published var profiles: [ExitProfile]
    @Published var selectedProfileId: UUID? {
        didSet {
            store.saveSelectedId(selectedProfileId)
            if oldValue != selectedProfileId {
                invalidateReport()
                if currentProfile != nil {
                    runAudit()
                }
            }
        }
    }

    @Published var isChecking = false
    @Published var report: AuditReport?
    @Published var bannerError: String?

    // Editor Sheet
    @Published var showingEditor = false
    @Published var editingProfile: ExitProfile?
    @Published var draftName = ""
    @Published var draftTargetIp = ""
    @Published var draftProxyHost = "127.0.0.1"
    @Published var draftProxyPort = "17899"
    @Published var draftChromeDir = ""
    @Published var draftValidationError: String?

    // Self-Updater
    @Published var isCheckingUpdate = false
    @Published var isInstallingUpdate = false
    @Published var updateStatusText: String?
    @Published var availableUpdate: UpdateReleaseInfo?
    @Published var showUpdateAvailableAlert = false
    @Published var updateNoticeTitle = ""
    @Published var updateNoticeMessage = ""
    @Published var showUpdateNoticeAlert = false

    private let store = ProfileStore()
    private var auditTask: Task<Void, Never>?

    init() {
        let loaded = store.load()
        self.profiles = loaded
        let savedId = store.loadSelectedId()
        if let savedId, loaded.contains(where: { $0.id == savedId }) {
            self.selectedProfileId = savedId
        } else {
            self.selectedProfileId = loaded.first?.id
        }
    }

    var currentProfile: ExitProfile? {
        guard let selectedProfileId else { return nil }
        return profiles.first(where: { $0.id == selectedProfileId })
    }

    var canOpenClaude: Bool {
        guard !isChecking, let profile = currentProfile, let report else { return false }
        guard report.targetIp == profile.targetIp,
              report.proxyHost == profile.proxyHost,
              report.proxyPort == profile.proxyPort else {
            return false
        }
        return report.verdict == .pass || report.verdict == .warnPass
    }

    var isProxyPortReady: Bool {
        guard let portCheck = report?.checks.first(where: { $0.id == "proxy_port" }) else {
            return false
        }
        return portCheck.status == .pass
    }

    func invalidateReport() {
        auditTask?.cancel()
        isChecking = false
        report = nil
    }

    func runAudit() {
        guard let profile = currentProfile else {
            invalidateReport()
            return
        }
        auditTask?.cancel()
        bannerError = nil
        isChecking = true
        report = nil

        let target = profile.targetIp
        let host = profile.proxyHost
        let port = profile.proxyPort

        auditTask = Task {
            let result = await EnvChecker.runFullAudit(targetIp: target, proxyHost: host, proxyPort: port)
            guard !Task.isCancelled else { return }
            self.report = result
            self.isChecking = false
        }
    }

    func openNewProfileEditor() {
        editingProfile = nil
        draftName = ""
        draftTargetIp = ""
        draftProxyHost = "127.0.0.1"
        draftProxyPort = "17899"
        draftChromeDir = ""
        draftValidationError = nil
        showingEditor = true
    }

    func openCurrentProfileEditor() {
        guard let currentProfile else { return }
        editingProfile = currentProfile
        draftName = currentProfile.name
        draftTargetIp = currentProfile.targetIp
        draftProxyHost = currentProfile.proxyHost
        draftProxyPort = String(currentProfile.proxyPort)
        draftChromeDir = currentProfile.chromeProfileDir
        draftValidationError = nil
        showingEditor = true
    }

    func saveProfile(name: String, targetIp: String, proxyHost: String, proxyPort: Int, chromeDir: String) {
        let finalDir = chromeDir.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveDir = finalDir.isEmpty ? name : finalDir

        if let editing = editingProfile,
           let idx = profiles.firstIndex(where: { $0.id == editing.id }) {
            profiles[idx].name = name
            profiles[idx].targetIp = targetIp
            profiles[idx].proxyHost = proxyHost
            profiles[idx].proxyPort = proxyPort
            profiles[idx].chromeProfileDir = effectiveDir
            persistProfiles()
            invalidateReport()
            runAudit()
        } else {
            let created = ExitProfile(
                name: name,
                targetIp: targetIp,
                proxyHost: proxyHost,
                proxyPort: proxyPort,
                chromeProfileDir: effectiveDir
            )
            profiles.append(created)
            persistProfiles()
            selectedProfileId = created.id
        }
    }

    func deleteCurrentProfile() {
        guard let currentProfile else { return }
        profiles.removeAll { $0.id == currentProfile.id }
        persistProfiles()
        selectedProfileId = profiles.first?.id
    }

    private func persistProfiles() {
        do {
            try store.save(profiles)
        } catch {
            bannerError = "保存档案失败：\(error.localizedDescription)"
        }
    }

    func openIsolatedChrome(url: String) {
        guard let profile = currentProfile else { return }
        bannerError = nil
        if let err = ChromeLauncher.launch(profile: profile, targetUrl: url) {
            bannerError = err
        }
    }

    // MARK: - Updater Actions

    func checkForUpdates() {
        guard !isCheckingUpdate, !isInstallingUpdate else { return }
        isCheckingUpdate = true
        let host = currentProfile?.proxyHost ?? "127.0.0.1"
        let port = currentProfile?.proxyPort ?? 17899

        Task {
            let outcome = await AppUpdater.checkForUpdate(
                currentVersion: AppMeta.currentVersion,
                repoSlug: AppMeta.githubRepo,
                proxyHost: host,
                proxyPort: port
            )
            self.isCheckingUpdate = false
            switch outcome {
            case .upToDate(let current, _):
                self.updateNoticeTitle = "已是最新版本"
                self.updateNoticeMessage = "当前版本 v\(current) 已是最新。"
                self.showUpdateNoticeAlert = true
            case .available(_, let info):
                self.availableUpdate = info
                self.showUpdateAvailableAlert = true
            case .failed(let msg):
                self.updateNoticeTitle = "检查更新失败"
                self.updateNoticeMessage = msg
                self.showUpdateNoticeAlert = true
            }
        }
    }

    func installAvailableUpdate() {
        guard let info = availableUpdate, !isInstallingUpdate else { return }
        isInstallingUpdate = true
        updateStatusText = "准备更新..."
        let host = currentProfile?.proxyHost ?? "127.0.0.1"
        let port = currentProfile?.proxyPort ?? 17899

        Task {
            do {
                try await AppUpdater.downloadVerifyAndInstall(
                    info: info,
                    proxyHost: host,
                    proxyPort: port,
                    onStatus: { status in
                        Task { @MainActor in
                            self.updateStatusText = status
                        }
                    }
                )
            } catch {
                self.isInstallingUpdate = false
                self.updateStatusText = nil
                self.updateNoticeTitle = "更新提示"
                self.updateNoticeMessage = error.localizedDescription
                self.showUpdateNoticeAlert = true
            }
        }
    }
}

// MARK: - SwiftUI App

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

struct ClaudeEnvGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var vm = GuardViewModel()

    var body: some Scene {
        WindowGroup("Claude Env Guard") {
            MainGuardView(vm: vm)
                .preferredColorScheme(.dark)
                .frame(minWidth: 580, idealWidth: 660, minHeight: 640, idealHeight: 780)
        }
        .defaultSize(width: 660, height: 780)
    }
}

struct MainGuardView: View {
    @ObservedObject var vm: GuardViewModel

    var body: some View {
        ZStack {
            GuardTheme.bgSurface.ignoresSafeArea()

            VStack(spacing: 14) {
                headerSection
                profileSection

                if let statusText = vm.updateStatusText {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(statusText)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(GuardTheme.textPrimary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(GuardTheme.neutralBg)
                    .cornerRadius(8)
                }

                verdictCard
                actionButtonsSection

                if let err = vm.bannerError {
                    Text(err)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(GuardTheme.failFg)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .background(GuardTheme.failBg)
                        .cornerRadius(8)
                }

                ScrollView {
                    LazyVStack(spacing: 10) {
                        if let checks = vm.report?.checks {
                            ForEach(checks) { item in
                                CheckCardView(item: item)
                            }
                        } else if vm.isChecking {
                            HStack(spacing: 10) {
                                ProgressView().controlSize(.small)
                                Text("正在并行执行 7 项防泄露环境检测（SOCKS5 监听 / 出口 IP / STUN / IPv6 / DNS / 防火墙 / 官方状态）...")
                                    .font(.system(size: 13))
                                    .foregroundColor(GuardTheme.textSecondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                            .background(GuardTheme.cardSurface)
                            .overlay(
                                RoundedRectangle(cornerRadius: 10)
                                    .stroke(GuardTheme.cardStroke, lineWidth: 1)
                            )
                            .cornerRadius(10)
                        } else {
                            Text(vm.currentProfile == nil
                                ? "尚未添加出口档案。点击上方「+ 新增」创建你的第一个节点档案后开始检测。"
                                : "点击「重新检测」开始核验当前网络与隔离通道。")
                                .font(.system(size: 13))
                                .foregroundColor(GuardTheme.textSecondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(16)
                                .background(GuardTheme.cardSurface)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10)
                                        .stroke(GuardTheme.cardStroke, lineWidth: 1)
                                )
                                .cornerRadius(10)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            .padding(18)
        }
        .onAppear {
            if vm.currentProfile != nil && vm.report == nil && !vm.isChecking {
                vm.runAudit()
            }
        }
        .sheet(isPresented: $vm.showingEditor) {
            ProfileEditorSheet(vm: vm)
        }
        .alert("发现新版本 \(vm.availableUpdate?.tagName ?? "")", isPresented: $vm.showUpdateAvailableAlert) {
            Button("立即更新并重启") {
                vm.installAvailableUpdate()
            }
            Button("暂不更新", role: .cancel) {}
        } message: {
            if let info = vm.availableUpdate {
                Text("当前版本：v\(AppMeta.currentVersion)\n最新版本：v\(info.versionName)\n包名：\(info.assetName)\n\n更新说明：\n\(info.releaseNotes)")
            }
        }
        .alert(vm.updateNoticeTitle, isPresented: $vm.showUpdateNoticeAlert) {
            Button("确定", role: .cancel) {}
        } message: {
            Text(vm.updateNoticeMessage)
        }
    }

    private var headerSection: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Claude Env Guard")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundColor(GuardTheme.textPrimary)
                let portLabel = vm.currentProfile.map { "\($0.proxyHost):\($0.proxyPort)" } ?? "未选择档案"
                Text("macOS Fail-Closed 防泄露门禁 · 专用 SOCKS5 \(portLabel)")
                    .font(.system(size: 12))
                    .foregroundColor(GuardTheme.textSecondary)
            }
            Spacer()
            Button {
                vm.checkForUpdates()
            } label: {
                Text(vm.isCheckingUpdate ? "检查中..." : "检查更新")
                    .font(.system(size: 12, weight: .medium))
            }
            .buttonStyle(.bordered)
            .disabled(vm.isCheckingUpdate || vm.isInstallingUpdate)

            Text("v\(AppMeta.currentVersion)")
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .foregroundColor(GuardTheme.neutralFg)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(GuardTheme.neutralBg)
                .cornerRadius(6)
        }
    }

    private var profileSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                if vm.profiles.isEmpty {
                    Text("尚未配置出口档案")
                        .font(.system(size: 13))
                        .foregroundColor(GuardTheme.warnFg)
                } else {
                    Picker("出口档案", selection: $vm.selectedProfileId) {
                        ForEach(vm.profiles) { profile in
                            Text("\(profile.name) (\(profile.targetIp))").tag(Optional(profile.id))
                        }
                    }
                    .labelsHidden()
                }
                Spacer()
                Button("+ 新增") {
                    vm.openNewProfileEditor()
                }
                .buttonStyle(.borderedProminent)
                .tint(GuardTheme.accentBlue)

                Button("编辑") {
                    vm.openCurrentProfileEditor()
                }
                .buttonStyle(.bordered)
                .disabled(vm.currentProfile == nil)

                Button("删除") {
                    vm.deleteCurrentProfile()
                }
                .buttonStyle(.bordered)
                .disabled(vm.currentProfile == nil)
            }

            if let p = vm.currentProfile {
                HStack {
                    Text("目标出口：\(p.targetIp) · 代理：\(p.proxyHost):\(p.proxyPort)")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundColor(GuardTheme.textPrimary)
                    Spacer()
                    Text("隔离资料库：\(p.chromeProfileDir)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(GuardTheme.textSecondary)
                }
            }
        }
        .padding(12)
        .background(GuardTheme.cardSurface)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(GuardTheme.cardStroke, lineWidth: 1)
        )
        .cornerRadius(10)
    }

    private var verdictCard: some View {
        let style = verdictStyle
        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(style.title)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(style.fg)
                Text(style.subtitle)
                    .font(.system(size: 12))
                    .foregroundColor(GuardTheme.textPrimary.opacity(0.9))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
        .padding(14)
        .background(style.bg)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(style.fg.opacity(0.35), lineWidth: 1)
        )
        .cornerRadius(10)
    }

    private var verdictStyle: (title: String, subtitle: String, bg: Color, fg: Color) {
        guard let profile = vm.currentProfile else {
            return (
                "🔒 等待配置档案",
                "点击上方「+ 新增」创建节点档案（填写名称、预期出口 IP 与本地 SOCKS5 端口）。",
                GuardTheme.neutralBg,
                GuardTheme.neutralFg
            )
        }
        if vm.isChecking {
            return (
                "⏳ 正在检测环境...",
                "目标锁定出口：\(profile.targetIp)（\(profile.name)）",
                GuardTheme.neutralBg,
                GuardTheme.neutralFg
            )
        }
        guard let report = vm.report else {
            return (
                "🔒 等待检测",
                "点击「重新检测」核验当前出口通道。",
                GuardTheme.neutralBg,
                GuardTheme.neutralFg
            )
        }
        let failCount = report.checks.filter { $0.status == .fail }.count
        let warnCount = report.checks.filter { $0.status == .warn }.count

        switch report.verdict {
        case .pass:
            return (
                "✅ 环境安全 · 允许放行",
                "7 项检查全部通过，目标出口 \(report.targetIp) 一致。将启动隔离资料库 \(profile.chromeProfileDir)。",
                GuardTheme.passBg,
                GuardTheme.passFg
            )
        case .warnPass:
            return (
                "⚠️ 基本安全 · 可放行（\(warnCount) 项提醒）",
                "无红线泄露（出口 \(report.targetIp) 匹配），建议查看下方黄色提醒后放行。",
                GuardTheme.warnBg,
                GuardTheme.warnFg
            )
        case .blocked:
            return (
                "❌ 禁止放行（\(failCount) 项红线未通过）",
                "已锁定启动入口，请处理下方红色拦截项后点击「重新检测」。",
                GuardTheme.failBg,
                GuardTheme.failFg
            )
        }
    }

    private var actionButtonsSection: some View {
        VStack(spacing: 8) {
            HStack(spacing: 10) {
                Button {
                    vm.runAudit()
                } label: {
                    Label(vm.isChecking ? "检测中..." : "重新检测", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.bordered)
                .disabled(vm.isChecking || vm.currentProfile == nil)

                Button {
                    vm.openIsolatedChrome(url: "https://claude.ai")
                } label: {
                    Label("打开隔离 Claude Chrome", systemImage: "lock.shield.fill")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .tint(vm.canOpenClaude ? GuardTheme.accentBlue : GuardTheme.neutralBg)
                .disabled(!vm.canOpenClaude)
            }

            HStack(spacing: 10) {
                Button {
                    vm.openIsolatedChrome(url: "https://browserleaks.com/webrtc")
                } label: {
                    Label("BrowserLeaks WebRTC", systemImage: "waveform.path.ecg")
                        .font(.system(size: 12))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 3)
                }
                .buttonStyle(.bordered)
                .disabled(!vm.isProxyPortReady || vm.isChecking)

                Button {
                    vm.openIsolatedChrome(url: "https://browserleaks.com/dns")
                } label: {
                    Label("BrowserLeaks DNS", systemImage: "network")
                        .font(.system(size: 12))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 3)
                }
                .buttonStyle(.bordered)
                .disabled(!vm.isProxyPortReady || vm.isChecking)
            }
        }
    }
}

struct ProfileEditorSheet: View {
    @ObservedObject var vm: GuardViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(vm.editingProfile == nil ? "新增出口档案" : "编辑出口档案")
                .font(.system(size: 17, weight: .bold))

            VStack(alignment: .leading, spacing: 6) {
                Text("档案名称（例如：主力节点）")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                TextField("例如：Primary US", text: $vm.draftName)
                    .textFieldStyle(.roundedBorder)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("目标出口 IPv4（例如：203.0.113.10）")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                TextField("203.0.113.10", text: $vm.draftTargetIp)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 13, design: .monospaced))
            }

            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("本地 SOCKS5 地址")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                    TextField("127.0.0.1", text: $vm.draftProxyHost)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 13, design: .monospaced))
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("端口")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                    TextField("17899", text: $vm.draftProxyPort)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 13, design: .monospaced))
                        .frame(width: 100)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Chrome 独立资料目录名（留空默认同档案名）")
                    .font(.system(size: 12))
                    .foregroundColor(.secondary)
                TextField("例如：PrimaryUS", text: $vm.draftChromeDir)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 13, design: .monospaced))
            }

            if let validationError = vm.draftValidationError {
                Text(validationError)
                    .font(.system(size: 12))
                    .foregroundColor(.red)
            }

            HStack {
                Spacer()
                Button("取消") { vm.showingEditor = false }
                    .keyboardShortcut(.cancelAction)
                Button("保存") {
                    let cleanName = vm.draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanIp = vm.draftTargetIp.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanHost = vm.draftProxyHost.trimmingCharacters(in: .whitespacesAndNewlines)
                    let port = Int(vm.draftProxyPort.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0

                    guard !cleanName.isEmpty else {
                        vm.draftValidationError = "档案名称不能为空。"
                        return
                    }
                    guard EnvPolicies.isValidIpv4(cleanIp) else {
                        vm.draftValidationError = "请输入合法的 IPv4 地址。"
                        return
                    }
                    guard !cleanHost.isEmpty else {
                        vm.draftValidationError = "SOCKS5 地址不能为空。"
                        return
                    }
                    guard EnvPolicies.isValidPort(port) else {
                        vm.draftValidationError = "SOCKS5 端口须在 1–65535 之间。"
                        return
                    }
                    vm.saveProfile(name: cleanName, targetIp: cleanIp, proxyHost: cleanHost, proxyPort: port, chromeDir: vm.draftChromeDir)
                    vm.showingEditor = false
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 440)
    }
}

struct CheckCardView: View {
    let item: CheckResult

    private var badgeStyle: (bg: Color, fg: Color) {
        switch item.status {
        case .pass: return (GuardTheme.passBg, GuardTheme.passFg)
        case .warn: return (GuardTheme.warnBg, GuardTheme.warnFg)
        case .fail: return (GuardTheme.failBg, GuardTheme.failFg)
        }
    }

    var body: some View {
        let style = badgeStyle
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(GuardTheme.textPrimary)
                Spacer()
                Text(item.status.rawValue)
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(style.fg)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(style.bg)
                    .cornerRadius(6)
            }

            Text(item.detail)
                .font(.system(size: 12))
                .foregroundColor(GuardTheme.textSecondary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            if let hint = item.fixHint, !hint.isEmpty {
                Text("建议：\(hint)")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(item.status == .fail ? GuardTheme.failFg : GuardTheme.warnFg)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .background(GuardTheme.cardSurface)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(item.status == .fail ? GuardTheme.failFg.opacity(0.45) : GuardTheme.cardStroke, lineWidth: 1)
        )
        .cornerRadius(10)
    }
}
