import AppKit
import CryptoKit
import Foundation

struct UpdateReleaseInfo: Sendable {
    let tagName: String
    let versionName: String
    let releaseNotes: String
    let assetName: String
    let downloadUrl: String
    let expectedSha256: String?
}

enum UpdateCheckOutcome: Sendable {
    case upToDate(current: String, latest: String)
    case available(current: String, info: UpdateReleaseInfo)
    case failed(String)
}

enum AppUpdaterError: LocalizedError {
    case missingChecksum
    case checksumMismatch(expected: String, actual: String)
    case downloadFailed(String)
    case extractFailed(String)
    case manualInstallRequired(appURL: URL, reason: String)

    var errorDescription: String? {
        switch self {
        case .missingChecksum:
            return "该 Release 缺少 SHA256SUMS.txt 校验摘要，拒绝自动安装。"
        case .checksumMismatch(let expected, let actual):
            return "SHA-256 校验失败！预期 \(expected)，实测 \(actual)"
        case .downloadFailed(let msg):
            return "下载失败：\(msg)"
        case .extractFailed(let msg):
            return "解压校验失败：\(msg)"
        case .manualInstallRequired(_, let reason):
            return reason
        }
    }
}

enum AppUpdater {

    static func normalizeVersionSegments(_ raw: String) -> [Int] {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("v") || s.hasPrefix("V") {
            s = String(s.dropFirst())
        }
        let core = s.split(separator: "-", maxSplits: 1).first.map(String.init) ?? s
        let withoutMeta = core.split(separator: "+", maxSplits: 1).first.map(String.init) ?? core
        if withoutMeta.isEmpty { return [] }
        return withoutMeta.split(separator: ".").map { seg in
            let digits = seg.prefix { $0.isASCII && $0.isNumber }
            return Int(digits) ?? 0
        }
    }

    static func isNewerVersion(remote: String, current: String) -> Bool {
        let rParts = normalizeVersionSegments(remote)
        let cParts = normalizeVersionSegments(current)
        guard !rParts.isEmpty, !cParts.isEmpty else { return false }
        let maxLen = max(rParts.count, cParts.count)
        for i in 0..<maxLen {
            let r = i < rParts.count ? rParts[i] : 0
            let c = i < cParts.count ? cParts[i] : 0
            if r != c { return r > c }
        }
        return false
    }

    static func parseSha256Manifest(_ text: String, filename: String) -> String? {
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            let parts = line.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
            guard parts.count == 2 else { continue }
            let hash = String(parts[0]).lowercased()
            guard hash.count == 64, hash.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }) else {
                continue
            }
            var fileToken = String(parts[1]).trimmingCharacters(in: .whitespaces)
            if fileToken.hasPrefix("*") {
                fileToken = String(fileToken.dropFirst())
            }
            let baseName = (fileToken as NSString).lastPathComponent
            if baseName == filename {
                return hash
            }
        }
        return nil
    }

    static func computeSha256(fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        while autoreleasepool(invoking: {
            let chunk = handle.readData(ofLength: 64 * 1024)
            if chunk.isEmpty { return false }
            hasher.update(data: chunk)
            return true
        }) {}
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func checkForUpdate(
        currentVersion: String = AppMeta.currentVersion,
        repoSlug: String = AppMeta.githubRepo,
        proxyHost: String = "127.0.0.1",
        proxyPort: Int = 17899
    ) async -> UpdateCheckOutcome {
        await Task.detached(priority: .userInitiated) {
            let apiUrl = "https://api.github.com/repos/\(repoSlug)/releases/latest"
            let useProxy = EnvPolicies.isValidPort(proxyPort)
                && EnvChecker.checkTcpPortOpen(host: proxyHost, port: UInt16(proxyPort), timeoutMs: 800)

            guard let rawJson = fetchText(url: apiUrl, proxyHost: useProxy ? proxyHost : nil, proxyPort: proxyPort) else {
                return .failed("无法连接到 GitHub Releases（\(repoSlug)），请检查网络或代理。")
            }
            guard let jsonData = rawJson.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
                return .failed("GitHub Releases 响应 JSON 无效。")
            }

            let tagName = (obj["tag_name"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !tagName.isEmpty else {
                return .failed("Release 响应缺少版本号。")
            }
            var latestVer = tagName
            if latestVer.hasPrefix("v") || latestVer.hasPrefix("V") {
                latestVer = String(latestVer.dropFirst())
            }

            if !isNewerVersion(remote: latestVer, current: currentVersion) {
                return .upToDate(current: currentVersion, latest: latestVer)
            }

            let notesRaw = (obj["body"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let notes = notesRaw.isEmpty ? "常规版本更新与安全校验增强。" : notesRaw
            let rawAssets = obj["assets"] as? [[String: Any]] ?? []
            var zipName: String?
            var zipUrl: String?
            var sumsUrl: String?

            for asset in rawAssets {
                let name = (asset["name"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let url = (asset["browser_download_url"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty, !url.isEmpty else { continue }
                let lower = name.lowercased()
                if lower == "sha256sums.txt" {
                    sumsUrl = url
                } else if lower.hasSuffix(".zip") && lower.contains("macos") {
                    zipName = name
                    zipUrl = url
                } else if zipName == nil && lower.hasSuffix(".zip") {
                    zipName = name
                    zipUrl = url
                }
            }

            guard let finalZipName = zipName, let finalZipUrl = zipUrl else {
                return .failed("最新版本 \(tagName) 未附带 macOS ZIP 压缩包。")
            }

            var expectedSha: String?
            if let sumsUrl,
               let manifestText = fetchText(url: sumsUrl, proxyHost: useProxy ? proxyHost : nil, proxyPort: proxyPort) {
                expectedSha = parseSha256Manifest(manifestText, filename: finalZipName)
            }

            return .available(
                current: currentVersion,
                info: UpdateReleaseInfo(
                    tagName: tagName,
                    versionName: latestVer,
                    releaseNotes: notes,
                    assetName: finalZipName,
                    downloadUrl: finalZipUrl,
                    expectedSha256: expectedSha
                )
            )
        }.value
    }

    static func downloadVerifyAndInstall(
        info: UpdateReleaseInfo,
        proxyHost: String = "127.0.0.1",
        proxyPort: Int = 17899,
        onStatus: @escaping @Sendable (String) -> Void
    ) async throws {
        guard let expectedHash = info.expectedSha256?.lowercased(), !expectedHash.isEmpty else {
            throw AppUpdaterError.missingChecksum
        }

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClaudeEnvGuardUpdate-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)

        let safeZipName = info.assetName.replacingOccurrences(of: "/", with: "_")
        let zipURL = workDir.appendingPathComponent(safeZipName)
        let extractDir = workDir.appendingPathComponent("extracted", isDirectory: true)

        onStatus("正在下载 \(info.assetName)...")
        let useProxy = EnvPolicies.isValidPort(proxyPort)
            && EnvChecker.checkTcpPortOpen(host: proxyHost, port: UInt16(proxyPort), timeoutMs: 800)

        var curlArgs = ["-sSL", "--fail", "--max-time", "120", "-o", zipURL.path]
        if useProxy {
            curlArgs.insert(contentsOf: ["--proxy", "socks5h://\(proxyHost):\(proxyPort)"], at: 0)
        }
        curlArgs.append(info.downloadUrl)

        guard let dlRes = EnvChecker.runProcess("/usr/bin/curl", args: curlArgs, timeoutSeconds: 130),
              dlRes.exitCode == 0 else {
            try? FileManager.default.removeItem(at: workDir)
            throw AppUpdaterError.downloadFailed("下载更新包时发生网络错误。")
        }

        onStatus("正在校验 SHA-256 摘要...")
        let actualHash = try computeSha256(fileURL: zipURL)
        guard actualHash == expectedHash else {
            try? FileManager.default.removeItem(at: workDir)
            throw AppUpdaterError.checksumMismatch(expected: expectedHash, actual: actualHash)
        }

        onStatus("正在解压新版应用...")
        try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: true)
        guard let unzipRes = EnvChecker.runProcess("/usr/bin/ditto", args: ["-xk", zipURL.path, extractDir.path], timeoutSeconds: 45),
              unzipRes.exitCode == 0 else {
            try? FileManager.default.removeItem(at: workDir)
            throw AppUpdaterError.extractFailed("无法解压 \(info.assetName)。")
        }

        guard let newAppURL = findAppBundle(in: extractDir) else {
            try? FileManager.default.removeItem(at: workDir)
            throw AppUpdaterError.extractFailed("压缩包中未找到有效的 .app 应用。")
        }

        let currentBundleURL = Bundle.main.bundleURL
        let canInPlaceReplace = currentBundleURL.path.hasSuffix(".app")
            && FileManager.default.isWritableFile(atPath: currentBundleURL.deletingLastPathComponent().path)

        guard canInPlaceReplace else {
            NSWorkspace.shared.activateFileViewerSelecting([newAppURL])
            throw AppUpdaterError.manualInstallRequired(
                appURL: newAppURL,
                reason: "新版已下载并完成 SHA-256 校验，已在 Finder 打开。由于当前目录只读或未以 .app 运行，请手动将新版拖入「应用程序」替换。"
            )
        }

        onStatus("正在原位替换并重启新版...")
        let pid = ProcessInfo.processInfo.processIdentifier
        let scriptURL = workDir.appendingPathComponent("apply_update.sh")
        let backupURL = workDir.appendingPathComponent("backup.app")
        let script = """
        #!/usr/bin/env bash
        set -euo pipefail
        TARGET_APP="$1"
        NEW_APP="$2"
        BACKUP_APP="$3"
        WORK_DIR="$4"
        OLD_PID="$5"

        for _ in $(seq 1 40); do
          if ! kill -0 "$OLD_PID" 2>/dev/null; then
            break
          fi
          sleep 0.25
        done

        mv "$TARGET_APP" "$BACKUP_APP"
        if /usr/bin/ditto "$NEW_APP" "$TARGET_APP"; then
          rm -rf "$WORK_DIR"
          /usr/bin/open -n "$TARGET_APP"
        else
          mv "$BACKUP_APP" "$TARGET_APP" || true
          exit 1
        fi
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = [scriptURL.path, currentBundleURL.path, newAppURL.path, backupURL.path, workDir.path, String(pid)]
        try proc.run()

        await MainActor.run {
            NSApplication.shared.terminate(nil)
        }
    }

    private static func findAppBundle(in dir: URL) -> URL? {
        guard let items = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else {
            return nil
        }
        if let direct = items.first(where: { $0.pathExtension == "app" }) {
            let exe = direct.appendingPathComponent("Contents/MacOS/ClaudeEnvGuard")
            if FileManager.default.isExecutableFile(atPath: exe.path) {
                return direct
            }
        }
        return nil
    }

    private static func fetchText(url: String, proxyHost: String?, proxyPort: Int) -> String? {
        var args = [
            "-sSL",
            "--fail",
            "--max-time", "10",
            "-H", "Accept: application/vnd.github+json",
            "-H", "User-Agent: ClaudeEnvGuard-Updater",
        ]
        if let proxyHost, !proxyHost.isEmpty {
            args.insert(contentsOf: ["--proxy", "socks5h://\(proxyHost):\(proxyPort)"], at: 0)
        }
        args.append(url)
        guard let res = EnvChecker.runProcess("/usr/bin/curl", args: args, timeoutSeconds: 12),
              res.exitCode == 0 else {
            return nil
        }
        return res.stdout
    }
}
