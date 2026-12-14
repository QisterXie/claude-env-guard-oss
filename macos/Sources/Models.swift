import Foundation

enum AppMeta {
    static let githubRepo = "QisterXie/claude-env-guard-oss"
    static let appDisplayName = "Claude Env Guard"

    static var currentVersion: String {
        if let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
           !ver.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return ver.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return "1.0.0"
    }
}

enum CheckStatus: String, Sendable {
    case pass = "PASS"
    case warn = "WARN"
    case fail = "FAIL"
}

enum GateVerdict: String, Sendable {
    case pass = "PASS"
    case warnPass = "WARN_PASS"
    case blocked = "BLOCKED"
}

struct ExitProfile: Codable, Identifiable, Equatable, Sendable {
    let id: UUID
    var name: String
    var targetIp: String
    var proxyHost: String
    var proxyPort: Int
    var chromeProfileDir: String

    init(
        id: UUID = UUID(),
        name: String,
        targetIp: String,
        proxyHost: String = "127.0.0.1",
        proxyPort: Int = 17899,
        chromeProfileDir: String
    ) {
        self.id = id
        self.name = name
        self.targetIp = targetIp
        self.proxyHost = proxyHost
        self.proxyPort = proxyPort
        self.chromeProfileDir = chromeProfileDir
    }

    var resolvedChromeProfilePath: String {
        let trimmed = chromeProfileDir.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("/") {
            return trimmed
        }
        if trimmed.hasPrefix("~/") {
            let rel = String(trimmed.dropFirst(2))
            return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(rel).path
        }
        let safeFolder = trimmed
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: "..", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let folderName = safeFolder.isEmpty ? "profile-\(id.uuidString.prefix(8))" : safeFolder
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ClaudeEnvGuard/Profiles", isDirectory: true)
            .appendingPathComponent(folderName, isDirectory: true)
            .path
    }
}

final class ProfileStore {
    private let fileURL: URL
    private let selectedKey = "oss_selected_profile_uuid"

    init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            self.fileURL = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/ClaudeEnvGuard/profiles.json")
        }
    }

    func load() -> [ExitProfile] {
        guard let data = try? Data(contentsOf: fileURL),
              let decoded = try? JSONDecoder().decode([ExitProfile].self, from: data) else {
            return []
        }
        return decoded
    }

    func save(_ profiles: [ExitProfile]) throws {
        let dir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(profiles)
        try data.write(to: fileURL, options: .atomic)
    }

    func loadSelectedId() -> UUID? {
        guard let raw = UserDefaults.standard.string(forKey: selectedKey) else { return nil }
        return UUID(uuidString: raw)
    }

    func saveSelectedId(_ id: UUID?) {
        if let id {
            UserDefaults.standard.set(id.uuidString, forKey: selectedKey)
        } else {
            UserDefaults.standard.removeObject(forKey: selectedKey)
        }
    }
}

struct CheckResult: Identifiable, Sendable {
    let id: String
    let title: String
    let status: CheckStatus
    let detail: String
    let fixHint: String?

    init(id: String, title: String, status: CheckStatus, detail: String, fixHint: String? = nil) {
        self.id = id
        self.title = title
        self.status = status
        self.detail = detail
        self.fixHint = fixHint
    }
}

struct AuditReport: Sendable {
    let targetIp: String
    let proxyHost: String
    let proxyPort: Int
    let verdict: GateVerdict
    let checks: [CheckResult]
    let timestamp: Date
}

enum EnvPolicies {
    static let cnIpv6Prefixes = ["2408:", "2409:", "240a:", "240e:", "2400:"]
    static let domesticDnsServers: Set<String> = [
        "114.114.114.114",
        "114.114.115.115",
        "223.5.5.5",
        "223.6.6.6",
        "119.29.29.29",
        "180.76.76.76",
        "1.2.4.8",
        "210.2.4.8",
    ]

    static func isValidIpv4(_ ip: String) -> Bool {
        let trimmed = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy({ $0.isASCII && $0.isNumber }) else {
                return false
            }
            if part.count > 1 && part.first == "0" {
                return false
            }
            guard let val = Int(part), (0...255).contains(val) else {
                return false
            }
        }
        return true
    }

    static func isValidPort(_ port: Int) -> Bool {
        (1...65535).contains(port)
    }

    static func isChineseCarrierIpv6(_ address: String) -> Bool {
        let base = address.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? address
        let norm = base.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return cnIpv6Prefixes.contains { norm.hasPrefix($0) }
    }

    static func isKnownDomesticDns(_ ip: String) -> Bool {
        let base = ip.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ip
        let norm = base.trimmingCharacters(in: .whitespacesAndNewlines)
        return domesticDnsServers.contains(norm)
    }

    static func computeVerdict(_ checks: [CheckResult]) -> GateVerdict {
        if checks.contains(where: { $0.status == .fail }) {
            return .blocked
        }
        if checks.contains(where: { $0.status == .warn }) {
            return .warnPass
        }
        return .pass
    }

    static func hasHostsBlockForClaude(_ hostsContent: String) -> Bool {
        for rawLine in hostsContent.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let clean = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? line
            let tokens = clean.split(whereSeparator: { $0.isWhitespace }).map { String($0).lowercased() }
            guard tokens.count >= 2 else { continue }
            let ip = tokens[0]
            if (ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::") && tokens.dropFirst().contains("claude.ai") {
                return true
            }
        }
        return false
    }
}
