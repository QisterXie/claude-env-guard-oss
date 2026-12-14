import Foundation
import Darwin

enum EnvChecker {

    static func runFullAuditSync(
        targetIp: String,
        proxyHost: String = "127.0.0.1",
        proxyPort: Int = 17899
    ) -> AuditReport {
        final class Box: @unchecked Sendable {
            var report: AuditReport?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        Task.detached {
            box.report = await runFullAudit(targetIp: targetIp, proxyHost: proxyHost, proxyPort: proxyPort)
            sem.signal()
        }
        sem.wait()
        return box.report ?? AuditReport(
            targetIp: targetIp,
            proxyHost: proxyHost,
            proxyPort: proxyPort,
            verdict: .blocked,
            checks: [
                CheckResult(
                    id: "internal",
                    title: "检测中断",
                    status: .fail,
                    detail: "内部异步调度未能完成，Fail-Closed 已拒绝放行。"
                )
            ],
            timestamp: Date()
        )
    }

    static func runFullAudit(
        targetIp: String,
        proxyHost: String = "127.0.0.1",
        proxyPort: Int = 17899
    ) async -> AuditReport {
        let cleanedTarget = targetIp.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedHost = proxyHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveHost = cleanedHost.isEmpty ? "127.0.0.1" : cleanedHost
        let validPort = EnvPolicies.isValidPort(proxyPort)
        let portOpen = validPort && checkTcpPortOpen(host: effectiveHost, port: UInt16(proxyPort), timeoutMs: 1500)

        let portCheck: CheckResult
        if !validPort {
            portCheck = CheckResult(
                id: "proxy_port",
                title: "1. 本地 SOCKS5 监听 (\(effectiveHost):\(proxyPort))",
                status: .fail,
                detail: "代理端口无效：\(proxyPort)（须在 1–65535 之间）。",
                fixHint: "请编辑当前档案填入正确的 SOCKS5 监听端口。"
            )
        } else if portOpen {
            portCheck = CheckResult(
                id: "proxy_port",
                title: "1. 本地 SOCKS5 监听 (\(effectiveHost):\(proxyPort))",
                status: .pass,
                detail: "检测到专用 SOCKS5 监听端口 \(effectiveHost):\(proxyPort) 正在运行。"
            )
        } else {
            portCheck = CheckResult(
                id: "proxy_port",
                title: "1. 本地 SOCKS5 监听 (\(effectiveHost):\(proxyPort))",
                status: .fail,
                detail: "\(effectiveHost):\(proxyPort) 未监听，代理通道未就绪。",
                fixHint: "请启动你的代理客户端，并在设置中开启 \(effectiveHost):\(proxyPort) 的 SOCKS5 入站监听。"
            )
        }

        async let exitTask = Task.detached(priority: .userInitiated) {
            checkTargetExit(targetIp: cleanedTarget, proxyHost: effectiveHost, proxyPort: proxyPort, portOpen: portOpen)
        }.value

        async let stunTask = Task.detached(priority: .userInitiated) {
            checkSocks5Stun(targetIp: cleanedTarget, proxyHost: effectiveHost, proxyPort: proxyPort, portOpen: portOpen)
        }.value

        async let ipv6Task = Task.detached(priority: .userInitiated) {
            checkIpv6Leaks(proxyHost: effectiveHost, proxyPort: proxyPort, portOpen: portOpen)
        }.value

        async let dnsTask = Task.detached(priority: .userInitiated) {
            checkSystemDns(portOpen: portOpen)
        }.value

        async let localGuardTask = Task.detached(priority: .userInitiated) {
            checkLocalGuards()
        }.value

        async let statusTask = Task.detached(priority: .userInitiated) {
            checkOfficialStatusAndClock(proxyHost: effectiveHost, proxyPort: proxyPort, portOpen: portOpen)
        }.value

        let checks = await [
            portCheck,
            exitTask,
            stunTask,
            ipv6Task,
            dnsTask,
            localGuardTask,
            statusTask,
        ]

        return AuditReport(
            targetIp: cleanedTarget,
            proxyHost: effectiveHost,
            proxyPort: proxyPort,
            verdict: EnvPolicies.computeVerdict(checks),
            checks: checks,
            timestamp: Date()
        )
    }

    static func checkTcpPortOpen(host: String, port: UInt16, timeoutMs: Int32 = 1500) -> Bool {
        guard let fd = StunClient.connectTcpWithTimeout(host: host, port: port, timeoutMs: timeoutMs) else {
            return false
        }
        Darwin.close(fd)
        return true
    }

    // MARK: - Individual Checks

    private static func checkTargetExit(targetIp: String, proxyHost: String, proxyPort: Int, portOpen: Bool) -> CheckResult {
        let title = "2. 目标出口 IP 核验"
        guard EnvPolicies.isValidIpv4(targetIp) else {
            return CheckResult(
                id: "exit_ip",
                title: title,
                status: .fail,
                detail: "目标 IP 格式无效：'\(targetIp)'",
                fixHint: "请编辑档案并输入合法的 IPv4 地址。"
            )
        }
        guard portOpen else {
            return CheckResult(
                id: "exit_ip",
                title: title,
                status: .fail,
                detail: "跳过探测：专用端口 \(proxyHost):\(proxyPort) 未监听，无法核验出口。",
                fixHint: "先开启代理监听 \(proxyHost):\(proxyPort)。"
            )
        }

        let ipify = curlViaSocks5(url: "https://api.ipify.org", host: proxyHost, port: proxyPort, timeoutSeconds: 7)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let actualIp: String?
        if let ipify, !ipify.isEmpty {
            actualIp = ipify
        } else {
            actualIp = curlViaSocks5(url: "https://ipv4.icanhazip.com", host: proxyHost, port: proxyPort, timeoutSeconds: 7)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let ipInfoSummary = fetchIpInfoSummary(proxyHost: proxyHost, proxyPort: proxyPort)

        guard let actualIp, !actualIp.isEmpty else {
            return CheckResult(
                id: "exit_ip",
                title: title,
                status: .fail,
                detail: "经 socks5h://\(proxyHost):\(proxyPort) 无法访问 api.ipify.org（可能断网或规则拦截）。",
                fixHint: "检查代理节点连通性并确保 api.ipify.org 未被 REJECT 规则拦截。"
            )
        }

        if actualIp != targetIp {
            let extra = ipInfoSummary.map { "\nipinfo.io 参考：\($0)" } ?? ""
            return CheckResult(
                id: "exit_ip",
                title: title,
                status: .fail,
                detail: "实测出口为 \(actualIp)，与当前档案目标 \(targetIp) 不一致！\(extra)",
                fixHint: "请在代理客户端切回目标出口节点，或切换到匹配该出口的档案。"
            )
        }

        let extra = ipInfoSummary.map { "\nipinfo.io 参考：\($0)" } ?? ""
        return CheckResult(
            id: "exit_ip",
            title: title,
            status: .pass,
            detail: "\(proxyHost):\(proxyPort) 实测出口：\(actualIp)（与目标 \(targetIp) 完全一致）。\(extra)"
        )
    }

    private static func fetchIpInfoSummary(proxyHost: String, proxyPort: Int) -> String? {
        guard let raw = curlViaSocks5(url: "https://ipinfo.io/json", host: proxyHost, port: proxyPort, timeoutSeconds: 5),
              let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let ip = obj["ip"] as? String ?? ""
        let org = obj["org"] as? String ?? ""
        let city = obj["city"] as? String ?? ""
        guard !ip.isEmpty else { return nil }
        return "\(ip) (\(org), \(city))"
    }

    private static func checkSocks5Stun(targetIp: String, proxyHost: String, proxyPort: Int, portOpen: Bool) -> CheckResult {
        let title = "3. 双路 SOCKS5 UDP STUN"
        guard portOpen else {
            return CheckResult(
                id: "stun",
                title: title,
                status: .fail,
                detail: "专用端口 \(proxyHost):\(proxyPort) 未监听，无法执行 SOCKS5 UDP ASSOCIATE 探测。",
                fixHint: "请先恢复本地 SOCKS5 监听。"
            )
        }

        let pUInt16 = UInt16(clamping: proxyPort)
        let box = StunResultsBox()
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            box.google = StunClient.queryViaSocks5(proxyHost: proxyHost, proxyPort: pUInt16, stunHost: "stun.l.google.com", stunPort: 19302)
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            box.cloudflare = StunClient.queryViaSocks5(proxyHost: proxyHost, proxyPort: pUInt16, stunHost: "stun.cloudflare.com", stunPort: 3478)
            group.leave()
        }
        group.wait()

        let probes = [box.google, box.cloudflare].compactMap { $0 }
        let mismatched = probes.filter { $0.reflexiveIp != nil && $0.reflexiveIp != targetIp }
        let matched = probes.filter { $0.reflexiveIp == targetIp }

        if !mismatched.isEmpty {
            let desc = probes.map { p in
                let v = p.reflexiveIp ?? "阻断/超时(\(p.error ?? "err"))"
                return "• \(p.host):\(p.port) → \(v)"
            }.joined(separator: "\n")
            return CheckResult(
                id: "stun",
                title: title,
                status: .fail,
                detail: "检测到 UDP STUN 出口与目标 \(targetIp) 不一致：\n\(desc)",
                fixHint: "请确认当前节点开启 udp: true，且规则未将 STUN 分流到其它节点或回落直连。"
            )
        }

        if matched.count == probes.count && !matched.isEmpty {
            return CheckResult(
                id: "stun",
                title: title,
                status: .pass,
                detail: "Google STUN 与 Cloudflare STUN 经 SOCKS5 UDP 均返回 \(targetIp)（TCP/UDP 出口完全一致）。"
            )
        }

        if !matched.isEmpty {
            return CheckResult(
                id: "stun",
                title: title,
                status: .pass,
                detail: "已匹配 STUN 出口 \(targetIp)（部分 STUN 端口超时但无串 IP）。"
            )
        }

        let errDesc = probes.map { "• \($0.host):\($0.port) → \($0.error ?? "超时")" }.joined(separator: "\n")
        return CheckResult(
            id: "stun",
            title: title,
            status: .warn,
            detail: "两路 SOCKS5 UDP STUN 均未返回公网 IP（UDP 可能受限，未见直连泄露）：\n\(errDesc)",
            fixHint: "若节点禁用了 UDP 此状态正常；如节点支持 UDP，请检查代理客户端 UDP 转发设置。"
        )
    }

    private final class StunResultsBox: @unchecked Sendable {
        var google: StunResult?
        var cloudflare: StunResult?
    }

    private static func checkIpv6Leaks(proxyHost: String, proxyPort: Int, portOpen: Bool) -> CheckResult {
        let title = "4. IPv6 泄露检查"
        var localCnV6 = [String]()
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?

        if getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr {
            defer { freeifaddrs(ifaddrPtr) }
            var cursor: UnsafeMutablePointer<ifaddrs>? = first
            while let ifa = cursor {
                defer { cursor = ifa.pointee.ifa_next }
                guard let sa = ifa.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET6) else { continue }
                let flags = Int32(ifa.pointee.ifa_flags)
                if (flags & IFF_LOOPBACK) != 0 { continue }

                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let rc = getnameinfo(
                    sa,
                    socklen_t(sa.pointee.sa_len),
                    &hostBuf,
                    socklen_t(hostBuf.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
                guard rc == 0 else { continue }
                let rawAddr = String(cString: hostBuf)
                let cleanAddr = rawAddr.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? rawAddr
                let lower = cleanAddr.lowercased()

                if lower == "::1" || lower.hasPrefix("fe80:") || lower.hasPrefix("fc") || lower.hasPrefix("fd") {
                    continue
                }
                if EnvPolicies.isChineseCarrierIpv6(cleanAddr) {
                    let ifName = String(cString: ifa.pointee.ifa_name)
                    localCnV6.append("\(ifName): \(cleanAddr)")
                }
            }
        }

        let remoteV6: String?
        if portOpen {
            remoteV6 = curlViaSocks5(url: "https://api6.ipify.org", host: proxyHost, port: proxyPort, timeoutSeconds: 4)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            remoteV6 = nil
        }

        let remoteCn = remoteV6.map { EnvPolicies.isChineseCarrierIpv6($0) } ?? false
        if remoteCn, let remoteV6 {
            return CheckResult(
                id: "ipv6",
                title: title,
                status: .fail,
                detail: "代理远端 IPv6 出口实测为中国运营商 IP：\(remoteV6)！",
                fixHint: "请在终端将本机网卡设为仅链路本地 IPv6（如 networksetup -setv6linklocal Wi-Fi）并检查代理 IPv6 策略。"
            )
        }

        if !localCnV6.isEmpty {
            return CheckResult(
                id: "ipv6",
                title: title,
                status: .fail,
                detail: "本机物理网卡存在国内运营商公网 IPv6（\(localCnV6.joined(separator: ", "))）！",
                fixHint: "建议执行 networksetup -setv6linklocal Wi-Fi 关闭本机公网 IPv6（仅保留 Link-Local）。"
            )
        }

        let remoteText = (remoteV6?.isEmpty == false) ? remoteV6! : "已阻断/仅 IPv4"
        return CheckResult(
            id: "ipv6",
            title: title,
            status: .pass,
            detail: "本机网卡无国内运营商公网 IPv6；经代理 api6.ipify.org 测试：\(remoteText)。"
        )
    }

    private static func checkSystemDns(portOpen: Bool) -> CheckResult {
        let title = "5. 系统底层 DNS 审计"
        guard let res = runProcess("/usr/sbin/scutil", args: ["--dns"], timeoutSeconds: 5.0), res.exitCode == 0 else {
            return CheckResult(
                id: "dns",
                title: title,
                status: .warn,
                detail: "未能读取 scutil --dns 输出。",
                fixHint: "可在终端运行 scutil --dns 复核。"
            )
        }

        let servers = parsePrimaryDnsServers(from: res.stdout)
        let domesticFound = servers.filter { EnvPolicies.isKnownDomesticDns($0) }

        if !portOpen && !domesticFound.isEmpty {
            return CheckResult(
                id: "dns",
                title: title,
                status: .fail,
                detail: "专用代理未开启，且系统底层 DNS 含国内服务器：\(domesticFound.joined(separator: ", "))",
                fixHint: "立即开启代理后再进行访问，切勿无代理直连。"
            )
        }
        if servers.isEmpty {
            return CheckResult(
                id: "dns",
                title: title,
                status: .warn,
                detail: "未从主 resolver 解析到活跃 DNS 服务器。",
                fixHint: "建议启动隔离 Chrome 后点击下方 BrowserLeaks DNS 复核。"
            )
        }
        if !domesticFound.isEmpty {
            return CheckResult(
                id: "dns",
                title: title,
                status: .warn,
                detail: "系统网卡占位 DNS 含 \(domesticFound.joined(separator: ", "))（全部：\(servers.joined(separator: ", "))）；通过本应用启动的隔离 Chrome 已强制 --host-resolver-rules 走远端 SOCKS5 解析。",
                fixHint: "放行后可点「BrowserLeaks DNS」确认浏览器无国内公共 DNS。"
            )
        }
        return CheckResult(
            id: "dns",
            title: title,
            status: .pass,
            detail: "主链路 DNS：\(servers.joined(separator: ", "))（未发现已知国内公共 DNS）。"
        )
    }

    static func parsePrimaryDnsServers(from scutilOutput: String) -> [String] {
        var result = [String]()
        var seen = Set<String>()
        var currentIsAuxDomain = false
        var currentServers = [String]()

        func flushBlock() {
            if !currentIsAuxDomain {
                for s in currentServers where !seen.contains(s) {
                    seen.insert(s)
                    result.append(s)
                }
            }
            currentIsAuxDomain = false
            currentServers.removeAll()
        }

        for rawLine in scutilOutput.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("DNS configuration (for scoped queries)") {
                flushBlock()
                break
            }
            if line.hasPrefix("resolver #") {
                flushBlock()
                continue
            }
            if line.hasPrefix("domain") {
                if let colonIdx = line.firstIndex(of: ":") {
                    let dom = line[line.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces).lowercased()
                    if dom == "local" || dom.hasSuffix(".arpa") || dom.hasSuffix(".local") {
                        currentIsAuxDomain = true
                    }
                }
            } else if line.hasPrefix("options") && line.lowercased().contains("mdns") {
                currentIsAuxDomain = true
            } else if line.hasPrefix("nameserver[") {
                if let colonIdx = line.firstIndex(of: ":") {
                    let rawIp = line[line.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
                    let ip = rawIp.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? rawIp
                    if !ip.isEmpty {
                        currentServers.append(ip)
                    }
                }
            }
        }
        flushBlock()
        return result
    }

    private static func checkLocalGuards() -> CheckResult {
        let title = "6. 本地防线 (/etc/hosts + 防火墙)"

        let hostsContent = (try? String(contentsOfFile: "/etc/hosts", encoding: .utf8)) ?? ""
        let hostsOk = EnvPolicies.hasHostsBlockForClaude(hostsContent)

        var firewallOk = false
        var firewallSummary = "未检测到已激活的出站防火墙扩展"
        if let res = runProcess("/usr/bin/systemextensionsctl", args: ["list"], timeoutSeconds: 5.0), res.exitCode == 0 {
            for line in res.stdout.components(separatedBy: .newlines) {
                let lower = line.lowercased()
                let isKnownFw = lower.contains("com.objective-see.lulu")
                    || lower.contains("littlesnitch")
                    || lower.contains("firewall")
                if isKnownFw {
                    firewallSummary = line.trimmingCharacters(in: .whitespaces)
                    if line.contains("[activated enabled]") {
                        firewallOk = true
                    }
                    break
                }
            }
        }

        let summary = "Hosts 直连黑洞：\(hostsOk ? "已屏蔽 claude.ai" : "未配置")；出站防火墙扩展：\(firewallOk ? "已激活 [activated enabled]" : firewallSummary)"

        if hostsOk && firewallOk {
            return CheckResult(id: "local_guard", title: title, status: .pass, detail: summary)
        }
        let hint: String
        if !hostsOk && !firewallOk {
            hint = "建议在 /etc/hosts 添加 `0.0.0.0 claude.ai` 防止意外直连，并安装启用 LuLu / Little Snitch 等出站防火墙拦截非代理进程访问。"
        } else if !hostsOk {
            hint = "建议在 /etc/hosts 添加 `0.0.0.0 claude.ai`（仅阻断系统直连，隔离 Chrome 走远端 SOCKS5 不受影响）。"
        } else {
            hint = "未检测到已激活的出站防火墙系统扩展（如 LuLu），建议启用以防止命令行或桌面软件绕过代理。"
        }
        return CheckResult(id: "local_guard", title: title, status: .warn, detail: summary, fixHint: hint)
    }

    private static func checkOfficialStatusAndClock(proxyHost: String, proxyPort: Int, portOpen: Bool) -> CheckResult {
        let title = "7. Claude 官方状态与时钟"
        let tzId = TimeZone.current.identifier

        guard portOpen else {
            return CheckResult(
                id: "status_clock",
                title: title,
                status: .warn,
                detail: "专用端口 \(proxyHost):\(proxyPort) 未就绪，跳过 status.claude.com 检测；本机时区：\(tzId)。"
            )
        }

        guard let rawResp = curlViaSocks5(
            url: "https://status.claude.com/api/v2/incidents/unresolved.json",
            host: proxyHost,
            port: proxyPort,
            includeHeaders: true,
            timeoutSeconds: 7
        ) else {
            return CheckResult(
                id: "status_clock",
                title: title,
                status: .warn,
                detail: "未能连上 status.claude.com（不影响代理硬判定）；本机时区：\(tzId)。"
            )
        }

        let parsed = splitHttpHeadersAndBody(rawResp)
        var clockInfo = "未获取到服务端实时时间"
        var clockWarn = false

        if let diffSec = measureClockDriftSeconds(
            proxyHost: proxyHost,
            proxyPort: proxyPort,
            fallbackDateHeader: parsed.dateHeader,
            fallbackAgeSeconds: parsed.ageSeconds
        ) {
            clockInfo = String(format: "本机与服务端时间误差 %.1fs", diffSec)
            if diffSec >= 5.0 {
                clockWarn = true
            }
        }

        var incidentNames = [String]()
        if let data = parsed.body.data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let arr = json["incidents"] as? [[String: Any]] {
            for inc in arr {
                let name = inc["name"] as? String ?? "Unknown"
                let impact = inc["impact"] as? String ?? "unknown"
                incidentNames.append("\(name) [\(impact)]")
            }
        }

        if !incidentNames.isEmpty {
            return CheckResult(
                id: "status_clock",
                title: title,
                status: .warn,
                detail: "官方当前存在故障：\(incidentNames.joined(separator: "; "))\n\(clockInfo)（时区：\(tzId)）",
                fixHint: "若网页提示服务繁忙，属官方服务器故障，请勿误判为账号异常。"
            )
        }
        if clockWarn {
            return CheckResult(
                id: "status_clock",
                title: title,
                status: .warn,
                detail: "官方服务正常；\(clockInfo)（误差较大，时区：\(tzId)）。",
                fixHint: "请在「系统设置 → 通用 → 日期与时间」开启自动设置时间。"
            )
        }

        return CheckResult(
            id: "status_clock",
            title: title,
            status: .pass,
            detail: "Claude 官方服务正常（0 未解决故障）；\(clockInfo)（本机时区：\(tzId)）。"
        )
    }

    // MARK: - Clock & HTTP Helpers

    static func parseCloudflareTraceTimestamp(_ body: String) -> TimeInterval? {
        for rawLine in body.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("ts=") {
                return Double(line.dropFirst(3))
            }
        }
        return nil
    }

    private static func measureClockDriftSeconds(
        proxyHost: String,
        proxyPort: Int,
        fallbackDateHeader: String?,
        fallbackAgeSeconds: TimeInterval
    ) -> Double? {
        if let traceBody = curlViaSocks5(
            url: "https://www.cloudflare.com/cdn-cgi/trace",
            host: proxyHost,
            port: proxyPort,
            timeoutSeconds: 4
        ), let ts = parseCloudflareTraceTimestamp(traceBody) {
            return abs(Date().timeIntervalSince1970 - ts)
        }

        if let gResp = curlViaSocks5(
            url: "https://www.google.com/generate_204",
            host: proxyHost,
            port: proxyPort,
            includeHeaders: true,
            headOnly: true,
            timeoutSeconds: 4
        ) {
            let gParsed = splitHttpHeadersAndBody(gResp)
            if let gDateStr = gParsed.dateHeader, let gDate = parseRfc1123Date(gDateStr) {
                return abs(Date().timeIntervalSince(gDate))
            }
        }

        if let fallbackDateHeader, let serverDate = parseRfc1123Date(fallbackDateHeader) {
            let adjustedDate = serverDate.addingTimeInterval(fallbackAgeSeconds)
            return abs(Date().timeIntervalSince(adjustedDate))
        }
        return nil
    }

    private static func splitHttpHeadersAndBody(_ raw: String) -> (dateHeader: String?, ageSeconds: TimeInterval, body: String) {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n")
        var searchRange = normalized.startIndex..<normalized.endIndex
        var lastHeaderBlock = ""
        var body = normalized

        while let sep = normalized.range(of: "\n\n", range: searchRange) {
            let candidateHeader = String(normalized[searchRange.lowerBound..<sep.lowerBound])
            let remainder = String(normalized[sep.upperBound...])
            if candidateHeader.hasPrefix("HTTP/") {
                lastHeaderBlock = candidateHeader
                body = remainder
                searchRange = sep.upperBound..<normalized.endIndex
            } else {
                break
            }
        }
        if lastHeaderBlock.isEmpty && normalized.hasPrefix("HTTP/") {
            lastHeaderBlock = normalized
            body = ""
        }

        var dateHeader: String?
        var ageSeconds: TimeInterval = 0
        for line in lastHeaderBlock.components(separatedBy: "\n") {
            let lower = line.lowercased()
            if lower.hasPrefix("date:") {
                dateHeader = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
            } else if lower.hasPrefix("age:") {
                let rawAge = line.dropFirst(4).trimmingCharacters(in: .whitespaces)
                if let parsedAge = TimeInterval(rawAge), parsedAge >= 0 {
                    ageSeconds = parsedAge
                }
            }
        }
        return (dateHeader, ageSeconds, body)
    }

    private static func parseRfc1123Date(_ raw: String) -> Date? {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        fmt.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return fmt.date(from: raw)
    }

    static func curlViaSocks5(
        url: String,
        host: String = "127.0.0.1",
        port: Int,
        includeHeaders: Bool = false,
        headOnly: Bool = false,
        timeoutSeconds: Int = 8
    ) -> String? {
        var args = [
            "--silent",
            "--show-error",
            "--fail",
            "--max-time", String(timeoutSeconds),
            "--proxy", "socks5h://\(host):\(port)",
        ]
        if headOnly {
            args.append("-I")
        } else if includeHeaders {
            args.append("-i")
        }
        args.append(url)
        guard let res = runProcess("/usr/bin/curl", args: args, timeoutSeconds: Double(timeoutSeconds) + 2.0),
              res.exitCode == 0 else {
            return nil
        }
        return res.stdout
    }

    static func runProcess(
        _ executable: String,
        args: [String],
        timeoutSeconds: Double = 8.0
    ) -> (exitCode: Int32, stdout: String, stderr: String)? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return nil
        }

        final class DataBox: @unchecked Sendable {
            var data = Data()
        }
        let outBox = DataBox()
        let errBox = DataBox()
        let readGroup = DispatchGroup()

        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            outBox.data = outPipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }

        let waitSem = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in
            waitSem.signal()
        }

        if waitSem.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            proc.terminate()
            _ = waitSem.wait(timeout: .now() + 1.0)
        }
        readGroup.wait()

        let stdout = String(data: outBox.data, encoding: .utf8) ?? ""
        let stderr = String(data: errBox.data, encoding: .utf8) ?? ""
        return (proc.terminationStatus, stdout, stderr)
    }
}
