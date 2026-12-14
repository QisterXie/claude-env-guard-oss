package io.github.qisterxie.claudeenvguard

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.MediaDrm
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import android.view.inputmethod.InputMethodManager
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.NetworkInterface
import java.net.URL
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID
import kotlin.math.abs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import org.json.JSONArray
import org.json.JSONObject

object EnvPolicies {
    private val ipv4StrictRegex = Regex("""^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$""")
    private val cnIpv6Prefixes = listOf("2408:", "2409:", "240a:", "240e:", "2400:")
    private val domesticDnsServers = setOf(
        "114.114.114.114",
        "114.114.115.115",
        "223.5.5.5",
        "223.6.6.6",
        "119.29.29.29",
        "180.76.76.76",
        "1.2.4.8",
        "210.2.4.8",
    )
    private val knownCnImeKeywords = listOf(
        "sogou",
        "baidu.input",
        "iflytek.inputmethod",
        "tencent.wetype",
        "tencent.qqpinyin",
        "qqpinyin",
        "flypy",
        "shurufa",
    )

    fun isValidIpv4(ip: String): Boolean = ipv4StrictRegex.matches(ip.trim())

    fun isPrivateIpv4(ip: String): Boolean {
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return a == 10 ||
            a == 127 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 169 && b == 254)
    }

    fun isChineseCarrierIpv6(address: String): Boolean {
        val norm = address.substringBefore("%").trim().lowercase()
        return cnIpv6Prefixes.any { norm.startsWith(it) }
    }

    fun isKnownDomesticDns(ip: String): Boolean = ip.substringBefore("%").trim() in domesticDnsServers

    fun computeVerdict(checks: List<CheckResult>): GateVerdict {
        if (checks.any { it.status == CheckStatus.FAIL }) return GateVerdict.BLOCKED
        if (checks.any { it.status == CheckStatus.WARN }) return GateVerdict.WARN_PASS
        return GateVerdict.PASS
    }

    fun parseCloudflareTraceTimestamp(body: String): Double? {
        for (rawLine in body.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith("ts=")) {
                return line.removePrefix("ts=").toDoubleOrNull()
            }
        }
        return null
    }

    fun isChineseSubtypeLocale(tagOrLocale: String): Boolean {
        val norm = tagOrLocale.trim().lowercase().replace('_', '-')
        return norm == "zh" || norm.startsWith("zh-")
    }

    fun classifyInputMethodRisk(packageName: String, subtypeTags: List<String>): String? {
        val pkgLower = packageName.lowercase()
        if (knownCnImeKeywords.any { pkgLower.contains(it) }) {
            return "$packageName (国产输入法)"
        }
        val cnTags = subtypeTags.map { it.trim() }
            .filter { it.isNotEmpty() && isChineseSubtypeLocale(it) }
            .distinct()
        if (cnTags.isNotEmpty()) {
            return "$packageName (中文子类型: ${cnTags.joinToString(",")})"
        }
        return null
    }

    fun summarizeAndroidDeviceRisks(
        wapiSupported: Boolean?,
        widevineLevel: String?,
        suspiciousImes: List<String>,
        adbEnabled: Boolean,
    ): List<String> {
        val risks = mutableListOf<String>()
        if (wapiSupported == true) {
            risks.add("WAPI 硬件支持=true（国行固件常见信号）")
        }
        if (widevineLevel != null && !widevineLevel.equals("L1", ignoreCase = true)) {
            risks.add("Widevine 安全等级=$widevineLevel（非 L1，可能已解锁或环境异常）")
        }
        if (suspiciousImes.isNotEmpty()) {
            risks.add("已启用中文/国产输入法：${suspiciousImes.joinToString("; ")}")
        }
        if (adbEnabled) {
            risks.add("USB 调试（ADB）处于开启状态")
        }
        return risks
    }
}

class EnvChecker(private val context: Context) {

    suspend fun runFullAudit(targetIp: String): AuditReport = coroutineScope {
        val vpnDeferred = async(Dispatchers.IO) { checkVpnAndDns() }
        val exitDeferred = async(Dispatchers.IO) { checkTargetExit(targetIp) }
        val stunDeferred = async(Dispatchers.IO) { checkNativeStun(targetIp) }
        val v6Deferred = async(Dispatchers.IO) { checkIpv6Leaks() }
        val browserWebRtcDeferred = async(Dispatchers.Default) { checkBrowserAndWebRtc(targetIp) }
        val statusDeferred = async(Dispatchers.IO) { checkOfficialStatusAndClock() }
        val deviceDeferred = async(Dispatchers.IO) { checkAndroidDeviceSignals() }

        val (vpnResult, dnsResult) = vpnDeferred.await()
        val (deviceResult, deviceRisks) = deviceDeferred.await()
        val checks = listOf(
            vpnResult,
            exitDeferred.await(),
            stunDeferred.await(),
            v6Deferred.await(),
            dnsResult,
            browserWebRtcDeferred.await(),
            statusDeferred.await(),
            deviceResult,
        )
        AuditReport(
            targetIp = targetIp,
            verdict = EnvPolicies.computeVerdict(checks),
            checks = checks,
            androidDeviceRisks = deviceRisks,
        )
    }

    private fun checkVpnAndDns(): Pair<CheckResult, CheckResult> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        val hasVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

        val vpnResult = if (hasVpn) {
            CheckResult(
                id = "vpn",
                title = "1. 系统 VPN 状态",
                status = CheckStatus.PASS,
                detail = "检测到活跃 VPN 隧道（TRANSPORT_VPN）正在接管流量。",
            )
        } else {
            CheckResult(
                id = "vpn",
                title = "1. 系统 VPN 状态",
                status = CheckStatus.FAIL,
                detail = "未检测到活跃 VPN 隧道，当前流量可能直连运营商网络。",
                fixHint = "请开启你的代理客户端 VPN 隧道，并建议在系统设置开启「始终开启 VPN」。",
            )
        }

        val dnsServers = active?.let { cm.getLinkProperties(it)?.dnsServers }
            ?.mapNotNull { it.hostAddress?.substringBefore("%") }
            ?.distinct()
            .orEmpty()

        val domesticFound = dnsServers.filter { EnvPolicies.isKnownDomesticDns(it) }
        val dnsResult = when {
            !hasVpn && domesticFound.isNotEmpty() -> CheckResult(
                id = "dns",
                title = "5. 系统底层 DNS 审计",
                status = CheckStatus.FAIL,
                detail = "VPN 未开启且底层 DNS 存在国内服务器：${domesticFound.joinToString(", ")}",
                fixHint = "立即启用 VPN 代理，并用下方 BrowserLeaks DNS 按钮复核。",
            )
            dnsServers.isEmpty() -> CheckResult(
                id = "dns",
                title = "5. 系统底层 DNS 审计",
                status = CheckStatus.WARN,
                detail = "系统未披露活动链路的 DNS 服务器列表。",
                fixHint = "建议打开下方的 BrowserLeaks DNS 按钮确认全部为目标海外 DNS。",
            )
            domesticFound.isNotEmpty() -> CheckResult(
                id = "dns",
                title = "5. 系统底层 DNS 审计",
                status = CheckStatus.WARN,
                detail = "底层网卡占位 DNS 含 ${domesticFound.joinToString(", ")}（若开启 TUN 通常会被代理劫持，全部：${dnsServers.joinToString(", ")}）。",
                fixHint = "请点击下方 BrowserLeaks DNS 按钮复核浏览器无国内公共 DNS 泄露。",
            )
            else -> CheckResult(
                id = "dns",
                title = "5. 系统底层 DNS 审计",
                status = CheckStatus.PASS,
                detail = "活跃链路 DNS：${dnsServers.joinToString(", ")}（未发现已知国内公共 DNS）。",
            )
        }

        return Pair(vpnResult, dnsResult)
    }

    private fun checkTargetExit(targetIp: String): CheckResult {
        if (!EnvPolicies.isValidIpv4(targetIp)) {
            return CheckResult(
                id = "exit_ip",
                title = "2. 目标出口 IP 核验",
                status = CheckStatus.FAIL,
                detail = "目标 IP 格式无效：'$targetIp'",
                fixHint = "请在上方新增或编辑档案，输入合法的目标出口 IPv4 地址。",
            )
        }

        val exitIp = (httpGet("https://api.ipify.org")?.body ?: httpGet("https://ipv4.icanhazip.com")?.body)?.trim()
        val ipInfoJson = httpGet("https://ipinfo.io/json")?.body
        val generalSummary = ipInfoJson?.let { raw ->
            try {
                val j = JSONObject(raw)
                val ip = j.optString("ip")
                val org = j.optString("org")
                val city = j.optString("city")
                "$ip ($org, $city)"
            } catch (_: Exception) {
                null
            }
        }

        return when {
            exitIp.isNullOrBlank() -> CheckResult(
                id = "exit_ip",
                title = "2. 目标出口 IP 核验",
                status = CheckStatus.FAIL,
                detail = "无法访问 api.ipify.org 核验出口（可能断网或规则处于 REJECT 状态）。",
                fixHint = "检查代理节点连通性，并确认分流规则未拦截 api.ipify.org。",
            )
            exitIp != targetIp -> CheckResult(
                id = "exit_ip",
                title = "2. 目标出口 IP 核验",
                status = CheckStatus.FAIL,
                detail = "实测出口为 $exitIp，与当前档案目标 $targetIp 不一致！" +
                    (generalSummary?.let { "\nipinfo.io 参考：$it" } ?: ""),
                fixHint = "请检查代理策略组当前选中节点，或切换上方对应档案。",
            )
            else -> CheckResult(
                id = "exit_ip",
                title = "2. 目标出口 IP 核验",
                status = CheckStatus.PASS,
                detail = "实测出口：$exitIp（与目标 $targetIp 完全一致）。" +
                    (generalSummary?.let { "\nipinfo.io 参考：$it" } ?: ""),
            )
        }
    }

    private fun checkNativeStun(targetIp: String): CheckResult {
        val g = StunClient.query("stun.l.google.com", 19302)
        val cf = StunClient.query("stun.cloudflare.com", 3478)
        val probes = listOf(g, cf)

        val mismatched = probes.filter { it.reflexiveIp != null && it.reflexiveIp != targetIp }
        val matched = probes.filter { it.reflexiveIp == targetIp }

        return when {
            mismatched.isNotEmpty() -> {
                val desc = probes.joinToString("\n") { p ->
                    val v = p.reflexiveIp ?: "阻断/超时(${p.error ?: "err"})"
                    "• ${p.host}:${p.port} → $v"
                }
                CheckResult(
                    id = "stun",
                    title = "3. 双路原生 UDP STUN",
                    status = CheckStatus.FAIL,
                    detail = "检测到 UDP 公网出口串 IP：\n$desc",
                    fixHint = "请确认代理节点已开启 UDP 转发，且 STUN/Google 流量未分流至其它出口或回落直连。",
                )
            }
            matched.size == probes.size -> CheckResult(
                id = "stun",
                title = "3. 双路原生 UDP STUN",
                status = CheckStatus.PASS,
                detail = "Google STUN 与 Cloudflare STUN 均返回 $targetIp（TCP/UDP 出口完全一致）。",
            )
            matched.isNotEmpty() -> CheckResult(
                id = "stun",
                title = "3. 双路原生 UDP STUN",
                status = CheckStatus.PASS,
                detail = "已匹配 STUN 出口 $targetIp（部分 UDP 端口受限但无串 IP）。",
            )
            else -> CheckResult(
                id = "stun",
                title = "3. 双路原生 UDP STUN",
                status = CheckStatus.WARN,
                detail = "两路 STUN 均未返回公网 IP（UDP 可能被当前节点禁用，未见直连泄露）。",
                fixHint = "若节点本身不支持 UDP 此状态属正常；如节点应支持 UDP，请检查代理 UDP 开关。",
            )
        }
    }

    private fun checkIpv6Leaks(): CheckResult {
        val localCnV6 = mutableListOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && !addr.isSiteLocalAddress) {
                        val hostAddr = addr.hostAddress?.substringBefore("%") ?: continue
                        if (EnvPolicies.isChineseCarrierIpv6(hostAddr)) {
                            localCnV6.add("${nif.name}: $hostAddr")
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }

        val remoteV6 = httpGet("https://api6.ipify.org", timeoutMs = 3500)?.body?.trim()
        val remoteCn = remoteV6 != null && EnvPolicies.isChineseCarrierIpv6(remoteV6)

        return when {
            remoteCn -> CheckResult(
                id = "ipv6",
                title = "4. IPv6 泄露检查",
                status = CheckStatus.FAIL,
                detail = "公网 IPv6 出口实测为中国运营商 IP：$remoteV6！",
                fixHint = "立即在代理客户端禁用 IPv6 或开启 TUN 接管 IPv6 路由。",
            )
            localCnV6.isNotEmpty() -> CheckResult(
                id = "ipv6",
                title = "4. IPv6 泄露检查",
                status = CheckStatus.WARN,
                detail = "本机物理网卡存在国内运营商 IPv6（${localCnV6.first()}），当前公网 IPv6 测试为 ${remoteV6 ?: "未通/已接管"}。",
                fixHint = "确保代理 TUN 已完全接管并启用「始终开启 VPN」；建议用 BrowserLeaks 确认 IPv6 为「-」或目标节点 IP。",
            )
            else -> CheckResult(
                id = "ipv6",
                title = "4. IPv6 泄露检查",
                status = CheckStatus.PASS,
                detail = "未检测到国内运营商公网 IPv6；远端 IPv6 测试：${remoteV6 ?: "已阻断/仅 IPv4"}。",
            )
        }
    }

    private suspend fun checkBrowserAndWebRtc(targetIp: String): CheckResult {
        val defaultBrowser = resolveDefaultBrowserName()
        val probe = WebRtcProbe.probe(context)

        val mismatchedPublic = probe.publicIps.filter { it != targetIp }
        val nonStandardLocal = probe.localIps.toList()

        return when {
            mismatchedPublic.isNotEmpty() -> CheckResult(
                id = "webrtc",
                title = "6. 跳转浏览器与真实 WebRTC",
                status = CheckStatus.FAIL,
                detail = "系统默认浏览器：$defaultBrowser\nWebView 实测 WebRTC 公网 IP 串出：${mismatchedPublic.joinToString(", ")}（目标应为 $targetIp）！",
                fixHint = "WebRTC 存在跨节点/直连泄露，请排查代理 UDP 转发与分流策略。",
            )
            nonStandardLocal.isNotEmpty() -> CheckResult(
                id = "webrtc",
                title = "6. 跳转浏览器与真实 WebRTC",
                status = CheckStatus.WARN,
                detail = "系统默认浏览器：$defaultBrowser\nWebRTC 公网 IP：${probe.publicIps.ifEmpty { setOf("未暴露") }.joinToString(", ")}（无串 IP）；但暴露本地/虚拟网卡 IP：${nonStandardLocal.joinToString(", ")}。",
                fixHint = "此为系统或 TUN 虚拟网卡内网特征，若需彻底隐藏可改用支持禁用非代理 UDP 的浏览器（如 Brave / Firefox + uBO）并设为默认。",
            )
            else -> CheckResult(
                id = "webrtc",
                title = "6. 跳转浏览器与真实 WebRTC",
                status = CheckStatus.PASS,
                detail = "系统默认浏览器：$defaultBrowser\nWebRTC 探测通过：公网=${probe.publicIps.ifEmpty { setOf("已隐藏/一致") }.joinToString(", ")}，本地 IP 未暴露（mDNS=${probe.mdnsHosts.size}）。",
            )
        }
    }

    private fun checkOfficialStatusAndClock(): CheckResult {
        val resp = httpGet("https://status.claude.com/api/v2/incidents/unresolved.json")
        var clockInfo = "未获取到服务端实时时间"
        var clockWarn = false
        measureClockDriftSeconds(resp)?.let { diffSec ->
            clockInfo = String.format("本机与服务端时间误差 %.1fs", diffSec)
            if (diffSec >= 5.0) clockWarn = true
        }

        val incidentNames = mutableListOf<String>()
        if (resp?.body != null) {
            try {
                val arr: JSONArray = JSONObject(resp.body).optJSONArray("incidents") ?: JSONArray()
                for (i in 0 until arr.length()) {
                    val inc = arr.getJSONObject(i)
                    incidentNames.add("${inc.optString("name")} [${inc.optString("impact")}]")
                }
            } catch (_: Exception) {
            }
        }

        return when {
            resp == null -> CheckResult(
                id = "status",
                title = "7. Claude 官方状态与时钟",
                status = CheckStatus.WARN,
                detail = "未能连上 status.claude.com（不影响网络判定）。",
            )
            incidentNames.isNotEmpty() -> CheckResult(
                id = "status",
                title = "7. Claude 官方状态与时钟",
                status = CheckStatus.WARN,
                detail = "官方当前存在故障：${incidentNames.joinToString("; ")}\n$clockInfo",
                fixHint = "若网页提示服务繁忙，属官方服务器故障，请勿误判为账号异常。",
            )
            clockWarn -> CheckResult(
                id = "status",
                title = "7. Claude 官方状态与时钟",
                status = CheckStatus.WARN,
                detail = "官方服务正常；$clockInfo（误差略大）。",
                fixHint = "请在系统设置打开「自动设置时间」并对齐目标节点时区。",
            )
            else -> CheckResult(
                id = "status",
                title = "7. Claude 官方状态与时钟",
                status = CheckStatus.PASS,
                detail = "Claude 官方服务正常（0 未解决故障）；$clockInfo。",
            )
        }
    }

    private fun checkAndroidDeviceSignals(): Pair<CheckResult, List<String>> {
        val audit = auditAndroidDevice()
        val wapiLabel = when (audit.wapiSupported) {
            true -> "true（支持国标 WAPI）"
            false -> "false"
            null -> "未知（Android 11 以下或读取受限）"
        }
        val widevineLabel = buildString {
            append(audit.widevineSecurityLevel ?: "未知")
            if (!audit.widevineHdcpLevel.isNullOrBlank()) {
                append(" / HDCP: ${audit.widevineHdcpLevel}")
            }
        }
        val imeLabel = if (audit.suspiciousInputMethods.isEmpty()) {
            "未发现中文/国产输入法"
        } else {
            audit.suspiciousInputMethods.joinToString("; ")
        }
        val adbLabel = if (audit.adbEnabled) "已开启（ADB=1）" else "已关闭"

        val detail = buildString {
            append("• WAPI 硬件支持：$wapiLabel\n")
            append("• Widevine 等级：$widevineLabel\n")
            append("• 已启用输入法：$imeLabel\n")
            append("• USB 调试开关：$adbLabel")
        }

        val check = if (audit.riskReasons.isEmpty()) {
            CheckResult(
                id = "android_device",
                title = "8. 安卓本机 App 指纹体检",
                status = CheckStatus.PASS,
                detail = detail,
            )
        } else {
            CheckResult(
                id = "android_device",
                title = "8. 安卓本机 App 指纹体检",
                status = CheckStatus.WARN,
                detail = detail,
                fixHint = "上述信号仅对官方 Claude Android App 构成暴露面，建议优先改用浏览器打开网页版（Brave/Firefox 禁非代理 UDP）；如确需打开官方 App，请先关闭 USB 调试、停用中文/国产输入法，且绝不在同一台手机登录多账号。",
            )
        }
        return Pair(check, audit.riskReasons)
    }

    private fun auditAndroidDevice(): AndroidDeviceAudit {
        val wapiSupported: Boolean? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                wm?.isWapiSupported
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }

        var widevineLevel: String? = null
        var widevineHdcp: String? = null
        val widevineUuid = UUID(-0x121074568629b532L, -0x5c37d8232ae2de13L)
        var drm: MediaDrm? = null
        try {
            drm = MediaDrm(widevineUuid)
            widevineLevel = try {
                drm.getPropertyString("securityLevel")
            } catch (_: Exception) {
                null
            }
            widevineHdcp = try {
                drm.getPropertyString("hdcpLevel")
            } catch (_: Exception) {
                null
            }
        } catch (_: Exception) {
        } finally {
            if (drm != null) {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        drm.close()
                    } else {
                        @Suppress("DEPRECATION")
                        drm.release()
                    }
                } catch (_: Exception) {
                }
            }
        }

        val suspiciousImes = mutableListOf<String>()
        try {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            if (imm != null) {
                for (imi in imm.enabledInputMethodList) {
                    val tags = mutableListOf<String>()
                    val subtypes = try {
                        imm.getEnabledInputMethodSubtypeList(imi, true)
                    } catch (_: Exception) {
                        emptyList()
                    }
                    for (st in subtypes) {
                        val langTag = st.languageTag
                        if (!langTag.isNullOrBlank()) {
                            tags.add(langTag)
                        } else {
                            @Suppress("DEPRECATION")
                            val loc = st.locale
                            if (loc.isNotBlank()) {
                                tags.add(loc)
                            }
                        }
                    }
                    EnvPolicies.classifyInputMethodRisk(imi.packageName, tags)?.let { suspiciousImes.add(it) }
                }
            }
        } catch (_: Exception) {
        }

        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }

        val risks = EnvPolicies.summarizeAndroidDeviceRisks(
            wapiSupported = wapiSupported,
            widevineLevel = widevineLevel,
            suspiciousImes = suspiciousImes,
            adbEnabled = adbEnabled,
        )

        return AndroidDeviceAudit(
            wapiSupported = wapiSupported,
            widevineSecurityLevel = widevineLevel,
            widevineHdcpLevel = widevineHdcp,
            suspiciousInputMethods = suspiciousImes,
            adbEnabled = adbEnabled,
            riskReasons = risks,
        )
    }

    @Suppress("DEPRECATION")
    private fun queryDefaultBrowserResolveInfo() = run {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val pm = context.packageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
        } else {
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
    }

    fun resolveDefaultBrowserPackage(): String? {
        return try {
            val pkg = queryDefaultBrowserResolveInfo()?.activityInfo?.packageName
            if (pkg.isNullOrBlank() || pkg == "android") null else pkg
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveDefaultBrowserName(): String {
        return try {
            val ri = queryDefaultBrowserResolveInfo()
            val pkg = ri?.activityInfo?.packageName
            when {
                pkg.isNullOrBlank() -> "未检测到默认浏览器"
                pkg == "android" -> "系统未指定默认浏览器（每次弹窗选择）"
                else -> {
                    val label = ri.loadLabel(context.packageManager).toString()
                    "$label ($pkg)"
                }
            }
        } catch (_: Exception) {
            "未知浏览器"
        }
    }

    private fun measureClockDriftSeconds(fallbackResp: HttpResp?): Double? {
        httpGet("https://www.cloudflare.com/cdn-cgi/trace", timeoutMs = 4000)?.body?.let { traceBody ->
            EnvPolicies.parseCloudflareTraceTimestamp(traceBody)?.let { ts ->
                return abs(System.currentTimeMillis() / 1000.0 - ts)
            }
        }

        httpGet("https://www.google.com/generate_204", timeoutMs = 4000)?.dateHeader?.let { rawDate ->
            try {
                val serverMs = ZonedDateTime.parse(rawDate, DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant()
                    .toEpochMilli()
                return abs(System.currentTimeMillis() - serverMs) / 1000.0
            } catch (_: Exception) {
            }
        }

        fallbackResp?.dateHeader?.let { rawDate ->
            try {
                val serverMs = ZonedDateTime.parse(rawDate, DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant()
                    .toEpochMilli()
                val adjustedMs = serverMs + fallbackResp.ageSeconds * 1000L
                return abs(System.currentTimeMillis() - adjustedMs) / 1000.0
            } catch (_: Exception) {
            }
        }
        return null
    }

    private data class HttpResp(val body: String, val dateHeader: String?, val ageSeconds: Long = 0L)

    private fun httpGet(urlStr: String, timeoutMs: Int = 5500): HttpResp? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                useCaches = false
                setRequestProperty("User-Agent", "ClaudeEnvGuard/1.0")
            }
            val code = conn.responseCode
            if (code !in 200..299) return null
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val age = conn.getHeaderField("Age")?.trim()?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
            HttpResp(body = body, dateHeader = conn.getHeaderField("Date"), ageSeconds = age)
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
