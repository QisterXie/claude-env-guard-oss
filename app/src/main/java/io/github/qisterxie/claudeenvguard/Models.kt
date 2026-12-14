package io.github.qisterxie.claudeenvguard

enum class CheckStatus {
    PASS,
    WARN,
    FAIL,
}

enum class GateVerdict {
    PASS,
    WARN_PASS,
    BLOCKED,
}

data class ExitProfile(
    val id: String,
    val name: String,
    val targetIp: String,
)

data class CheckResult(
    val id: String,
    val title: String,
    val status: CheckStatus,
    val detail: String,
    val fixHint: String? = null,
)

data class AndroidDeviceAudit(
    val wapiSupported: Boolean?,
    val widevineSecurityLevel: String?,
    val widevineHdcpLevel: String?,
    val suspiciousInputMethods: List<String>,
    val adbEnabled: Boolean,
    val riskReasons: List<String>,
)

data class AuditReport(
    val targetIp: String,
    val verdict: GateVerdict,
    val checks: List<CheckResult>,
    val androidDeviceRisks: List<String> = emptyList(),
)

data class WebRtcProbeResult(
    val supported: Boolean,
    val publicIps: Set<String>,
    val localIps: Set<String>,
    val mdnsHosts: Set<String>,
    val error: String? = null,
)

data class ReleaseAsset(
    val name: String,
    val downloadUrl: String,
)

data class UpdateReleaseInfo(
    val tagName: String,
    val versionName: String,
    val releaseNotes: String,
    val assetName: String,
    val downloadUrl: String,
    val expectedSha256: String?,
)

sealed class UpdateCheckResult {
    data class UpToDate(val currentVersion: String, val latestVersion: String) : UpdateCheckResult()
    data class Available(val currentVersion: String, val info: UpdateReleaseInfo) : UpdateCheckResult()
    data class Error(val message: String) : UpdateCheckResult()
}
