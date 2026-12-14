package io.github.qisterxie.claudeenvguard

import java.nio.ByteBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EnvGuardUnitTest {

    @Test
    fun stunXorMappedAddressDecodesCorrectly() {
        val txId = ByteArray(12) { (it + 1).toByte() }
        val cookie = 0x2112A442
        val targetPort = 44180
        val targetIpInt = (203 shl 24) or (0 shl 16) or (113 shl 8) or 10

        val pkt = ByteBuffer.allocate(32)
        pkt.putShort(0x0101.toShort())
        pkt.putShort(12.toShort())
        pkt.putInt(cookie)
        pkt.put(txId)
        pkt.putShort(0x0020.toShort())
        pkt.putShort(8.toShort())
        pkt.put(0)
        pkt.put(1)
        pkt.putShort((targetPort xor (cookie ushr 16)).toShort())
        pkt.putInt(targetIpInt xor cookie)

        val parsed = StunClient.parseBindingResponse(pkt.array(), txId)
        assertNotNull(parsed)
        assertEquals("203.0.113.10", parsed!!.first)
        assertEquals(targetPort, parsed.second)
    }

    @Test
    fun detectsChineseCarrierIpv6AndAllowsUsIpv6() {
        assertTrue(EnvPolicies.isChineseCarrierIpv6("2409:8970:19ab:519::1"))
        assertTrue(EnvPolicies.isChineseCarrierIpv6("240e:3b0:1234::1"))
        assertTrue(EnvPolicies.isChineseCarrierIpv6("2408:8207:abcd::2"))
        assertFalse(EnvPolicies.isChineseCarrierIpv6("2607:8700:5501::2"))
        assertFalse(EnvPolicies.isChineseCarrierIpv6("fe80::1%wlan0"))
    }

    @Test
    fun failClosedVerdictBlocksOnAnySingleFailure() {
        val checksWithFail = listOf(
            CheckResult("vpn", "VPN", CheckStatus.PASS, "ok"),
            CheckResult("exit", "IP", CheckStatus.FAIL, "mismatch"),
            CheckResult("dns", "DNS", CheckStatus.WARN, "warn"),
        )
        assertEquals(GateVerdict.BLOCKED, EnvPolicies.computeVerdict(checksWithFail))

        val checksWarnOnly = listOf(
            CheckResult("vpn", "VPN", CheckStatus.PASS, "ok"),
            CheckResult("dns", "DNS", CheckStatus.WARN, "warn"),
        )
        assertEquals(GateVerdict.WARN_PASS, EnvPolicies.computeVerdict(checksWarnOnly))
    }

    @Test
    fun parsesCloudflareTraceTimestamp() {
        val ts = EnvPolicies.parseCloudflareTraceTimestamp("ip=203.0.113.10\nts=1796874609.250\nloc=US\n")
        assertNotNull(ts)
        assertEquals(1796874609.250, ts!!, 0.0001)
    }

    @Test
    fun classifiesChineseAndDomesticInputMethodsOnly() {
        assertNotNull(EnvPolicies.classifyInputMethodRisk("com.sohu.inputmethod.sogou", listOf("en_US")))
        assertNotNull(EnvPolicies.classifyInputMethodRisk("com.tencent.wetype", emptyList()))
        assertNotNull(EnvPolicies.classifyInputMethodRisk("com.google.android.inputmethod.latin", listOf("en_US", "zh_CN")))
        assertNull(EnvPolicies.classifyInputMethodRisk("com.google.android.inputmethod.latin", listOf("en_US", "en-GB")))
    }

    @Test
    fun summarizesAndroidDeviceRisksAndPassesCleanEnvironment() {
        val risky = EnvPolicies.summarizeAndroidDeviceRisks(
            wapiSupported = true,
            widevineLevel = "L3",
            suspiciousImes = listOf("com.sohu.inputmethod.sogou (国产输入法)"),
            adbEnabled = true,
        )
        assertEquals(4, risky.size)

        val clean = EnvPolicies.summarizeAndroidDeviceRisks(
            wapiSupported = false,
            widevineLevel = "L1",
            suspiciousImes = emptyList(),
            adbEnabled = false,
        )
        assertTrue(clean.isEmpty())
    }

    @Test
    fun comparesVersionsAndParsesSha256Manifest() {
        assertTrue(AppUpdater.isNewerVersion("v1.0.1", "1.0.0"))
        assertTrue(AppUpdater.isNewerVersion("1.1.0", "1.0.9"))
        assertTrue(AppUpdater.isNewerVersion("2.0", "1.9.9"))
        assertFalse(AppUpdater.isNewerVersion("1.0.0", "1.0.0"))
        assertFalse(AppUpdater.isNewerVersion("1.0.0", "1.0.1"))
        assertFalse(AppUpdater.isNewerVersion("0.0.0-ci", "1.0.0"))

        val fakeHash = "a".repeat(64)
        val manifest = """
            $fakeHash  ClaudeEnvGuard-android-v1.0.1.apk
            ${"b".repeat(64)} *ClaudeEnvGuard-macos-v1.0.1.zip
        """.trimIndent()
        assertEquals(fakeHash, AppUpdater.parseSha256Manifest(manifest, "ClaudeEnvGuard-android-v1.0.1.apk"))
        assertNull(AppUpdater.parseSha256Manifest(manifest, "nonexistent.apk"))
    }
}
