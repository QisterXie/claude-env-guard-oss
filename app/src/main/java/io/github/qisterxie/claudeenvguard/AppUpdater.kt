package io.github.qisterxie.claudeenvguard

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

object AppUpdater {
    private val sha256Regex = Regex("""^([0-9a-fA-F]{64})\s+\*?(.+)$""")

    fun normalizeVersionSegments(raw: String): List<Int> {
        val core = raw.trim()
            .removePrefix("v")
            .removePrefix("V")
            .substringBefore("-")
            .substringBefore("+")
        if (core.isBlank()) return emptyList()
        return core.split(".").map { part ->
            part.takeWhile { it.isDigit() }.toIntOrNull() ?: 0
        }
    }

    fun isNewerVersion(remoteVersion: String, currentVersion: String): Boolean {
        val remoteParts = normalizeVersionSegments(remoteVersion)
        val currentParts = normalizeVersionSegments(currentVersion)
        if (remoteParts.isEmpty() || currentParts.isEmpty()) return false
        val maxLen = maxOf(remoteParts.size, currentParts.size)
        for (i in 0 until maxLen) {
            val r = remoteParts.getOrElse(i) { 0 }
            val c = currentParts.getOrElse(i) { 0 }
            if (r != c) return r > c
        }
        return false
    }

    fun parseSha256Manifest(manifestText: String, targetFileName: String): String? {
        for (rawLine in manifestText.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val match = sha256Regex.matchEntire(line) ?: continue
            val hash = match.groupValues[1].lowercase()
            val filePart = match.groupValues[2].trim().substringAfterLast("/")
            if (filePart == targetFileName) {
                return hash
            }
        }
        return null
    }

    fun selectAndroidApkAsset(assets: List<ReleaseAsset>): ReleaseAsset? {
        return assets.firstOrNull {
            it.name.endsWith(".apk", ignoreCase = true) && it.name.contains("android", ignoreCase = true)
        } ?: assets.firstOrNull { it.name.endsWith(".apk", ignoreCase = true) }
    }

    suspend fun checkLatestRelease(
        currentVersion: String,
        repoSlug: String = BuildConfig.GITHUB_REPO,
    ): UpdateCheckResult = withContext(Dispatchers.IO) {
        val apiUrl = "https://api.github.com/repos/$repoSlug/releases/latest"
        val jsonText = httpGetText(apiUrl)
            ?: return@withContext UpdateCheckResult.Error("无法连接到 GitHub Releases（$repoSlug），请检查网络或代理。")

        try {
            val obj = JSONObject(jsonText)
            val tagName = obj.optString("tag_name").trim()
            if (tagName.isEmpty()) {
                return@withContext UpdateCheckResult.Error("Release 响应缺少版本号。")
            }
            val latestVer = tagName.removePrefix("v").removePrefix("V")
            if (!isNewerVersion(latestVer, currentVersion)) {
                return@withContext UpdateCheckResult.UpToDate(currentVersion, latestVer)
            }

            val notes = obj.optString("body").trim().ifEmpty { "常规版本更新与安全校验增强。" }
            val assetsArr = obj.optJSONArray("assets")
            val assets = mutableListOf<ReleaseAsset>()
            if (assetsArr != null) {
                for (i in 0 until assetsArr.length()) {
                    val a = assetsArr.getJSONObject(i)
                    val name = a.optString("name").trim()
                    val url = a.optString("browser_download_url").trim()
                    if (name.isNotEmpty() && url.isNotEmpty()) {
                        assets.add(ReleaseAsset(name = name, downloadUrl = url))
                    }
                }
            }

            val apkAsset = selectAndroidApkAsset(assets)
                ?: return@withContext UpdateCheckResult.Error("最新版本 $tagName 未附带 Android APK 文件。")

            val sumsAsset = assets.firstOrNull { it.name.equals("SHA256SUMS.txt", ignoreCase = true) }
            val expectedSha = sumsAsset?.let { httpGetText(it.downloadUrl) }?.let { manifest ->
                parseSha256Manifest(manifest, apkAsset.name)
            }

            UpdateCheckResult.Available(
                currentVersion = currentVersion,
                info = UpdateReleaseInfo(
                    tagName = tagName,
                    versionName = latestVer,
                    releaseNotes = notes,
                    assetName = apkAsset.name,
                    downloadUrl = apkAsset.downloadUrl,
                    expectedSha256 = expectedSha,
                ),
            )
        } catch (e: Exception) {
            UpdateCheckResult.Error("解析更新信息失败：${e.message ?: e.javaClass.simpleName}")
        }
    }

    suspend fun downloadAndVerifyApk(
        context: Context,
        info: UpdateReleaseInfo,
        onProgress: (Int) -> Unit,
    ): File = withContext(Dispatchers.IO) {
        val expectedHash = info.expectedSha256?.lowercase()
        if (expectedHash.isNullOrBlank()) {
            throw SecurityException("该版本缺少 SHA256SUMS.txt 校验摘要，出于安全原因拒绝安装。")
        }

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        updatesDir.listFiles()?.forEach { old -> old.delete() }
        val safeName = info.assetName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val outFile = File(updatesDir, safeName)

        var conn: HttpURLConnection? = null
        try {
            conn = (URL(info.downloadUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 30000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "ClaudeEnvGuard/$safeName")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("下载失败，HTTP 状态码 $code")
            }
            val totalBytes = conn.contentLengthLong
            val digest = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(16 * 1024)
            var downloaded = 0L

            conn.inputStream.use { input ->
                FileOutputStream(outFile).use { output ->
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        output.write(buf, 0, n)
                        digest.update(buf, 0, n)
                        downloaded += n
                        if (totalBytes > 0) {
                            onProgress(((downloaded * 100) / totalBytes).toInt().coerceIn(0, 100))
                        }
                    }
                }
            }

            val actualHash = digest.digest().joinToString("") { "%02x".format(it) }
            if (actualHash != expectedHash) {
                outFile.delete()
                throw SecurityException("APK SHA-256 校验失败！预期 $expectedHash，实测 $actualHash")
            }
            outFile
        } catch (e: Exception) {
            outFile.delete()
            throw e
        } finally {
            conn?.disconnect()
        }
    }

    fun createInstallIntent(context: Context, apkFile: File): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    private fun httpGetText(urlStr: String, timeoutMs: Int = 10000): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                useCaches = false
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "ClaudeEnvGuard-Updater")
            }
            if (conn.responseCode !in 200..299) return null
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
