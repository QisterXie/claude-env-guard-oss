package io.github.qisterxie.claudeenvguard

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var checker: EnvChecker
    private lateinit var profileStore: ProfileStore

    private lateinit var tvVersionBadge: TextView
    private lateinit var btnCheckUpdate: MaterialButton
    private lateinit var chipGroupProfiles: ChipGroup
    private lateinit var tvEmptyProfileHint: TextView
    private lateinit var btnAddProfile: MaterialButton
    private lateinit var btnEditProfile: MaterialButton
    private lateinit var btnDeleteProfile: MaterialButton
    private lateinit var cardVerdict: MaterialCardView
    private lateinit var tvVerdictTitle: TextView
    private lateinit var tvVerdictSub: TextView
    private lateinit var btnRecheck: MaterialButton
    private lateinit var btnOpenClaudeApp: MaterialButton
    private lateinit var btnOpenClaudeWeb: MaterialButton
    private lateinit var btnBrowserLeaksWebRtc: MaterialButton
    private lateinit var btnBrowserLeaksDns: MaterialButton
    private lateinit var containerChecks: LinearLayout

    private var activeJob: Job? = null
    private var profiles: MutableList<ExitProfile> = mutableListOf()
    private var selectedProfileId: String? = null
    private var lastAndroidDeviceRisks: List<String> = emptyList()
    private val chipIdToProfileId = mutableMapOf<Int, String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        checker = EnvChecker(this)
        profileStore = ProfileStore(this)

        tvVersionBadge = findViewById(R.id.tvVersionBadge)
        btnCheckUpdate = findViewById(R.id.btnCheckUpdate)
        chipGroupProfiles = findViewById(R.id.chipGroupProfiles)
        tvEmptyProfileHint = findViewById(R.id.tvEmptyProfileHint)
        btnAddProfile = findViewById(R.id.btnAddProfile)
        btnEditProfile = findViewById(R.id.btnEditProfile)
        btnDeleteProfile = findViewById(R.id.btnDeleteProfile)
        cardVerdict = findViewById(R.id.cardVerdict)
        tvVerdictTitle = findViewById(R.id.tvVerdictTitle)
        tvVerdictSub = findViewById(R.id.tvVerdictSub)
        btnRecheck = findViewById(R.id.btnRecheck)
        btnOpenClaudeApp = findViewById(R.id.btnOpenClaudeApp)
        btnOpenClaudeWeb = findViewById(R.id.btnOpenClaudeWeb)
        btnBrowserLeaksWebRtc = findViewById(R.id.btnBrowserLeaksWebRtc)
        btnBrowserLeaksDns = findViewById(R.id.btnBrowserLeaksDns)
        containerChecks = findViewById(R.id.containerChecks)

        tvVersionBadge.text = "v${BuildConfig.VERSION_NAME}"
        loadProfiles()
        setupListeners()
        if (currentProfile() != null) {
            runChecks()
        } else {
            renderIdleState()
        }
    }

    private fun loadProfiles() {
        profiles = profileStore.loadProfiles().toMutableList()
        val savedId = profileStore.getSelectedProfileId()
        selectedProfileId = profiles.firstOrNull { it.id == savedId }?.id ?: profiles.firstOrNull()?.id
        profileStore.setSelectedProfileId(selectedProfileId)
        renderProfileChips()
    }

    private fun currentProfile(): ExitProfile? = profiles.firstOrNull { it.id == selectedProfileId }

    private fun renderProfileChips() {
        chipGroupProfiles.setOnCheckedStateChangeListener(null)
        chipGroupProfiles.removeAllViews()
        chipIdToProfileId.clear()

        val hasProfiles = profiles.isNotEmpty()
        tvEmptyProfileHint.visibility = if (hasProfiles) View.GONE else View.VISIBLE
        btnEditProfile.isEnabled = hasProfiles
        btnDeleteProfile.isEnabled = hasProfiles
        btnRecheck.isEnabled = hasProfiles

        for (p in profiles) {
            val chip = Chip(this).apply {
                id = View.generateViewId()
                text = "${p.name} · ${p.targetIp}"
                isCheckable = true
                isChecked = (p.id == selectedProfileId)
            }
            chipIdToProfileId[chip.id] = p.id
            chipGroupProfiles.addView(chip)
        }

        chipGroupProfiles.setOnCheckedStateChangeListener { _, checkedIds ->
            val cid = checkedIds.firstOrNull() ?: return@setOnCheckedStateChangeListener
            val pid = chipIdToProfileId[cid] ?: return@setOnCheckedStateChangeListener
            if (pid != selectedProfileId) {
                selectedProfileId = pid
                profileStore.setSelectedProfileId(pid)
                runChecks()
            }
        }
    }

    private fun setupListeners() {
        btnAddProfile.setOnClickListener { showProfileEditorDialog(existing = null) }
        btnEditProfile.setOnClickListener { currentProfile()?.let { showProfileEditorDialog(existing = it) } }
        btnDeleteProfile.setOnClickListener { currentProfile()?.let { confirmDeleteProfile(it) } }
        btnRecheck.setOnClickListener { runChecks() }
        btnCheckUpdate.setOnClickListener { checkForUpdates() }

        btnOpenClaudeApp.setOnClickListener { openClaudeAndroidApp() }
        btnOpenClaudeWeb.setOnClickListener { openUrl("https://claude.ai", preferBrowser = true) }
        btnBrowserLeaksWebRtc.setOnClickListener { openUrl("https://browserleaks.com/webrtc") }
        btnBrowserLeaksDns.setOnClickListener { openUrl("https://browserleaks.com/dns") }
    }

    private fun showProfileEditorDialog(existing: ExitProfile?) {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 8)
        }
        val etName = EditText(this).apply {
            hint = "档案名称（例如：主力美西 / 备用节点）"
            setText(existing?.name.orEmpty())
            setSingleLine()
        }
        val etIp = EditText(this).apply {
            hint = "预期出口 IPv4（例如：203.0.113.10）"
            setText(existing?.targetIp.orEmpty())
            setSingleLine()
        }
        container.addView(etName)
        container.addView(etIp)

        MaterialAlertDialogBuilder(this)
            .setTitle(if (existing == null) "新增出口档案" else "编辑出口档案")
            .setView(container)
            .setPositiveButton("保存") { _, _ ->
                val name = etName.text?.toString()?.trim().orEmpty()
                val ip = etIp.text?.toString()?.trim().orEmpty()
                if (name.isEmpty()) {
                    Toast.makeText(this, "档案名称不能为空", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                if (!EnvPolicies.isValidIpv4(ip)) {
                    Toast.makeText(this, "请输入合法的 IPv4 地址", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                if (existing == null) {
                    val created = ExitProfile(id = profileStore.newProfileId(), name = name, targetIp = ip)
                    profiles.add(created)
                    selectedProfileId = created.id
                } else {
                    val idx = profiles.indexOfFirst { it.id == existing.id }
                    if (idx >= 0) {
                        profiles[idx] = existing.copy(name = name, targetIp = ip)
                    }
                }
                profileStore.saveProfiles(profiles)
                profileStore.setSelectedProfileId(selectedProfileId)
                renderProfileChips()
                runChecks()
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun confirmDeleteProfile(profile: ExitProfile) {
        MaterialAlertDialogBuilder(this)
            .setTitle("删除档案")
            .setMessage("确认删除「${profile.name} (${profile.targetIp})」？")
            .setPositiveButton("删除") { _, _ ->
                profiles.removeAll { it.id == profile.id }
                selectedProfileId = profiles.firstOrNull()?.id
                profileStore.saveProfiles(profiles)
                profileStore.setSelectedProfileId(selectedProfileId)
                renderProfileChips()
                if (currentProfile() != null) {
                    runChecks()
                } else {
                    renderIdleState()
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun renderIdleState() {
        activeJob?.cancel()
        lastAndroidDeviceRisks = emptyList()
        setGateButtonsEnabled(false)
        cardVerdict.setCardBackgroundColor(ContextCompat.getColor(this, R.color.status_neutral_bg))
        tvVerdictTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
        tvVerdictTitle.text = getString(R.string.verdict_idle)
        tvVerdictSub.text = "点击「+ 新增档案」设置目标出口 IP 后自动执行全量核验。"
        containerChecks.removeAllViews()
    }

    private fun runChecks() {
        val profile = currentProfile() ?: run {
            renderIdleState()
            return
        }
        activeJob?.cancel()

        btnRecheck.isEnabled = false
        setGateButtonsEnabled(false)
        lastAndroidDeviceRisks = emptyList()
        btnOpenClaudeApp.text = getString(R.string.btn_open_app)
        cardVerdict.setCardBackgroundColor(ContextCompat.getColor(this, R.color.status_neutral_bg))
        tvVerdictTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
        tvVerdictTitle.text = getString(R.string.verdict_checking)
        tvVerdictSub.text = "目标锁定出口：${profile.targetIp}（${profile.name}）"
        containerChecks.removeAllViews()

        activeJob = lifecycleScope.launch {
            val report = checker.runFullAudit(profile.targetIp)
            renderReport(report)
            btnRecheck.isEnabled = profiles.isNotEmpty()
        }
    }

    private fun renderReport(report: AuditReport) {
        val failCount = report.checks.count { it.status == CheckStatus.FAIL }
        val warnCount = report.checks.count { it.status == CheckStatus.WARN }
        lastAndroidDeviceRisks = report.androidDeviceRisks

        when (report.verdict) {
            GateVerdict.PASS -> {
                cardVerdict.setCardBackgroundColor(ContextCompat.getColor(this, R.color.status_pass_bg))
                tvVerdictTitle.setTextColor(ContextCompat.getColor(this, R.color.status_pass_fg))
                tvVerdictTitle.text = "✅ 环境安全 · 允许放行"
                tvVerdictSub.text = "${report.checks.size} 项检查全部通过，目标出口 ${report.targetIp} 一致且零已知泄露。"
                setGateButtonsEnabled(true)
            }
            GateVerdict.WARN_PASS -> {
                cardVerdict.setCardBackgroundColor(ContextCompat.getColor(this, R.color.status_warn_bg))
                tvVerdictTitle.setTextColor(ContextCompat.getColor(this, R.color.status_warn_fg))
                tvVerdictTitle.text = "⚠️ 基本安全 · 可放行（$warnCount 项提醒）"
                tvVerdictSub.text = "无红线泄露（出口 ${report.targetIp} 匹配），建议查看下方黄色提醒。"
                setGateButtonsEnabled(true)
            }
            GateVerdict.BLOCKED -> {
                cardVerdict.setCardBackgroundColor(ContextCompat.getColor(this, R.color.status_fail_bg))
                tvVerdictTitle.setTextColor(ContextCompat.getColor(this, R.color.status_fail_fg))
                tvVerdictTitle.text = "❌ 禁止放行（$failCount 项红线未通过）"
                tvVerdictSub.text = "已锁定放行按钮，请先处理下方红色拦截项后点「重新检测」。"
                setGateButtonsEnabled(false)
            }
        }

        containerChecks.removeAllViews()
        val inflater = LayoutInflater.from(this)
        for (check in report.checks) {
            val card = inflater.inflate(R.layout.item_check_card, containerChecks, false)
            val tvTitle = card.findViewById<TextView>(R.id.tvCheckTitle)
            val tvBadge = card.findViewById<TextView>(R.id.tvCheckBadge)
            val tvDetail = card.findViewById<TextView>(R.id.tvCheckDetail)
            val tvHint = card.findViewById<TextView>(R.id.tvCheckHint)

            tvTitle.text = check.title
            tvDetail.text = check.detail

            val (badgeText, bgColor, fgColor) = when (check.status) {
                CheckStatus.PASS -> Triple("PASS", R.color.status_pass_bg, R.color.status_pass_fg)
                CheckStatus.WARN -> Triple("WARN", R.color.status_warn_bg, R.color.status_warn_fg)
                CheckStatus.FAIL -> Triple("FAIL", R.color.status_fail_bg, R.color.status_fail_fg)
            }
            tvBadge.text = badgeText
            tvBadge.setBackgroundColor(ContextCompat.getColor(this, bgColor))
            tvBadge.setTextColor(ContextCompat.getColor(this, fgColor))

            if (!check.fixHint.isNullOrBlank()) {
                tvHint.visibility = View.VISIBLE
                tvHint.text = "建议：${check.fixHint}"
            } else {
                tvHint.visibility = View.GONE
            }
            containerChecks.addView(card)
        }
    }

    private fun setGateButtonsEnabled(enabled: Boolean) {
        btnOpenClaudeApp.isEnabled = enabled
        btnOpenClaudeWeb.isEnabled = enabled
        btnOpenClaudeApp.text = if (enabled && lastAndroidDeviceRisks.isNotEmpty()) {
            "⚠️ 打开 App（本机有风险）"
        } else {
            getString(R.string.btn_open_app)
        }
    }

    private fun openClaudeAndroidApp() {
        if (lastAndroidDeviceRisks.isNotEmpty()) {
            val message = buildString {
                append("检测到本机存在可能被官方 Claude Android App 识别的设备信号：\n\n")
                for (r in lastAndroidDeviceRisks) {
                    append("• ").append(r).append("\n")
                }
                append("\n网页版（claude.ai）不读取上述安卓设备信息。建议优先改用浏览器访问。")
            }
            MaterialAlertDialogBuilder(this)
                .setTitle("本机启动官方 App 存在指纹风险")
                .setMessage(message)
                .setPositiveButton("改用浏览器打开网页版") { _, _ ->
                    openUrl("https://claude.ai", preferBrowser = true)
                }
                .setNeutralButton("取消", null)
                .setNegativeButton("仍要打开官方 App") { _, _ ->
                    launchClaudeAndroidAppPackage()
                }
                .show()
            return
        }
        launchClaudeAndroidAppPackage()
    }

    private fun launchClaudeAndroidAppPackage() {
        val launchIntent = packageManager.getLaunchIntentForPackage("com.anthropic.claude")
        if (launchIntent != null) {
            startActivity(launchIntent)
        } else {
            Toast.makeText(this, "本机未安装官方 Claude Android App，可用右侧按钮在浏览器打开。", Toast.LENGTH_LONG).show()
        }
    }

    private fun openUrl(url: String, preferBrowser: Boolean = false) {
        val uri = Uri.parse(url)
        if (preferBrowser) {
            val browserPkg = checker.resolveDefaultBrowserPackage()
            if (!browserPkg.isNullOrBlank()) {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri).setPackage(browserPkg))
                    return
                } catch (_: Exception) {
                }
            }
        }
        try {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
        } catch (_: Exception) {
            Toast.makeText(this, "未找到可用的浏览器打开：$url", Toast.LENGTH_SHORT).show()
        }
    }

    // MARK: - In-App Self Updater

    private fun checkForUpdates() {
        btnCheckUpdate.isEnabled = false
        btnCheckUpdate.text = "检查中…"
        lifecycleScope.launch {
            val result = AppUpdater.checkLatestRelease(BuildConfig.VERSION_NAME)
            btnCheckUpdate.isEnabled = true
            btnCheckUpdate.text = getString(R.string.btn_check_update)
            when (result) {
                is UpdateCheckResult.UpToDate -> {
                    Toast.makeText(
                        this@MainActivity,
                        "当前已是最新版本 v${result.currentVersion}",
                        Toast.LENGTH_SHORT,
                    ).show()
                }
                is UpdateCheckResult.Error -> {
                    Toast.makeText(this@MainActivity, result.message, Toast.LENGTH_LONG).show()
                }
                is UpdateCheckResult.Available -> {
                    showUpdateAvailableDialog(result.currentVersion, result.info)
                }
            }
        }
    }

    private fun showUpdateAvailableDialog(currentVersion: String, info: UpdateReleaseInfo) {
        val shaNote = if (info.expectedSha256 != null) {
            "SHA-256 校验就绪（安装前自动核验）"
        } else {
            "警告：该 Release 未附带 SHA256SUMS.txt，无法自动安装"
        }
        val msg = "当前版本：v$currentVersion\n最新版本：v${info.versionName}\n安装包：${info.assetName}\n$shaNote\n\n更新说明：\n${info.releaseNotes}"

        MaterialAlertDialogBuilder(this)
            .setTitle("发现新版本 ${info.tagName}")
            .setMessage(msg)
            .setPositiveButton("立即更新") { _, _ ->
                startApkUpdate(info)
            }
            .setNegativeButton("暂不更新", null)
            .show()
    }

    private fun startApkUpdate(info: UpdateReleaseInfo) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            MaterialAlertDialogBuilder(this)
                .setTitle("需要允许安装应用更新")
                .setMessage("请先在系统设置中允许「Claude Env Guard」安装未知应用，授权后返回再点一次「立即更新」。")
                .setPositiveButton("前往设置") { _, _ ->
                    val intent = Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:$packageName"),
                    )
                    startActivity(intent)
                }
                .setNegativeButton("取消", null)
                .show()
            return
        }

        btnCheckUpdate.isEnabled = false
        btnCheckUpdate.text = "下载中 0%"
        lifecycleScope.launch {
            try {
                val apkFile = AppUpdater.downloadAndVerifyApk(this@MainActivity, info) { pct ->
                    runOnUiThread { btnCheckUpdate.text = "下载中 $pct%" }
                }
                btnCheckUpdate.isEnabled = true
                btnCheckUpdate.text = getString(R.string.btn_check_update)
                startActivity(AppUpdater.createInstallIntent(this@MainActivity, apkFile))
            } catch (e: Exception) {
                btnCheckUpdate.isEnabled = true
                btnCheckUpdate.text = getString(R.string.btn_check_update)
                Toast.makeText(
                    this@MainActivity,
                    "更新失败：${e.message ?: e.javaClass.simpleName}",
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }
}
