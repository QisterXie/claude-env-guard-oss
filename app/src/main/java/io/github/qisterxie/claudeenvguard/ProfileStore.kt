package io.github.qisterxie.claudeenvguard

import android.content.Context
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

class ProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("claude_guard_oss_prefs", Context.MODE_PRIVATE)

    fun loadProfiles(): List<ExitProfile> {
        val raw = prefs.getString(KEY_PROFILES, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            val list = mutableListOf<ExitProfile>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val id = obj.optString("id").trim()
                val name = obj.optString("name").trim()
                val ip = obj.optString("targetIp").trim()
                if (id.isNotEmpty() && name.isNotEmpty() && ip.isNotEmpty()) {
                    list.add(ExitProfile(id = id, name = name, targetIp = ip))
                }
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveProfiles(profiles: List<ExitProfile>) {
        val arr = JSONArray()
        for (p in profiles) {
            arr.put(
                JSONObject().apply {
                    put("id", p.id)
                    put("name", p.name)
                    put("targetIp", p.targetIp)
                },
            )
        }
        prefs.edit().putString(KEY_PROFILES, arr.toString()).apply()
    }

    fun getSelectedProfileId(): String? = prefs.getString(KEY_SELECTED_ID, null)

    fun setSelectedProfileId(id: String?) {
        if (id.isNullOrBlank()) {
            prefs.edit().remove(KEY_SELECTED_ID).apply()
        } else {
            prefs.edit().putString(KEY_SELECTED_ID, id).apply()
        }
    }

    fun newProfileId(): String = UUID.randomUUID().toString()

    companion object {
        private const val KEY_PROFILES = "exit_profiles_json"
        private const val KEY_SELECTED_ID = "selected_profile_id"
    }
}
