package org.blueguard.vpn.core

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import org.blueguard.vpn.vpn.PaymentApps

@Serializable
data class BlueGuardBackup(
    val version: Int = 1,
    val settings: AppSettings = AppSettings(),
    val selectedBypassApps: List<String> = emptyList(),
    val autoPauseEnabled: Boolean = true,
    val directDnsFallback: Boolean = false,
    val userConfigs: List<String> = emptyList()
)

object SettingsBackup {
    fun exportJson(context: Context, settings: AppSettings, allServers: List<ServerNode>): String {
        val userConfigs = allServers
            .filter { node ->
                node.rawConfig.isNotBlank() &&
                    (node.source.contains("user", ignoreCase = true) ||
                        node.source.contains("import", ignoreCase = true) ||
                        node.source.contains("manual", ignoreCase = true) ||
                        node.source.contains("warp", ignoreCase = true))
            }
            .map { it.rawConfig.trim() }
            .distinct()

        val payload = BlueGuardBackup(
            version = 1,
            settings = settings,
            selectedBypassApps = PaymentApps.getSelectedBypassApps(context).sorted(),
            autoPauseEnabled = PaymentApps.isAutoPauseEnabled(context),
            directDnsFallback = PaymentApps.isDirectDnsFallbackEnabled(context),
            userConfigs = userConfigs
        )
        return BlueGuardJson.encodeToString(payload)
    }

    fun importJson(
        context: Context,
        rawJson: String,
        onSettingsRestored: (AppSettings) -> Unit
    ): Result<String> {
        return try {
            val backup = BlueGuardJson.decodeFromString<BlueGuardBackup>(rawJson.trim())
            PaymentApps.saveSelectedBypassApps(context, backup.selectedBypassApps.toSet())
            PaymentApps.setAutoPauseEnabled(context, backup.autoPauseEnabled)
            PaymentApps.setDirectDnsFallbackEnabled(context, backup.directDnsFallback)
            onSettingsRestored(backup.settings)

            var importedCount = 0
            for (cfg in backup.userConfigs) {
                if (cfg.isNotBlank()) {
                    val res = NativeBridge.importConfigJson(cfg)
                    if (extractNativeError(res) == null) {
                        importedCount++
                    }
                }
            }
            Result.success(
                "Восстановлено: приложений — ${backup.selectedBypassApps.size}, конфигов — $importedCount"
            )
        } catch (t: Throwable) {
            Result.failure(IllegalArgumentException("Неверный формат резервной копии: ${t.message ?: "ошибка"}"))
        }
    }
}
