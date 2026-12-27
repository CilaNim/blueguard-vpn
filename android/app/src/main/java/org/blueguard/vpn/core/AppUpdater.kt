package org.blueguard.vpn.core

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface InstallOutcome {
    data object Launched : InstallOutcome
    data object NeedsPermission : InstallOutcome
    data class Failed(val message: String) : InstallOutcome
}

object AppUpdater {
    const val AUTO_CHECK_INTERVAL_SECS: Long = 6L * 60L * 60L
    private const val UPDATES_SUBDIR = "updates"
    private const val APK_MIME_TYPE = "application/vnd.android.package-archive"
    private val sessionStartMs: Long = System.currentTimeMillis()
    private val russianLocale: Locale = Locale.Builder()
        .setLanguage("ru")
        .setRegion("RU")
        .build()

    fun updatesDir(context: Context): File {
        return File(context.cacheDir, UPDATES_SUBDIR).apply {
            if (!exists()) {
                mkdirs()
            }
        }
    }

    fun apkFilename(versionName: String): String {
        val safe = versionName
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .trim('_', '.')
            .ifEmpty { "latest" }
        return "blueguard-vpn-v$safe.apk"
    }

    fun cleanStaleFiles(context: Context) {
        try {
            val dir = File(context.cacheDir, UPDATES_SUBDIR)
            if (!dir.exists() || !dir.isDirectory) return
            val children = dir.listFiles() ?: return
            for (file in children) {
                if (!file.isFile) continue
                val name = file.name.lowercase(Locale.ROOT)
                val isUpdateArtifact = name.endsWith(".tmp") || name.endsWith(".apk")
                if (isUpdateArtifact && file.lastModified() < sessionStartMs) {
                    file.delete()
                }
            }
        } catch (_: Throwable) {
            // Best-effort cleanup only.
        }
    }

    fun canRequestPackageInstalls(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                context.packageManager.canRequestPackageInstalls()
            } catch (_: Throwable) {
                false
            }
        } else {
            true
        }
    }

    fun installApk(context: Context, apkFile: File): InstallOutcome {
        if (!apkFile.exists() || !apkFile.isFile || apkFile.length() <= 0L) {
            return InstallOutcome.Failed("Файл обновления не найден или повреждён.")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !canRequestPackageInstalls(context)) {
            val permissionIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            return try {
                context.startActivity(permissionIntent)
                InstallOutcome.NeedsPermission
            } catch (_: ActivityNotFoundException) {
                InstallOutcome.Failed("Не удалось открыть системные настройки установки APK.")
            } catch (t: Throwable) {
                InstallOutcome.Failed(
                    "Ошибка открытия настроек установки: ${t.message ?: t.javaClass.simpleName}"
                )
            }
        }

        val apkUri = try {
            FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile
            )
        } catch (t: Throwable) {
            return InstallOutcome.Failed(
                "Не удалось подготовить файл для установки: ${t.message ?: t.javaClass.simpleName}"
            )
        }

        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, APK_MIME_TYPE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        return try {
            context.startActivity(installIntent)
            InstallOutcome.Launched
        } catch (_: ActivityNotFoundException) {
            InstallOutcome.Failed("На устройстве не найден системный установщик пакетов.")
        } catch (t: Throwable) {
            InstallOutcome.Failed(
                "Не удалось запустить установку APK: ${t.message ?: t.javaClass.simpleName}"
            )
        }
    }

    fun formatLastCheck(unixSecs: Long): String {
        if (unixSecs <= 0L) return "Ещё не проверялось"
        return try {
            val formatter = SimpleDateFormat("d MMMM yyyy, HH:mm", russianLocale)
            formatter.format(Date(unixSecs * 1000L))
        } catch (_: Throwable) {
            "Ещё не проверялось"
        }
    }
}
