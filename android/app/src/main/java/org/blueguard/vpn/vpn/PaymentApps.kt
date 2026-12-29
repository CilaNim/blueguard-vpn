package org.blueguard.vpn.vpn

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.provider.Settings

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSuggestedPayment: Boolean
)

/**
 * Manages user-selected bypass / auto-pause apps installed on the device.
 * Uses strictly the apps selected by the user (seeded once with known installed KG bank/Tulpar
 * packages — never fuzzy keywords that cause false VPN disconnects).
 */
object PaymentApps {

    private const val PREFS_NAME = "blueguard_bypass_prefs"
    private const val KEY_INITIALIZED = "bypass_initialized"
    private const val KEY_SELECTED_APPS = "selected_bypass_apps"
    private const val KEY_AUTO_PAUSE_ENABLED = "auto_pause_enabled"
    private const val KEY_DIRECT_DNS_FALLBACK = "direct_dns_fallback"

    private val KNOWN_PACKAGES: Set<String> = setOf(
        // Кыргызстан: банки
        "kg.optima.optima24",
        "kz.optimabank.optima24",
        "com.optima24",
        "com.maanavan.mb_kyrgyzstan",
        "kg.cbk.mbank",
        "kg.bakai.bank",
        "com.bakai.bank",
        "kg.bakai24",
        "kg.demirbank.mobile",
        "com.demirbank.mobile",
        "kg.demirbank.app",
        "kg.kicb.mobile",
        "com.kicb.mobile",
        "kg.kicb.app",
        "kg.rsk.mobile",
        "com.rsk.rsk24",
        "kg.eldik.mobile",
        "kg.kompanion.mobile",
        "kg.finik",
        "kg.aiylbank.ab24",
        "kg.keremetbank.mobile",
        "kg.baitushum.mobile",
        "kg.doscredobank.mobile",
        "kg.halykbank.mobile",
        "kg.cbk.mobile",
        // Кошельки и оплата
        "kg.o.dengi",
        "kg.o.money",
        "kg.nurtelecom.moio",
        "kg.o.moy",
        "kg.o.balance",
        "kg.balance",
        "com.balance.kg",
        "kg.megacom.megapay",
        "com.megacom.megapay",
        "kg.mega.megapay",
        "kg.mega24",
        "kg.megacom.app",
        "kg.elsom.client",
        "com.elsom.client",
        "kg.pay24",
        "kg.quickpay",
        "com.google.android.apps.walletnfcrel",
        // Транспорт (Тулпар)
        "kg.tulpar.card",
        "kg.tulpar.app",
        "kg.tulpar",
        "com.tulpar",
        "com.bpc.tulpar",
        "com.transport.tulpar",
        "kg.bishkek.tulpar",
        // Бонусные/дисконтные приложения магазинов и маркетплейсов
        "kg.globus.app",
        "kg.globus",
        "com.globus",
        "app.globus.kg",
        "kg.umai",
        "kg.narodnyi",
        "kg.narodniy",
        "kg.frunze",
        "com.frunze",
        "kg.kulikov",
        "kg.beeline.app",
        "kg.asia.mall",
        "kg.dordoi",
        "kg.sulpak",
        "com.wildberries.ru",
        "ru.ozon.app.android",
        "ru.yandex.taxi"
    )

    private val SUGGESTION_KEYWORDS: List<String> = listOf(
        "банк", "bank", "мбанк", "mbank", "оптима", "optima", "бакай", "bakai",
        "демир", "demir", "kicb", "элдик", "eldik", "рск", "rsk", "айыл",
        "керемет", "компаньон", "тулпар", "tulpar", "о!деньги", "мой о!",
        "megapay", "mega24", "баланс", "balance", "элсом", "elsom",
        "финик", "finik", "глобус", "globus", "народный", "narodnyi",
        "фрунзе", "frunze", "umai", "куликов", "kulikov", "бонус", "bonus",
        "cashback", "кэшбэк", "pay24", "quickpay"
    )

    private val IGNORED_SYSTEM_PACKAGES: Set<String> = setOf(
        "com.android.systemui",
        "android",
        "com.google.android.inputmethod.latin",
        "com.samsung.android.honeyboard",
        "com.miui.securitycenter",
        "com.google.android.permissioncontroller"
    )

    private val stateLock = Any()

    @Volatile
    private var cachedAppLabels: Map<String, String> = emptyMap()

    @Volatile
    private var cachedSelectedApps: Set<String>? = null

    @Volatile
    private var cachedAutoPauseEnabled: Boolean? = null

    @Volatile
    private var lastForegroundPkg: String? = null

    @Volatile
    private var lastEventTs: Long = 0L

    fun resetForegroundState() {
        synchronized(stateLock) {
            lastForegroundPkg = null
            lastEventTs = 0L
        }
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isAutoPauseEnabled(context: Context): Boolean {
        cachedAutoPauseEnabled?.let { return it }
        val value = prefs(context).getBoolean(KEY_AUTO_PAUSE_ENABLED, false)
        cachedAutoPauseEnabled = value
        return value
    }

    fun setAutoPauseEnabled(context: Context, enabled: Boolean) {
        cachedAutoPauseEnabled = enabled
        prefs(context).edit().putBoolean(KEY_AUTO_PAUSE_ENABLED, enabled).apply()
    }

    /**
     * When true, remote DoH (dns.adguard-dns.com) connects directly over encrypted TLS
     * instead of detouring through the proxy server — fixes total stalls when a proxy blocks DoH.
     */
    fun isDirectDnsFallbackEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DIRECT_DNS_FALLBACK, false)

    fun setDirectDnsFallbackEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_DIRECT_DNS_FALLBACK, enabled).apply()
    }

    /**
     * Returns the exact set of user-selected bypass/auto-pause package names.
     * On first access (before user ever edited the list), seeds strictly from KNOWN_PACKAGES
     * that are actually installed on this device.
     */
    fun getSelectedBypassApps(context: Context): Set<String> {
        cachedSelectedApps?.let { return it }
        val p = prefs(context)
        val selfPkg = context.packageName
        if (!p.getBoolean(KEY_INITIALIZED, false)) {
            val installedKnown = loadInstalledApps(context)
                .filter { it.packageName in KNOWN_PACKAGES }
                .map { it.packageName }
                .toSet()
            p.edit()
                .putBoolean(KEY_INITIALIZED, true)
                .putStringSet(KEY_SELECTED_APPS, installedKnown)
                .apply()
            val seeded = installedKnown - selfPkg
            cachedSelectedApps = seeded
            return seeded
        }
        val loaded = (p.getStringSet(KEY_SELECTED_APPS, emptySet()) ?: emptySet())
            .filter { it.isNotBlank() && it != selfPkg }
            .toSet()
        cachedSelectedApps = loaded
        return loaded
    }

    fun saveSelectedBypassApps(context: Context, packages: Set<String>) {
        val selfPkg = context.packageName
        val cleaned = packages.map { it.trim() }.filter { it.isNotEmpty() && it != selfPkg }.toSet()
        cachedSelectedApps = cleaned
        prefs(context).edit()
            .putBoolean(KEY_INITIALIZED, true)
            .putStringSet(KEY_SELECTED_APPS, cleaned)
            .apply()
    }

    fun findInstalledPaymentPackages(context: Context): Set<String> {
        return getSelectedBypassApps(context)
    }

    fun isPaymentOrBonusApp(packageName: String, selectedApps: Set<String>): Boolean {
        return packageName.trim() in selectedApps
    }

    fun getAppLabel(context: Context, packageName: String): String {
        val pkg = packageName.trim()
        cachedAppLabels[pkg]?.let { return it }
        return try {
            val pm = context.packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            pm.getApplicationLabel(info).toString().trim().ifEmpty { pkg.substringAfterLast('.') }
        } catch (_: Throwable) {
            pkg.substringAfterLast('.')
        }
    }

    /**
     * Loads all launchable apps installed on the device so the user can explicitly choose
     * which apps bypass VPN and trigger auto-pause.
     */
    fun loadInstalledApps(context: Context): List<InstalledAppItem> {
        val selfPkg = context.packageName
        val labels = mutableMapOf<String, String>()
        val seen = mutableSetOf<String>()
        val items = mutableListOf<InstalledAppItem>()

        try {
            val pm = context.packageManager
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(intent, 0)
            }
            for (info in resolved) {
                val pkg = info.activityInfo?.packageName ?: continue
                if (pkg == selfPkg || !seen.add(pkg)) continue
                val label = try {
                    info.loadLabel(pm)?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }.ifEmpty { pkg }
                labels[pkg] = label
                val lowerPkg = pkg.lowercase()
                val lowerLabel = label.lowercase()
                val suggested = lowerPkg in KNOWN_PACKAGES ||
                    SUGGESTION_KEYWORDS.any { lowerPkg.contains(it) || lowerLabel.contains(it) }
                items.add(
                    InstalledAppItem(
                        packageName = pkg,
                        label = label,
                        isSuggestedPayment = suggested
                    )
                )
            }
        } catch (_: Throwable) {
        }

        cachedAppLabels = labels
        return items.sortedWith(
            compareByDescending<InstalledAppItem> { it.isSuggestedPayment }
                .thenBy { it.label.lowercase() }
        )
    }

    fun hasUsageStatsPermission(context: Context): Boolean {
        return try {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
                ?: return false
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(),
                    context.packageName
                )
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(),
                    context.packageName
                )
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Throwable) {
            false
        }
    }

    fun openUsageStatsSettings(context: Context) {
        val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (_: Throwable) {
        }
    }

    fun getForegroundPackage(context: Context): String? {
        if (!hasUsageStatsPermission(context)) return null
        return try {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null && !pm.isInteractive) return null

            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
                ?: return null
            val end = System.currentTimeMillis()

            synchronized(stateLock) {
                val hadHistory = lastEventTs > 0L
                val reuseWindow = hadHistory && lastEventTs <= end && end - lastEventTs < 600_000L
                if (!reuseWindow) {
                    lastForegroundPkg = null
                    lastEventTs = 0L
                }
                val start = if (reuseWindow) lastEventTs else end - 300_000L
                val baselineTs = if (reuseWindow) lastEventTs else 0L

                val events = usm.queryEvents(start, end)
                val event = UsageEvents.Event()
                var maxTsSeen = if (reuseWindow) lastEventTs else 0L
                if (events != null) {
                    while (events.hasNextEvent()) {
                        events.getNextEvent(event)
                        val pkg = event.packageName
                        if (pkg.isNullOrBlank() || pkg in IGNORED_SYSTEM_PACKAGES) continue
                        val ts = event.timeStamp
                        if (baselineTs > 0L && ts < baselineTs) continue

                        val isForeground = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            event.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                        } else {
                            @Suppress("DEPRECATION")
                            event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
                        }
                        val isBackground = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            event.eventType == UsageEvents.Event.ACTIVITY_PAUSED
                        } else {
                            @Suppress("DEPRECATION")
                            event.eventType == UsageEvents.Event.MOVE_TO_BACKGROUND
                        }

                        if (isForeground) {
                            lastForegroundPkg = pkg
                            if (ts > maxTsSeen) maxTsSeen = ts
                        } else if (isBackground) {
                            if (lastForegroundPkg == pkg) {
                                lastForegroundPkg = null
                            }
                            if (ts > maxTsSeen) maxTsSeen = ts
                        }
                    }
                }
                if (maxTsSeen > 0L) {
                    lastEventTs = maxTsSeen
                }

                if (lastForegroundPkg != null) return lastForegroundPkg
                if (lastEventTs > 0L) return null

                val windowStart = end - 300_000L
                val stats = usm.queryUsageStats(
                    UsageStatsManager.INTERVAL_DAILY,
                    windowStart,
                    end
                )
                stats
                    ?.filter {
                        !it.packageName.isNullOrBlank() &&
                            it.packageName !in IGNORED_SYSTEM_PACKAGES &&
                            it.lastTimeUsed >= windowStart
                    }
                    ?.maxByOrNull { it.lastTimeUsed }
                    ?.packageName
            }
        } catch (_: Throwable) {
            null
        }
    }
}
