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

/**
 * Detects Kyrgyzstan payment, banking, Tulpar transit, and store loyalty/bonus apps
 * by BOTH package name and human-readable launcher label so BlueGuard VPN can
 * exclude them from the tunnel and automatically pause while the user is inside them.
 */
object PaymentApps {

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

    private val PACKAGE_KEYWORDS: List<String> = listOf(
        "bank", "mbank", "mb_kyrgyzstan", "optima", "bakai", "demir", "kicb",
        "eldik", "rsk", "aiyl", "keremet", "doscredo", "halyk", "kompanion",
        "tulpar", "dengi", "omoney", "o_dengi", "moio", "nurtelecom", "elsom",
        "megapay", "mega24", "balance", "finik", "wallet", "bonus", "loyalty",
        "cashback", "globus", "frunze", "narodnyi", "narodniy", "umai",
        "kulikov", "kassa", "pay24", "quickpay", "payment"
    )

    private val LABEL_KEYWORDS: List<String> = listOf(
        "банк", "bank", "мбанк", "mbank", "оптима", "optima", "бакай", "bakai",
        "демир", "demir", "kicb", "элдик", "eldik", "рск", "rsk", "айыл",
        "керемет", "компаньон", "тулпар", "tulpar", "о!деньги", "мой о!",
        "megapay", "mega24", "мегапей", "balance", "баланс", "элсом", "elsom",
        "финик", "finik", "кошелек", "wallet", "глобус", "globus", "народный",
        "фрунзе", "frunze", "umai", "куликов", "бонус", "bonus", "кэшбэк",
        "cashback", "loyalty", "pay24", "quickpay"
    )

    private val IGNORED_PACKAGES: Set<String> = setOf(
        "com.android.systemui",
        "android",
        "com.google.android.inputmethod.latin",
        "com.samsung.android.honeyboard",
        "com.miui.securitycenter",
        "com.google.android.permissioncontroller"
    )

    private val stateLock = Any()

    @Volatile
    private var cachedPaymentLabels: Map<String, String> = emptyMap()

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

    fun isPaymentOrBonusApp(packageName: String): Boolean {
        val pkg = packageName.trim().lowercase()
        if (pkg.isEmpty()) return false
        if (pkg in KNOWN_PACKAGES) return true
        if (cachedPaymentLabels.containsKey(packageName.trim())) return true
        return PACKAGE_KEYWORDS.any { pkg.contains(it) }
    }

    fun getAppLabel(packageName: String): String? {
        return cachedPaymentLabels[packageName.trim()]
    }

    /**
     * Scans installed launcher apps matching BOTH package IDs and display labels
     * (Russian & English) for KG banks, Tulpar, wallets, and bonus/loyalty apps.
     */
    fun findInstalledPaymentPackages(context: Context): Set<String> {
        val selfPkg = context.packageName
        val result = mutableSetOf<String>()
        val labels = mutableMapOf<String, String>()
        result.addAll(KNOWN_PACKAGES)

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
                if (pkg == selfPkg) continue
                val label = try {
                    info.loadLabel(pm)?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                val lowerPkg = pkg.lowercase()
                val lowerLabel = label.lowercase()
                val matchesPkg = lowerPkg in KNOWN_PACKAGES || PACKAGE_KEYWORDS.any { lowerPkg.contains(it) }
                val matchesLabel = lowerLabel.isNotEmpty() && LABEL_KEYWORDS.any { lowerLabel.contains(it) }
                if (matchesPkg || matchesLabel) {
                    result.add(pkg)
                    if (label.isNotEmpty()) {
                        labels[pkg] = label
                    }
                }
            }
        } catch (_: Throwable) {
        }

        result.remove(selfPkg)
        cachedPaymentLabels = labels
        return result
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

    /**
     * Queries the current foreground app package via UsageStatsManager using:
     * 1) Screen-off check via PowerManager.isInteractive (avoids waking/polling when locked),
     * 2) Stateful UsageEvents transitions (ACTIVITY_RESUMED / ACTIVITY_PAUSED) so long-running
     *    apps like YouTube, Instagram, Telegram, Chrome, Gemini, Antigravity, and WhatsApp never
     *    trigger stale fallbacks,
     * 3) Strict INTERVAL_DAILY fallback (lastTimeUsed >= end - 300_000L) only when no UsageEvents
     *    history has been seen yet.
     */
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
                    // Clear stale app state across fresh lookups, >10m gaps, or NTP backward clock jumps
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
                        if (pkg.isNullOrBlank() || pkg in IGNORED_PACKAGES) continue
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

                // Strict fallback only when UsageEvents yielded no history yet:
                // require lastTimeUsed strictly inside the last 5 minutes (not earlier that day).
                // Never latch the fallback result into lastForegroundPkg so stale buckets cannot stick.
                val windowStart = end - 300_000L
                val stats = usm.queryUsageStats(
                    UsageStatsManager.INTERVAL_DAILY,
                    windowStart,
                    end
                )
                stats
                    ?.filter {
                        !it.packageName.isNullOrBlank() &&
                            it.packageName !in IGNORED_PACKAGES &&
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
