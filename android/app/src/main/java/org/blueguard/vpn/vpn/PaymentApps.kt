package org.blueguard.vpn.vpn

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings

/**
 * Detects Kyrgyzstan payment, banking, Tulpar transit, and store loyalty/bonus apps
 * so BlueGuard VPN can bypass and pause the tunnel while the user is inside them.
 */
object PaymentApps {

    private val KNOWN_PACKAGES: Set<String> = setOf(
        // Кыргызстан: банки
        "kg.optima.optima24",
        "com.maanavan.mb_kyrgyzstan",
        "kg.bakai.bank",
        "kg.demirbank.mobile",
        "kg.kicb.mobile",
        "kg.rsk.mobile",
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
        "kg.o.balance",
        "kg.megacom.megapay",
        "kg.elsom.client",
        "kg.pay24",
        "kg.quickpay",
        "com.google.android.apps.walletnfcrel",
        // Транспорт (Тулпар)
        "kg.tulpar.card",
        "kg.tulpar",
        "com.tulpar",
        "kg.bishkek.tulpar",
        // Бонусные/дисконтные приложения магазинов и маркетплейсов
        "kg.globus.app",
        "kg.narodnyi",
        "kg.frunze",
        "kg.o.moy",
        "kg.megacom.app",
        "kg.beeline.app",
        "kg.asia.mall",
        "kg.dordoi",
        "kg.sulpak",
        "com.wildberries.ru",
        "ru.ozon.app.android",
        "ru.yandex.taxi"
    )

    private val PAYMENT_KEYWORDS: List<String> = listOf(
        "bank", "mbank", "optima24", "bakai", "demir", "kicb", "eldik", "kompanion",
        "tulpar", "dengi", "elsom", "megapay", "balance.kg", "finik", "wallet",
        "bonus", "loyalty", "cashback", "globus", "frunze", "narodnyi", "kassa",
        "pos.", "pay24", "quickpay", "payment"
    )

    fun isPaymentOrBonusApp(packageName: String): Boolean {
        val pkg = packageName.trim().lowercase()
        if (pkg.isEmpty()) return false
        if (pkg in KNOWN_PACKAGES) return true
        return PAYMENT_KEYWORDS.any { pkg.contains(it) }
    }

    /**
     * Returns installed launcher packages matching known KG banks, Tulpar, wallets,
     * and store bonus/loyalty apps for automatic VPN Split Tunneling exclusion.
     */
    fun findInstalledPaymentPackages(context: Context): Set<String> {
        val selfPkg = context.packageName
        val result = mutableSetOf<String>()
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
                if (pkg != selfPkg && isPaymentOrBonusApp(pkg)) {
                    result.add(pkg)
                }
            }
        } catch (_: Throwable) {
        }

        result.remove(selfPkg)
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
     * Queries the most recent foreground app package via UsageStatsManager.
     * Returns null if permission is not granted or no event was emitted recently.
     */
    fun getForegroundPackage(context: Context): String? {
        if (!hasUsageStatsPermission(context)) return null
        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
                ?: return null
            val end = System.currentTimeMillis()
            val start = end - 10_000L
            val events = usm.queryEvents(start, end) ?: return null
            val event = UsageEvents.Event()
            var latestPkg: String? = null
            var latestTs = 0L
            while (events.hasNextEvent()) {
                events.getNextEvent(event)
                val isForeground = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    event.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                } else {
                    @Suppress("DEPRECATION")
                    event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
                }
                if (isForeground && event.timeStamp >= latestTs && !event.packageName.isNullOrBlank()) {
                    latestTs = event.timeStamp
                    latestPkg = event.packageName
                }
            }
            latestPkg
        } catch (_: Throwable) {
            null
        }
    }
}
