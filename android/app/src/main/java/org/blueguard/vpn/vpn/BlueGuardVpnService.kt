package org.blueguard.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.serialization.decodeFromString
import org.blueguard.vpn.MainActivity
import org.blueguard.vpn.R
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.BlueGuardJson
import org.blueguard.vpn.core.NativeBridge
import org.blueguard.vpn.core.extractNativeError
import java.io.File

class BlueGuardVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null
    private var activeTunPfd: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                activeJob?.cancel()
                activeJob = serviceScope.launch {
                    stopTunnelSafely()
                    stopForegroundCompat()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_CONNECT -> {
                val serverId = intent.getStringExtra(EXTRA_SERVER_ID).orEmpty()
                if (serverId.isBlank()) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                promoteToForeground(getString(R.string.vpn_notification_connecting))
                activeJob?.cancel()
                activeJob = serviceScope.launch {
                    establishAndStart(serverId)
                }
                return START_STICKY
            }

            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        activeJob?.cancel()
        serviceScope.launch {
            stopTunnelSafely()
            stopForegroundCompat()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        activeJob?.cancel()
        try {
            NativeBridge.stopTunnel()
        } catch (_: Throwable) {
        }
        closeActivePfd()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun establishAndStart(serverId: String) {
        try {
            val dbFile = File(filesDir, "blueguard.db")
            NativeBridge.initEngine(dbFile.absolutePath)

            val settings = loadSettings()
            val builder = Builder()
                .setSession("BlueGuard VPN")
                .setMtu(TUN_MTU)
                .addAddress(TUN_IPV4_ADDR, TUN_IPV4_PREFIX)
                .addRoute("0.0.0.0", 0)
                .setBlocking(settings.killSwitch)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            if (settings.blockIpv6) {
                builder.addAddress(TUN_IPV6_ULA_ADDR, 128)
                builder.addRoute("::", 0)
            }

            val dnsServers = resolveDnsServers(settings)
            dnsServers.forEach { dnsIp ->
                try {
                    builder.addDnsServer(dnsIp)
                } catch (_: IllegalArgumentException) {
                }
            }

            // Exclude own package so tunnel sockets bypass TUN without VpnService.protect() JNI callbacks.
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: PackageManager.NameNotFoundException) {
            }

            if (settings.splitTunneling) {
                applySplitTunneling(builder, settings.splitExcludedApps)
            }

            val pfd = builder.establish()
            if (pfd == null) {
                stopForegroundCompat()
                stopSelf()
                return
            }

            closeActivePfd()
            activeTunPfd = pfd
            val detachedFd = pfd.detachFd()
            activeTunPfd = null

            val response = NativeBridge.startTunnelWithFd(serverId, detachedFd)
            val err = extractNativeError(response)
            if (err != null) {
                stopForegroundCompat()
                stopSelf()
                return
            }

            promoteToForeground(getString(R.string.vpn_notification_connected))
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            closeActivePfd()
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun applySplitTunneling(builder: Builder, excludedApps: List<String>) {
        val selfPkg = packageName
        excludedApps
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != selfPkg }
            .distinct()
            .forEach { pkg ->
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
    }

    private fun loadSettings(): AppSettings {
        return try {
            val raw = NativeBridge.getSettingsJson()
            if (raw.isBlank() || extractNativeError(raw) != null) {
                AppSettings()
            } else {
                BlueGuardJson.decodeFromString<AppSettings>(raw)
            }
        } catch (_: Throwable) {
            AppSettings()
        }
    }

    private fun resolveDnsServers(settings: AppSettings): List<String> {
        val mapped = listOf(settings.dnsPrimary, settings.dnsSecondary)
            .mapNotNull(::mapDnsEndpointToIp)
            .distinct()
        return mapped.ifEmpty { listOf(DNS_CLOUDFLARE_IP, DNS_QUAD9_IP) }
    }

    private fun mapDnsEndpointToIp(endpoint: String): String? {
        val trimmed = endpoint.trim()
        if (trimmed.isEmpty()) return null
        if (IPV4_REGEX.matches(trimmed)) return trimmed

        val normalized = trimmed.lowercase()
        return when {
            normalized.contains("1.1.1.1") || normalized.contains("cloudflare-dns.com") -> DNS_CLOUDFLARE_IP
            normalized.contains("1.0.0.1") -> "1.0.0.1"
            normalized.contains("9.9.9.9") || normalized.contains("quad9.net") -> DNS_QUAD9_IP
            normalized.contains("149.112.112.112") -> "149.112.112.112"
            normalized.contains("8.8.8.8") || normalized.contains("dns.google") -> "8.8.8.8"
            normalized.contains("8.8.4.4") -> "8.8.4.4"
            else -> null
        }
    }

    private fun stopTunnelSafely() {
        try {
            NativeBridge.stopTunnel()
        } catch (_: Throwable) {
        }
        closeActivePfd()
    }

    private fun closeActivePfd() {
        try {
            activeTunPfd?.close()
        } catch (_: Throwable) {
        }
        activeTunPfd = null
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return

        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_channel_description)
            setShowBadge(false)
            enableVibration(false)
            setSound(null, null)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(statusText: String): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            REQ_OPEN_APP,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = Intent(this, BlueGuardVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this,
            REQ_DISCONNECT,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_shield)
            .setColor(NOTIFICATION_BLUE)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(statusText)
            .setContentIntent(contentPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_notification_disconnect_action),
                    disconnectPendingIntent
                ).build()
            )
            .build()
    }

    private fun promoteToForeground(statusText: String) {
        val notification = buildNotification(statusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    companion object {
        const val ACTION_CONNECT = "org.blueguard.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "org.blueguard.vpn.action.DISCONNECT"
        const val EXTRA_SERVER_ID = "server_id"

        private const val CHANNEL_ID = "blueguard_vpn_status"
        private const val NOTIFICATION_ID = 1001
        private const val REQ_OPEN_APP = 10
        private const val REQ_DISCONNECT = 11
        private const val TUN_MTU = 1400
        private const val TUN_IPV4_ADDR = "10.8.0.2"
        private const val TUN_IPV4_PREFIX = 24
        private const val TUN_IPV6_ULA_ADDR = "fd00:4247::2"
        private const val DNS_CLOUDFLARE_IP = "1.1.1.1"
        private const val DNS_QUAD9_IP = "9.9.9.9"
        private const val NOTIFICATION_BLUE = 0xFF0F52BA.toInt()
        private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    }
}
