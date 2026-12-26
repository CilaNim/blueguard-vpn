package org.blueguard.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import hev.htproxy.TProxyService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.decodeFromString
import org.blueguard.vpn.MainActivity
import org.blueguard.vpn.R
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.BlueGuardJson
import org.blueguard.vpn.core.NativeBridge
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.core.extractNativeError
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

class BlueGuardVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null
    private var activeTunPfd: ParcelFileDescriptor? = null
    private var singBoxProcess: Process? = null
    private var tproxyRunning: Boolean = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var userDisconnectRequested: Boolean = false
    @Volatile
    private var activeServerId: String? = null
    @Volatile
    private var activeNode: ServerNode? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                userDisconnectRequested = true
                activeServerId = null
                activeJob?.cancel()
                activeJob = serviceScope.launch {
                    unregisterNetworkCallback()
                    stopAllEngines()
                    VpnRuntimeState.setDisconnected()
                    stopForegroundCompat()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_CONNECT -> {
                val serverId = intent.getStringExtra(EXTRA_SERVER_ID).orEmpty()
                if (serverId.isBlank()) {
                    VpnRuntimeState.setError("Не выбран сервер для подключения")
                    stopSelf()
                    return START_NOT_STICKY
                }
                userDisconnectRequested = false
                activeServerId = serverId
                promoteToForeground(
                    title = getString(R.string.app_name),
                    text = getString(R.string.vpn_notification_connecting)
                )
                activeJob?.cancel()
                activeJob = serviceScope.launch {
                    runPersistentVpnLoop(serverId)
                }
                return START_STICKY
            }

            else -> {
                val savedId = activeServerId
                if (!userDisconnectRequested && !savedId.isNullOrBlank()) {
                    promoteToForeground(
                        title = getString(R.string.app_name),
                        text = getString(R.string.vpn_notification_connecting)
                    )
                    activeJob?.cancel()
                    activeJob = serviceScope.launch {
                        runPersistentVpnLoop(savedId)
                    }
                    return START_STICKY
                }
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        userDisconnectRequested = true
        activeServerId = null
        activeJob?.cancel()
        serviceScope.launch {
            unregisterNetworkCallback()
            stopAllEngines()
            VpnRuntimeState.setDisconnected()
            stopForegroundCompat()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        activeJob?.cancel()
        stopAllEnginesSync()
        if (userDisconnectRequested) {
            VpnRuntimeState.setDisconnected()
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private suspend fun runPersistentVpnLoop(serverId: String) {
        var backoffMs = 1500L
        while (serviceScope.isActive && !userDisconnectRequested) {
            try {
                val dbFile = File(filesDir, "blueguard.db")
                NativeBridge.initEngine(dbFile.absolutePath)

                val node = loadServerNode(serverId)
                if (node == null) {
                    val msg = "Сервер не найден в локальной базе"
                    VpnRuntimeState.setError(msg)
                    updateNotification(getString(R.string.app_name), msg)
                    delay(5000L)
                    return
                }

                activeNode = node
                val settings = loadSettings()
                VpnRuntimeState.setConnecting(node)
                updateNotification(
                    title = "BlueGuard · ${node.countryName}",
                    text = getString(R.string.vpn_notification_connecting)
                )

                val connected = startEngineAndTun(node, settings)
                if (!connected) {
                    val lastErr = VpnRuntimeState.state.value.errorMessage
                    val msg = if (!lastErr.isNullOrBlank()) {
                        lastErr
                    } else {
                        "Повтор подключения к ${node.countryName}..."
                    }
                    VpnRuntimeState.setError(msg)
                    updateNotification(
                        title = "BlueGuard · ${node.countryName}",
                        text = msg.take(120)
                    )
                    delay(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(8000L)
                    continue
                }

                // Reset backoff once tunnel is up and forwarding packets
                backoffMs = 1500L
                registerNetworkCallback()
                monitorActiveTunnel(node)

                if (!userDisconnectRequested) {
                    VpnRuntimeState.setReconnecting(node, "Связь прервана — переподключение...")
                    updateNotification(
                        title = "BlueGuard · ${node.countryName}",
                        text = "Переподключение..."
                    )
                    stopAllEngines()
                    delay(backoffMs)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                val errText = t.message ?: t.javaClass.simpleName
                VpnRuntimeState.setReconnecting(activeNode, errText)
                updateNotification(
                    title = getString(R.string.app_name),
                    text = "Ошибка: $errText"
                )
                stopAllEngines()
                delay(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(10000L)
            }
        }
    }

    private suspend fun startEngineAndTun(node: ServerNode, settings: AppSettings): Boolean {
        stopAllEngines()

        if (node.protocol == ProtocolKind.OpenVpn) {
            return startLegacyRustOpenVpn(node, settings)
        }

        // 1. Write sing-box config JSON
        val singBoxConfigJson = SingBoxConfigBuilder.buildSingBoxConfig(node, settings)
        val singBoxConfigFile = File(filesDir, "singbox.json")
        singBoxConfigFile.writeText(singBoxConfigJson, Charsets.UTF_8)

        // 2. Write hev-socks5-tunnel YAML config
        val tproxyConfigFile = File(filesDir, "tproxy.yml")
        tproxyConfigFile.writeText(
            SingBoxConfigBuilder.buildTProxyYaml(TUN_MTU, settings.blockIpv6),
            Charsets.UTF_8
        )

        // 3. Locate executable libsingbox.so inside nativeLibraryDir (useLegacyPackaging = true)
        val singBoxBin = File(applicationInfo.nativeLibraryDir, "libsingbox.so")
        if (!singBoxBin.exists()) {
            val msg = "Движок libsingbox.so не найден в сборке"
            VpnRuntimeState.setError(msg)
            updateNotification(getString(R.string.app_name), msg)
            return false
        }
        if (!singBoxBin.canExecute()) {
            singBoxBin.setExecutable(true, false)
        }

        val pb = ProcessBuilder(singBoxBin.absolutePath, "run", "-c", singBoxConfigFile.absolutePath)
            .directory(filesDir)
            .redirectErrorStream(true)
        val proc = pb.start()
        singBoxProcess = proc

        // Drain stdout/stderr in background and retain the last error line for clear UI feedback
        val lastOutput = java.util.concurrent.atomic.AtomicReference("")
        serviceScope.launch {
            try {
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isNotBlank()) {
                            lastOutput.set(line.take(180))
                        }
                        if (line.contains("FATAL", ignoreCase = true)) {
                            VpnRuntimeState.setError(line.take(160))
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }

        // 4. Wait until local SOCKS5 proxy on 127.0.0.1:10808 is ready
        val ready = waitForLocalPort(
            SingBoxConfigBuilder.LOCAL_SOCKS_HOST,
            SingBoxConfigBuilder.LOCAL_SOCKS_PORT,
            proc,
            timeoutMs = 5000L
        )
        if (!ready) {
            val reason = lastOutput.get().takeIf { it.isNotBlank() }
                ?: "sing-box не запустился на 127.0.0.1:10808"
            VpnRuntimeState.setError(reason)
            updateNotification(getString(R.string.app_name), reason)
            stopAllEngines()
            return false
        }

        // 5. Establish Android VPN TUN interface (excluding self package so libsingbox.so bypasses TUN)
        val pfd = establishTunInterface(settings)
        if (pfd == null) {
            stopAllEngines()
            return false
        }
        activeTunPfd = pfd
        val tunFd = pfd.fd

        // 6. Start hev-socks5-tunnel (in-process lwIP) forwarding 100% of TUN packets -> SOCKS5 -> remote server
        val started = try {
            TProxyService.TProxyStartService(tproxyConfigFile.absolutePath, tunFd)
        } catch (t: Throwable) {
            VpnRuntimeState.setError("Ошибка запуска TUN-стека: ${t.message ?: t.javaClass.simpleName}")
            false
        }
        if (!started) {
            stopAllEngines()
            return false
        }
        tproxyRunning = true
        return true
    }

    private fun startLegacyRustOpenVpn(node: ServerNode, settings: AppSettings): Boolean {
        val pfd = establishTunInterface(settings) ?: return false
        activeTunPfd = pfd
        val detachedFd = pfd.detachFd()
        activeTunPfd = null

        val response = NativeBridge.startTunnelWithFd(node.id, detachedFd)
        val err = extractNativeError(response)
        return err == null
    }

    private fun establishTunInterface(settings: AppSettings): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("BlueGuard VPN")
            .setMtu(TUN_MTU)
            .addAddress(TUN_IPV4_ADDR, TUN_IPV4_PREFIX)
            .addRoute("0.0.0.0", 0)
            .setBlocking(false)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        if (settings.blockIpv6) {
            builder.addAddress(TUN_IPV6_ULA_ADDR, 128)
            builder.addRoute("::", 0)
        }

        resolveDnsServers(settings).forEach { dnsIp ->
            try {
                builder.addDnsServer(dnsIp)
            } catch (_: IllegalArgumentException) {
            }
        }

        // Critical: exclude own package so libsingbox.so outbound sockets go directly over Wi-Fi/4G
        // without looping back into TUN.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
        }

        if (settings.splitTunneling) {
            applySplitTunneling(builder, settings.splitExcludedApps)
        }

        // Always exclude KG banking, Tulpar transit, wallet, and store bonus/loyalty apps
        // so payments work directly with zero latency and no VPN anti-fraud blocks.
        applySplitTunneling(builder, PaymentApps.findInstalledPaymentPackages(this).toList())

        val pfd = builder.establish()
        if (pfd != null) {
            try {
                // Follow active underlying network (smooth Wi-Fi <-> 4G/LTE handoff)
                setUnderlyingNetworks(null)
            } catch (_: Throwable) {
            }
        }
        return pfd
    }

    private suspend fun monitorActiveTunnel(node: ServerNode) {
        val startedAt = SystemClock.elapsedRealtime()
        var lastTx = 0L
        var lastRx = 0L
        var lastCheckAt = startedAt

        VpnRuntimeState.setConnected(
            server = node,
            txBps = 0L,
            rxBps = 0L,
            txTotalBytes = 0L,
            rxTotalBytes = 0L,
            uptimeSecs = 0L
        )
        updateNotification(
            title = "BlueGuard · ${node.countryName} (${node.protocol.wireName})",
            text = "Защищено · ↑ 0 Б/с  ↓ 0 Б/с"
        )

        var pausedForPaymentPkg: String? = null
        var lastStatsAt = SystemClock.elapsedRealtime()
        while (serviceScope.isActive && !userDisconnectRequested) {
            delay(FG_POLL_INTERVAL_MS)

            // Detect foreground payment/bank/Tulpar/bonus apps every 500ms (when Usage Access is granted)
            val fgPkg = PaymentApps.getForegroundPackage(this)
            if (fgPkg != null) {
                if (fgPkg != packageName && PaymentApps.isPaymentOrBonusApp(fgPkg)) {
                    if (pausedForPaymentPkg != fgPkg) {
                        pausedForPaymentPkg = fgPkg
                        val appName = PaymentApps.getAppLabel(fgPkg) ?: fgPkg.substringAfterLast('.')
                        stopAllEngines()
                        VpnRuntimeState.setReconnecting(node, "Пауза: $appName")
                        updateNotification(
                            title = "BlueGuard · Пауза ($appName)",
                            text = "VPN отключён на время работы приложения оплаты"
                        )
                    }
                    continue
                } else if (pausedForPaymentPkg != null) {
                    // User left the payment app (including home screen or BlueGuard) — resume VPN cleanly
                    pausedForPaymentPkg = null
                    updateNotification(
                        title = "BlueGuard · ${node.countryName}",
                        text = "Возобновление VPN..."
                    )
                    break
                }
            }
            if (pausedForPaymentPkg != null) {
                continue
            }

            val procAlive = if (node.protocol == ProtocolKind.OpenVpn) {
                true
            } else {
                singBoxProcess?.isAlive == true && tproxyRunning && TProxyService.TProxyIsRunning()
            }
            if (!procAlive) {
                break
            }

            val now = SystemClock.elapsedRealtime()
            if (now - lastStatsAt < STATS_POLL_INTERVAL_MS) {
                continue
            }
            lastStatsAt = now
            val dtSec = ((now - lastCheckAt) / 1000.0).coerceAtLeast(0.5)
            val stats = if (tproxyRunning) {
                try {
                    TProxyService.TProxyGetStats()
                } catch (_: Throwable) {
                    longArrayOf(0L, 0L, 0L, 0L)
                }
            } else {
                longArrayOf(0L, 0L, 0L, 0L)
            }
            // hev-socks5-tunnel returns [tx_packets, tx_bytes, rx_packets, rx_bytes]
            val txTotal = if (stats.size >= 2) stats[1] else 0L
            val rxTotal = if (stats.size >= 4) stats[3] else 0L
            val txBps = ((txTotal - lastTx).coerceAtLeast(0L) / dtSec).toLong()
            val rxBps = ((rxTotal - lastRx).coerceAtLeast(0L) / dtSec).toLong()
            lastTx = txTotal
            lastRx = rxTotal
            lastCheckAt = now

            val uptimeSecs = ((now - startedAt) / 1000L).coerceAtLeast(0L)
            VpnRuntimeState.setConnected(
                server = node,
                txBps = txBps,
                rxBps = rxBps,
                txTotalBytes = txTotal,
                rxTotalBytes = rxTotal,
                uptimeSecs = uptimeSecs
            )
            updateNotification(
                title = "BlueGuard · ${node.countryName} (${node.protocol.wireName})",
                text = "Защищено · ↑ ${formatSpeed(txBps)}  ↓ ${formatSpeed(rxBps)}"
            )
        }
    }

    private suspend fun waitForLocalPort(
        host: String,
        port: Int,
        proc: Process,
        timeoutMs: Long
    ): Boolean {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < deadline && !userDisconnectRequested) {
            if (!proc.isAlive) {
                return false
            }
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(host, port), 250)
                    return true
                }
            } catch (_: Throwable) {
                delay(150L)
            }
        }
        return false
    }

    private fun stopAllEngines() {
        stopAllEnginesSync()
    }

    private fun stopAllEnginesSync() {
        if (tproxyRunning) {
            try {
                TProxyService.TProxyStopService()
            } catch (_: Throwable) {
            }
            tproxyRunning = false
        }
        try {
            singBoxProcess?.destroy()
            singBoxProcess = null
        } catch (_: Throwable) {
        }
        try {
            NativeBridge.stopTunnel()
        } catch (_: Throwable) {
        }
        closeActivePfd()
    }

    private fun loadServerNode(serverId: String): ServerNode? {
        return try {
            val raw = NativeBridge.listServersJson("", "")
            if (raw.isBlank() || extractNativeError(raw) != null) return null
            val list = BlueGuardJson.decodeFromString<List<ServerNode>>(raw)
            list.firstOrNull { it.id == serverId }
        } catch (_: Throwable) {
            null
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
        return mapped.ifEmpty { listOf("94.140.14.14", "94.140.15.15") }
    }

    private fun mapDnsEndpointToIp(endpoint: String): String? {
        val trimmed = endpoint.trim()
        if (trimmed.isEmpty()) return null
        if (IPV4_REGEX.matches(trimmed)) return trimmed

        val normalized = trimmed.lowercase()
        return when {
            normalized.contains("adguard") || normalized.contains("94.140.14.14") -> "94.140.14.14"
            normalized.contains("94.140.15.15") -> "94.140.15.15"
            normalized.contains("1.1.1.1") || normalized.contains("cloudflare-dns.com") -> DNS_CLOUDFLARE_IP
            normalized.contains("1.0.0.1") -> "1.0.0.1"
            normalized.contains("9.9.9.9") || normalized.contains("quad9.net") -> DNS_QUAD9_IP
            normalized.contains("149.112.112.112") -> "149.112.112.112"
            normalized.contains("8.8.8.8") || normalized.contains("dns.google") -> "8.8.8.8"
            normalized.contains("8.8.4.4") -> "8.8.4.4"
            else -> null
        }
    }

    private fun registerNetworkCallback() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!userDisconnectRequested && activeServerId != null) {
                    val node = activeNode
                    if (node != null && singBoxProcess?.isAlive != true) {
                        updateNotification(
                            title = "BlueGuard · ${node.countryName}",
                            text = "Сеть восстановлена — переподключение..."
                        )
                    }
                }
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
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

    private fun buildNotification(title: String, statusText: String): Notification {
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

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_shield)
            .setColor(NOTIFICATION_BLUE)
            .setContentTitle(title)
            .setContentText(statusText)
            .setContentIntent(contentPendingIntent)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_notification_disconnect_action),
                    disconnectPendingIntent
                ).build()
            )

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }

        return builder.build()
    }

    private fun promoteToForeground(title: String, text: String) {
        val notification = buildNotification(title, text)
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

    private fun updateNotification(title: String, text: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(title, text))
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun formatSpeed(bytesPerSec: Long): String {
        return when {
            bytesPerSec >= 1_048_576L -> String.format("%.1f МБ/с", bytesPerSec / 1_048_576.0)
            bytesPerSec >= 1024L -> String.format("%.0f КБ/с", bytesPerSec / 1024.0)
            else -> "$bytesPerSec Б/с"
        }
    }

    companion object {
        const val ACTION_CONNECT = "org.blueguard.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "org.blueguard.vpn.action.DISCONNECT"
        const val EXTRA_SERVER_ID = "server_id"

        private const val CHANNEL_ID = "blueguard_vpn_status"
        private const val NOTIFICATION_ID = 1001
        private const val REQ_OPEN_APP = 10
        private const val REQ_DISCONNECT = 11
        private const val TUN_MTU = 1280
        private const val TUN_IPV4_ADDR = "10.8.0.2"
        private const val TUN_IPV4_PREFIX = 24
        private const val TUN_IPV6_ULA_ADDR = "fd00:4247::2"
        private const val DNS_CLOUDFLARE_IP = "1.1.1.1"
        private const val DNS_QUAD9_IP = "9.9.9.9"
        private const val NOTIFICATION_BLUE = 0xFF0F52BA.toInt()
        private const val STATS_POLL_INTERVAL_MS = 2000L
        private const val FG_POLL_INTERVAL_MS = 500L
        private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    }
}
