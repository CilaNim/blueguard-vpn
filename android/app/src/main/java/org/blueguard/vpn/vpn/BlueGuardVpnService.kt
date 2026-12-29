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
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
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
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class BlueGuardVpnService : VpnService() {

    private sealed interface StartResult {
        data object Success : StartResult
        data class TransientError(val message: String) : StartResult
        data class FatalError(val message: String) : StartResult
    }

    private enum class MonitorOutcome {
        STOPPED,
        RESUMED_FROM_PAYMENT,
        NETWORK_CHANGED,
        PROCESS_DIED,
        DEGRADED_FAILOVER
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val engineMutex = Mutex()
    private val engineLock = Any()
    private val processGeneration = AtomicLong(0L)
    private val networkChangePending = AtomicBoolean(false)
    private val failedServerIds = ConcurrentHashMap.newKeySet<String>()
    private val consecutiveProbeFailures = AtomicInteger(0)
    private val degradationProbeRunning = AtomicBoolean(false)
    private val failoverPending = AtomicBoolean(false)
    private val lastDegradationProbeAt = AtomicLong(0L)
    private val availablePhysicalNetworks = ConcurrentHashMap.newKeySet<Network>()
    private val statePrefs by lazy { getSharedPreferences(PREFS_NAME, MODE_PRIVATE) }

    @Volatile
    private var serviceDestroyed: Boolean = false
    @Volatile
    private var activeJob: Job? = null
    @Volatile
    private var activeTunPfd: ParcelFileDescriptor? = null
    @Volatile
    private var singBoxProcess: Process? = null
    @Volatile
    private var tproxyRunning: Boolean = false
    @Volatile
    private var openVpnRunning: Boolean = false
    @Volatile
    private var autoDirectDnsForSession: Boolean = false
    private val autoDnsFallbackPending = AtomicBoolean(false)
    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var reconnectDebounceJob: Job? = null
    @Volatile
    private var currentUnderlyingNetwork: Network? = null
    @Volatile
    private var networkWasLost: Boolean = false
    @Volatile
    private var pausedForPayment: Boolean = false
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
                pausedForPayment = false
                activeServerId = null
                failoverPending.set(false)
                val previousJob = activeJob
                previousJob?.cancel()
                activeJob = serviceScope.launch {
                    previousJob?.cancelAndJoin()
                    if (userDisconnectRequested) {
                        persistActiveServerId(null)
                        PaymentApps.resetForegroundState()
                    }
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
                pausedForPayment = false
                activeServerId = serverId
                autoDirectDnsForSession = false
                autoDnsFallbackPending.set(false)
                failedServerIds.clear()
                consecutiveProbeFailures.set(0)
                degradationProbeRunning.set(false)
                failoverPending.set(false)
                lastDegradationProbeAt.set(0L)
                promoteToForeground(
                    title = getString(R.string.app_name),
                    text = getString(R.string.vpn_notification_connecting)
                )
                val previousJob = activeJob
                previousJob?.cancel()
                activeJob = serviceScope.launch {
                    previousJob?.cancelAndJoin()
                    if (userDisconnectRequested || activeServerId != serverId) {
                        return@launch
                    }
                    persistActiveServerId(serverId)
                    PaymentApps.resetForegroundState()
                    runPersistentVpnLoop(serverId)
                }
                return START_STICKY
            }

            ACTION_RELOAD_SPLIT -> {
                val hasActiveTunnel = !userDisconnectRequested &&
                    !activeServerId.isNullOrBlank() &&
                    activeJob?.isActive == true
                if (hasActiveTunnel && ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) {
                    networkChangePending.set(true)
                }
                return if (hasActiveTunnel) START_STICKY else START_NOT_STICKY
            }

            else -> {
                val cachedId = activeServerId
                val previousJob = activeJob
                previousJob?.cancel()
                activeJob = serviceScope.launch {
                    val savedId = cachedId ?: loadPersistedActiveServerId()
                    if (userDisconnectRequested || savedId.isNullOrBlank()) {
                        stopSelf()
                        return@launch
                    }
                    if (VpnService.prepare(this@BlueGuardVpnService) != null) {
                        activeServerId = null
                        persistActiveServerId(null)
                        VpnRuntimeState.setDisconnected()
                        stopSelf()
                        return@launch
                    }
                    activeServerId = savedId
                    pausedForPayment = false
                    PaymentApps.resetForegroundState()
                    promoteToForeground(
                        title = getString(R.string.app_name),
                        text = getString(R.string.vpn_notification_connecting)
                    )
                    previousJob?.cancelAndJoin()
                    if (!userDisconnectRequested && activeServerId == savedId) {
                        runPersistentVpnLoop(savedId)
                    }
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        userDisconnectRequested = true
        pausedForPayment = false
        activeServerId = null
        failoverPending.set(false)
        val previousJob = activeJob
        previousJob?.cancel()
        activeJob = serviceScope.launch {
            previousJob?.cancelAndJoin()
            if (userDisconnectRequested) {
                persistActiveServerId(null)
                PaymentApps.resetForegroundState()
            }
            unregisterNetworkCallback()
            stopAllEngines()
            VpnRuntimeState.setDisconnected()
            stopForegroundCompat()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        serviceDestroyed = true
        unregisterNetworkCallback()
        activeJob?.cancel()
        stopAllEnginesSync()
        if (userDisconnectRequested) {
            VpnRuntimeState.setDisconnected()
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private suspend fun runPersistentVpnLoop(initialServerId: String) {
        var currentServerId = initialServerId
        while (serviceScope.isActive && !userDisconnectRequested) {
            try {
                if (!ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) {
                    delay(ReconnectPolicy.RECONNECT_DELAY_MS)
                    continue
                }

                val dbFile = File(filesDir, "blueguard.db")
                NativeBridge.initEngine(dbFile.absolutePath)

                val node = loadServerNode(currentServerId)
                if (node == null) {
                    handleFatalStop("Сервер не найден в локальной базе")
                    return
                }

                activeNode = node
                val settings = loadSettings()
                VpnRuntimeState.setConnecting(node)
                updateNotification(
                    title = "BlueGuardVPN · ${node.countryName}",
                    text = getString(R.string.vpn_notification_connecting)
                )

                when (val result = startEngineAndTun(node, settings)) {
                    is StartResult.FatalError -> {
                        handleFatalStop(result.message)
                        return
                    }

                    is StartResult.TransientError -> {
                        val msg = result.message.ifBlank {
                            "Повтор подключения к ${node.countryName}..."
                        }
                        VpnRuntimeState.setError(msg)
                        updateNotification(
                            title = "BlueGuardVPN · ${node.countryName}",
                            text = msg.take(120)
                        )
                        val delayMs = ReconnectPolicy.nextReconnectDelayMs(
                            pausedForPayment,
                            userDisconnectRequested
                        ) ?: break
                        delay(delayMs)
                        continue
                    }

                    StartResult.Success -> {
                        networkChangePending.set(false)
                        registerNetworkCallback()
                        val outcome = monitorActiveTunnel(node)

                        if (userDisconnectRequested || outcome == MonitorOutcome.STOPPED) {
                            break
                        }

                        when (outcome) {
                            MonitorOutcome.RESUMED_FROM_PAYMENT -> {
                                // Engines were already stopped on payment pause — wait fixed 3s before restoring
                                val delayMs = ReconnectPolicy.nextReconnectDelayMs(
                                    pausedForPayment,
                                    userDisconnectRequested
                                ) ?: break
                                delay(delayMs)
                            }

                            MonitorOutcome.NETWORK_CHANGED -> {
                                VpnRuntimeState.setReconnecting(node, "Смена сети — переподключение...")
                                updateNotification(
                                    title = "BlueGuardVPN · ${node.countryName}",
                                    text = "Смена сети — переподключение..."
                                )
                                stopAllEngines()
                                delay(250L)
                            }

                            MonitorOutcome.PROCESS_DIED -> {
                                VpnRuntimeState.setReconnecting(node, "Связь прервана — переподключение...")
                                updateNotification(
                                    title = "BlueGuardVPN · ${node.countryName}",
                                    text = "Переподключение..."
                                )
                                stopAllEngines()
                                val delayMs = ReconnectPolicy.nextReconnectDelayMs(
                                    pausedForPayment,
                                    userDisconnectRequested
                                ) ?: break
                                delay(delayMs)
                            }

                            MonitorOutcome.DEGRADED_FAILOVER -> {
                                if (!ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) {
                                    continue
                                }
                                failedServerIds.add(currentServerId)
                                val nextNode = pickFailoverServer(currentServerId, node.protocol)
                                if (nextNode != null) {
                                    VpnDiagnostics.log(
                                        this,
                                        "FAILOVER",
                                        "Switching degraded server ${node.name} -> ${nextNode.name}"
                                    )
                                    currentServerId = nextNode.id
                                    activeServerId = nextNode.id
                                    persistActiveServerId(nextNode.id)
                                    autoDirectDnsForSession = false
                                    VpnRuntimeState.setReconnecting(
                                        nextNode,
                                        "Слабая связь — переключение на ${nextNode.countryName}..."
                                    )
                                    updateNotification(
                                        title = "BlueGuardVPN · ${nextNode.countryName}",
                                        text = "Переключение на резервный сервер..."
                                    )
                                } else {
                                    VpnDiagnostics.log(
                                        this,
                                        "FAILOVER",
                                        "No untried alternate server available — clean 3s reconnect to ${node.name}"
                                    )
                                    VpnRuntimeState.setReconnecting(
                                        node,
                                        "Связь деградировала — переподключение..."
                                    )
                                    updateNotification(
                                        title = "BlueGuardVPN · ${node.countryName}",
                                        text = "Переподключение..."
                                    )
                                }
                                stopAllEngines()
                                val delayMs = ReconnectPolicy.nextReconnectDelayMs(
                                    pausedForPayment,
                                    userDisconnectRequested
                                ) ?: break
                                delay(delayMs)
                            }

                            MonitorOutcome.STOPPED -> break
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (iae: IllegalArgumentException) {
                handleFatalStop(iae.message ?: "Неверная конфигурация сервера")
                return
            } catch (t: Throwable) {
                val errText = t.message ?: t.javaClass.simpleName
                VpnRuntimeState.setReconnecting(activeNode, errText)
                updateNotification(
                    title = getString(R.string.app_name),
                    text = "Ошибка: $errText"
                )
                stopAllEngines()
                val delayMs = ReconnectPolicy.nextReconnectDelayMs(
                    pausedForPayment,
                    userDisconnectRequested
                ) ?: break
                delay(delayMs)
            }
        }
    }

    private suspend fun handleFatalStop(message: String) {
        activeServerId = null
        persistActiveServerId(null)
        pausedForPayment = false
        unregisterNetworkCallback()
        stopAllEngines()
        VpnRuntimeState.setError(message)
        updateNotification(getString(R.string.app_name), message.take(120))
        stopForegroundCompat()
        stopSelf()
    }

    private suspend fun startEngineAndTun(node: ServerNode, settings: AppSettings): StartResult =
        engineMutex.withLock {
            stopAllEnginesSync()

            if (node.protocol == ProtocolKind.OpenVpn) {
                val ok = startLegacyRustOpenVpn(node, settings)
                return@withLock if (ok) {
                    StartResult.Success
                } else {
                    StartResult.TransientError("Не удалось запустить OpenVPN-туннель")
                }
            }

            // 1. Build & write sing-box config JSON (fail fast on deterministic config errors)
            val bootstrapDnsIp = resolveBootstrapDnsIp()
            val directDnsFallback = PaymentApps.isDirectDnsFallbackEnabled(this) || autoDirectDnsForSession
            VpnDiagnostics.log(
                this,
                "START",
                "node=${node.name} (${node.protocol.wireName} ${node.host}:${node.port}) bootstrapDns=$bootstrapDnsIp directDns=$directDnsFallback autoDirect=$autoDirectDnsForSession igOpt=${settings.instagramOptimization} igBypass=${settings.instagramDirectBypass} mtu=$TUN_MTU"
            )
            val singBoxConfigJson = try {
                SingBoxConfigBuilder.buildSingBoxConfig(
                    node = node,
                    settings = settings,
                    bootstrapDnsIp = bootstrapDnsIp,
                    directDnsFallback = directDnsFallback,
                    instagramOptimization = settings.instagramOptimization
                )
            } catch (iae: IllegalArgumentException) {
                val msg = iae.message ?: "Неверная конфигурация сервера"
                VpnDiagnostics.log(this, "CFG_ERR", msg)
                return@withLock StartResult.FatalError(msg)
            }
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
                return@withLock StartResult.FatalError("Движок libsingbox.so не найден в сборке")
            }
            if (!singBoxBin.canExecute()) {
                singBoxBin.setExecutable(true, false)
            }

            val gen = processGeneration.incrementAndGet()
            val pb = ProcessBuilder(singBoxBin.absolutePath, "run", "-c", singBoxConfigFile.absolutePath)
                .directory(filesDir)
                .redirectErrorStream(true)
            val proc = try {
                pb.start()
            } catch (t: Throwable) {
                return@withLock StartResult.TransientError(
                    "Не удалось запустить sing-box: ${t.message ?: t.javaClass.simpleName}"
                )
            }
            val procAccepted = synchronized(engineLock) {
                if (serviceDestroyed || userDisconnectRequested) {
                    false
                } else {
                    singBoxProcess = proc
                    true
                }
            }
            if (!procAccepted) {
                destroyProcessSafely(proc)
                return@withLock StartResult.TransientError("Запуск отменён")
            }

            // Drain stdout/stderr bound to this specific Process generation/instance
            val lastOutput = AtomicReference("")
            val fatalOutput = AtomicReference("")
            val readerJob = serviceScope.launch {
                try {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            if (line.isNotBlank()) {
                                lastOutput.set(line.take(180))
                                if (
                                    line.contains("ERROR", ignoreCase = true) ||
                                    line.contains("WARN", ignoreCase = true) ||
                                    FATAL_LOG_REGEX.containsMatchIn(line)
                                ) {
                                    VpnDiagnostics.log(this@BlueGuardVpnService, "SB", line)
                                }
                            }
                            if (
                                FATAL_LOG_REGEX.containsMatchIn(line) &&
                                !userDisconnectRequested &&
                                processGeneration.get() == gen &&
                                singBoxProcess === proc
                            ) {
                                val clipped = line.take(160)
                                fatalOutput.set(clipped)
                                VpnRuntimeState.setError(clipped)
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
                if (!proc.isAlive) {
                    withTimeoutOrNull(200L) { readerJob.join() }
                }
                val reason = fatalOutput.get().takeIf { it.isNotBlank() }
                    ?: lastOutput.get().takeIf { it.isNotBlank() }
                    ?: "sing-box не запустился на 127.0.0.1:10808"
                stopAllEnginesSync()
                return@withLock if (isDeterministicSingBoxError(reason)) {
                    StartResult.FatalError(reason)
                } else {
                    StartResult.TransientError(reason)
                }
            }

            // 5. Establish Android VPN TUN interface (excluding self package so libsingbox.so bypasses TUN)
            val pfd = establishTunInterface(settings)
            if (pfd == null) {
                stopAllEnginesSync()
                return@withLock StartResult.TransientError("Android не выдал интерфейс TUN")
            }

            // 6. Start hev-socks5-tunnel (in-process lwIP) under engineLock to prevent onDestroy() closing fd mid-start
            val tproxyError = synchronized(engineLock) {
                if (serviceDestroyed || userDisconnectRequested) {
                    try {
                        pfd.close()
                    } catch (_: Throwable) {
                    }
                    "Запуск отменён"
                } else {
                    activeTunPfd = pfd
                    try {
                        val started = TProxyService.TProxyStartService(tproxyConfigFile.absolutePath, pfd.fd)
                        if (started) {
                            tproxyRunning = true
                            null
                        } else {
                            "Не удалось запустить TUN-стек"
                        }
                    } catch (t: Throwable) {
                        "Ошибка запуска TUN-стека: ${t.message ?: t.javaClass.simpleName}"
                    }
                }
            }
            if (tproxyError != null) {
                VpnDiagnostics.log(this, "TPROXY", "FAIL: $tproxyError")
                stopAllEnginesSync()
                return@withLock StartResult.TransientError(tproxyError)
            }
            VpnDiagnostics.log(this, "TPROXY", "Started ok on tun fd")
            StartResult.Success
        }

    private fun startLegacyRustOpenVpn(node: ServerNode, settings: AppSettings): Boolean {
        val pfd = establishTunInterface(settings) ?: return false
        val detachedFd = synchronized(engineLock) {
            if (serviceDestroyed || userDisconnectRequested) {
                try {
                    pfd.close()
                } catch (_: Throwable) {
                }
                return false
            }
            activeTunPfd = pfd
            val fd = pfd.detachFd()
            activeTunPfd = null
            openVpnRunning = true
            fd
        }

        val response = NativeBridge.startTunnelWithFd(node.id, detachedFd)
        val err = extractNativeError(response)
        if (err != null) {
            openVpnRunning = false
            return false
        }
        return true
    }

    private fun establishTunInterface(settings: AppSettings): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("BlueGuardVPN")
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

        // Exclude user split-tunnel apps, optional direct Instagram bypass, and selected banking/payment/bonus apps (deduplicated).
        val excludedApps = linkedSetOf<String>()
        if (settings.splitTunneling) {
            excludedApps.addAll(settings.splitExcludedApps)
        }
        if (settings.instagramDirectBypass) {
            excludedApps.add(INSTAGRAM_PACKAGE_NAME)
        }
        excludedApps.addAll(PaymentApps.getSelectedBypassApps(this))
        applySplitTunneling(builder, excludedApps.toList())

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

    private suspend fun monitorActiveTunnel(node: ServerNode): MonitorOutcome {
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
            title = "BlueGuardVPN · ${node.countryName} (${node.protocol.wireName})",
            text = "Защищено · ↑ 0 Б/с  ↓ 0 Б/с"
        )

        var pausedForPaymentPkg: String? = null
        var lastStatsAt = SystemClock.elapsedRealtime()
        var lastDiagAt = lastStatsAt
        var stallStartedAt = 0L
        var healthySinceCleared = false
        var lastNotifText = "Защищено · ↑ 0 Б/с  ↓ 0 Б/с"
        consecutiveProbeFailures.set(0)
        degradationProbeRunning.set(false)
        failoverPending.set(false)
        lastDegradationProbeAt.set(0L)
        val powerManager = getSystemService(POWER_SERVICE) as? android.os.PowerManager

        // Real non-blocking end-to-end HTTP 204 health check via local SOCKS5 proxy
        // + self-healing auto-switch to direct encrypted AdGuard DoH if proxy stalls DNS.
        if (node.protocol != ProtocolKind.OpenVpn) {
            val usedDirectDns = PaymentApps.isDirectDnsFallbackEnabled(this) || autoDirectDnsForSession
            val expectedProc = singBoxProcess
            serviceScope.launch {
                val probe = runSocksHealthCheck()
                // Ignore probes interrupted by disconnect, payment auto-pause, or a restarted process
                if (pausedForPayment || userDisconnectRequested || singBoxProcess !== expectedProc || expectedProc?.isAlive != true) {
                    return@launch
                }
                VpnDiagnostics.log(this@BlueGuardVpnService, "PROBE", probe.summary)
                if (probe.ok) {
                    consecutiveProbeFailures.set(0)
                } else {
                    if (!usedDirectDns && !autoDirectDnsForSession) {
                        autoDirectDnsForSession = true
                        autoDnsFallbackPending.set(true)
                        VpnDiagnostics.log(
                            this@BlueGuardVpnService,
                            "AUTO_DNS",
                            "Proxy probe failed — retrying once with direct encrypted AdGuard DoH (94.140.14.14)"
                        )
                        updateNotification(
                            title = "BlueGuardVPN · ${node.countryName}",
                            text = "Переключение DNS на прямой защищённый DoH..."
                        )
                    } else {
                        consecutiveProbeFailures.incrementAndGet()
                        lastDegradationProbeAt.set(SystemClock.elapsedRealtime())
                        updateNotification(
                            title = "BlueGuardVPN · ${node.countryName} (слабый отклик)",
                            text = probe.summary.take(120)
                        )
                    }
                }
            }
        }

        while (serviceScope.isActive && !userDisconnectRequested) {
            val screenOn = powerManager?.isInteractive ?: true
            val autoPauseOn = PaymentApps.isAutoPauseEnabled(this)
            val selectedBypassApps = if (autoPauseOn) {
                PaymentApps.getSelectedBypassApps(this)
            } else {
                emptySet()
            }
            val pollDelayMs = when {
                !screenOn -> SCREEN_OFF_POLL_INTERVAL_MS
                autoPauseOn && selectedBypassApps.isNotEmpty() -> FG_POLL_INTERVAL_MS
                else -> IDLE_POLL_INTERVAL_MS
            }
            delay(pollDelayMs)

            // Skip UsageStats polling when screen is off or auto-pause has no selected apps
            val fgPkg = if (screenOn && autoPauseOn && selectedBypassApps.isNotEmpty()) {
                PaymentApps.getForegroundPackage(this)
            } else {
                null
            }
            if (fgPkg != null) {
                if (fgPkg != packageName && PaymentApps.isPaymentOrBonusApp(fgPkg, selectedBypassApps)) {
                    if (pausedForPaymentPkg != fgPkg) {
                        pausedForPaymentPkg = fgPkg
                        pausedForPayment = true
                        networkChangePending.set(false)
                        reconnectDebounceJob?.cancel()
                        val appName = PaymentApps.getAppLabel(this, fgPkg)
                        VpnDiagnostics.log(this, "PAUSE", "Auto-pause for $appName ($fgPkg)")
                        stopAllEngines()
                        VpnRuntimeState.setReconnecting(node, "Пауза: $appName")
                        updateNotification(
                            title = "BlueGuardVPN · Пауза ($appName)",
                            text = "VPN отключён на время работы выбранного приложения"
                        )
                    }
                    continue
                } else if (pausedForPaymentPkg != null) {
                    VpnDiagnostics.log(this, "RESUME", "Left $pausedForPaymentPkg -> $fgPkg")
                    pausedForPaymentPkg = null
                    pausedForPayment = false
                    updateNotification(
                        title = "BlueGuardVPN · ${node.countryName}",
                        text = "Возобновление VPN..."
                    )
                    return MonitorOutcome.RESUMED_FROM_PAYMENT
                }
            }
            if (pausedForPaymentPkg != null) {
                continue
            }

            if (autoDnsFallbackPending.compareAndSet(true, false)) {
                return MonitorOutcome.NETWORK_CHANGED
            }

            if (networkChangePending.compareAndSet(true, false)) {
                return MonitorOutcome.NETWORK_CHANGED
            }

            if (failoverPending.compareAndSet(true, false)) {
                return MonitorOutcome.DEGRADED_FAILOVER
            }

            val procAlive = if (node.protocol == ProtocolKind.OpenVpn) {
                openVpnRunning
            } else {
                singBoxProcess?.isAlive == true && tproxyRunning && TProxyService.TProxyIsRunning()
            }
            if (!procAlive) {
                return MonitorOutcome.PROCESS_DIED
            }

            val now = SystemClock.elapsedRealtime()
            val statsInterval = if (screenOn) STATS_POLL_INTERVAL_MS else SCREEN_OFF_POLL_INTERVAL_MS
            if (now - lastStatsAt < statsInterval) {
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
            val hasTraffic = txBps > 0L || rxBps > 0L
            if (screenOn && !pausedForPayment && !userDisconnectRequested && node.protocol != ProtocolKind.OpenVpn) {
                if (rxBps > 0L) {
                    stallStartedAt = 0L
                    consecutiveProbeFailures.set(0)
                    if (!healthySinceCleared && now - startedAt >= HEALTHY_RESET_MS) {
                        healthySinceCleared = true
                        failedServerIds.clear()
                    }
                } else {
                    if (txBps > 0L && stallStartedAt == 0L) {
                        stallStartedAt = now
                    }
                    val lastProbe = lastDegradationProbeAt.get()
                    val stalledLongEnough = stallStartedAt > 0L && now - stallStartedAt >= STALL_THRESHOLD_MS
                    val probeRetryDue = consecutiveProbeFailures.get() > 0 &&
                        lastProbe > 0L &&
                        now - lastProbe >= STALL_THRESHOLD_MS
                    if (
                        (stalledLongEnough || probeRetryDue) &&
                        now - lastProbe >= STALL_THRESHOLD_MS &&
                        degradationProbeRunning.compareAndSet(false, true)
                    ) {
                        lastDegradationProbeAt.set(now)
                        val expectedProc = singBoxProcess
                        serviceScope.launch {
                            try {
                                val probe = runSocksHealthCheck()
                                if (
                                    pausedForPayment ||
                                    userDisconnectRequested ||
                                    singBoxProcess !== expectedProc ||
                                    expectedProc?.isAlive != true
                                ) {
                                    return@launch
                                }
                                VpnDiagnostics.log(this@BlueGuardVpnService, "DEGRAD_PROBE", probe.summary)
                                if (probe.ok) {
                                    consecutiveProbeFailures.set(0)
                                } else {
                                    val failures = consecutiveProbeFailures.incrementAndGet()
                                    if (failures >= MAX_PROBE_FAILURES) {
                                        failoverPending.set(true)
                                    }
                                }
                            } finally {
                                degradationProbeRunning.set(false)
                            }
                        }
                    }
                }
            }
            val diagInterval = if (hasTraffic) DIAG_ACTIVE_INTERVAL_MS else DIAG_IDLE_INTERVAL_MS
            if (now - lastDiagAt >= diagInterval) {
                lastDiagAt = now
                VpnDiagnostics.log(
                    this,
                    "TRAFFIC",
                    "tx=${formatSpeed(txBps)} rx=${formatSpeed(rxBps)} totalTx=${txTotal / 1024}KB totalRx=${rxTotal / 1024}KB"
                )
            }

            val uptimeSecs = ((now - startedAt) / 1000L).coerceAtLeast(0L)
            VpnRuntimeState.setConnected(
                server = node,
                txBps = txBps,
                rxBps = rxBps,
                txTotalBytes = txTotal,
                rxTotalBytes = rxTotal,
                uptimeSecs = uptimeSecs
            )
            // Skip redundant NotificationManager IPC when screen is off or text didn't change
            if (screenOn) {
                val nextText = "Защищено · ↑ ${formatSpeed(txBps)}  ↓ ${formatSpeed(rxBps)}"
                if (nextText != lastNotifText) {
                    lastNotifText = nextText
                    updateNotification(
                        title = "BlueGuardVPN · ${node.countryName} (${node.protocol.wireName})",
                        text = nextText
                    )
                }
            }
        }
        return MonitorOutcome.STOPPED
    }

    private data class ProbeResult(val ok: Boolean, val summary: String)

    private fun runSocksHealthCheck(): ProbeResult {
        val started = SystemClock.elapsedRealtime()
        return try {
            val proxy = Proxy(
                Proxy.Type.SOCKS,
                InetSocketAddress(
                    SingBoxConfigBuilder.LOCAL_SOCKS_HOST,
                    SingBoxConfigBuilder.LOCAL_SOCKS_PORT
                )
            )
            val conn = (URL("https://www.google.com/generate_204").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 4000
                readTimeout = 4000
                instanceFollowRedirects = false
                useCaches = false
            }
            val code = conn.responseCode
            conn.disconnect()
            val ms = SystemClock.elapsedRealtime() - started
            if (code in 200..399) {
                ProbeResult(true, "HTTP $code · ${ms} ms")
            } else {
                ProbeResult(false, "HTTP $code · ${ms} ms (сервер не отвечает корректно)")
            }
        } catch (t: Throwable) {
            val ms = SystemClock.elapsedRealtime() - started
            ProbeResult(false, "Нет ответа через сервер (${ms} ms): ${t.javaClass.simpleName}: ${t.message ?: ""}".trim())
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
            if (!proc.isAlive || singBoxProcess !== proc) {
                return false
            }
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(host, port), 250)
                    return proc.isAlive && singBoxProcess === proc
                }
            } catch (_: Throwable) {
                delay(150L)
            }
        }
        return false
    }

    private suspend fun stopAllEngines() = engineMutex.withLock {
        stopAllEnginesSync()
    }

    private fun stopAllEnginesSync() {
        synchronized(engineLock) {
            processGeneration.incrementAndGet()
            // CRITICAL: stop hev-socks5-tunnel BEFORE closing the TUN file descriptor
            // so native lwIP stops polling the fd cleanly (matches hev-jni.c contract).
            if (tproxyRunning) {
                try {
                    TProxyService.TProxyStopService()
                } catch (_: Throwable) {
                }
                tproxyRunning = false
            }
            val proc = singBoxProcess
            if (proc != null) {
                try {
                    destroyProcessSafely(proc)
                } finally {
                    singBoxProcess = null
                }
            }
            if (openVpnRunning) {
                try {
                    NativeBridge.stopTunnel()
                } catch (_: Throwable) {
                }
                openVpnRunning = false
            }
            closeActivePfd()
        }
    }

    private fun destroyProcessSafely(proc: Process) {
        val wasInterrupted = Thread.interrupted()
        try {
            proc.destroy()
            val exited = try {
                proc.waitFor(PROCESS_STOP_WAIT_MS, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                false
            }
            if (!exited && proc.isAlive) {
                proc.destroyForcibly()
            }
        } catch (_: Throwable) {
            try {
                proc.destroyForcibly()
            } catch (_: Throwable) {
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun isDeterministicSingBoxError(reason: String): Boolean {
        val lower = reason.lowercase()
        return DETERMINISTIC_SINGBOX_ERROR_MARKERS.any { lower.contains(it) }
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

    private fun pickFailoverServer(currentId: String, currentProtocol: ProtocolKind): ServerNode? {
        return try {
            val raw = NativeBridge.listServersJson("", "")
            if (raw.isBlank() || extractNativeError(raw) != null) return null
            val list = BlueGuardJson.decodeFromString<List<ServerNode>>(raw)
            list
                .filter { it.id != currentId && it.id !in failedServerIds && it.protocol != ProtocolKind.OpenVpn }
                .sortedWith(
                    compareByDescending<ServerNode> { it.protocol == currentProtocol }
                        .thenByDescending { it.mediaReady }
                        .thenByDescending { it.isFavorite }
                        .thenBy { it.pingMs ?: Int.MAX_VALUE }
                )
                .firstOrNull()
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

    private fun persistActiveServerId(serverId: String?) {
        try {
            val editor = statePrefs.edit()
            if (serverId.isNullOrBlank()) {
                editor.remove(KEY_ACTIVE_SERVER_ID)
            } else {
                editor.putString(KEY_ACTIVE_SERVER_ID, serverId)
            }
            editor.apply()
        } catch (_: Throwable) {
        }
    }

    private fun loadPersistedActiveServerId(): String? {
        return try {
            statePrefs.getString(KEY_ACTIVE_SERVER_ID, null)?.takeIf { it.isNotBlank() }
        } catch (_: Throwable) {
            null
        }
    }

    private fun physicalNetworkScore(caps: NetworkCapabilities?): Int {
        if (caps == null) return -1
        if (
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        ) {
            return -1
        }
        val validatedBonus = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
        val transportScore = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 30
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
            else -> 1
        }
        return validatedBonus + transportScore
    }

    private fun pickBestPhysicalNetwork(
        cm: ConnectivityManager,
        candidates: Set<Network>? = null,
        preferred: Network? = currentUnderlyingNetwork
    ): Network? {
        return try {
            val pool = if (!candidates.isNullOrEmpty()) {
                candidates.toList()
            } else {
                @Suppress("DEPRECATION")
                cm.allNetworks.toList()
            }
            var bestNet: Network? = null
            var bestScore = -1
            for (net in pool) {
                val score = physicalNetworkScore(cm.getNetworkCapabilities(net))
                if (score < 0) continue
                if (score > bestScore || (score == bestScore && net == preferred)) {
                    bestScore = score
                    bestNet = net
                }
            }
            bestNet
        } catch (_: Throwable) {
            null
        }
    }

    private fun resolveBootstrapDnsIp(): String {
        val candidates = linkedSetOf<String>()
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val candidateNet = currentUnderlyingNetwork?.takeIf { net ->
                physicalNetworkScore(cm?.getNetworkCapabilities(net)) >= 0
            } ?: cm?.let { pickBestPhysicalNetwork(it, availablePhysicalNetworks) }
            val props = candidateNet?.let { cm?.getLinkProperties(it) }
            if (props != null) {
                // Prefer global IPv4 DNS from active physical network first
                props.dnsServers
                    .filterIsInstance<Inet4Address>()
                    .filter { addr ->
                        !addr.isLoopbackAddress &&
                            !addr.isAnyLocalAddress &&
                            !addr.isLinkLocalAddress &&
                            !addr.isSiteLocalAddress &&
                            addr.hostAddress?.startsWith("10.8.0.") != true
                    }
                    .mapNotNull { it.hostAddress }
                    .forEach { candidates.add(it) }
                // Include private router DNS as fallback candidate (for captive/office Wi-Fi)
                props.dnsServers
                    .filterIsInstance<Inet4Address>()
                    .filter { addr ->
                        addr.isSiteLocalAddress && addr.hostAddress?.startsWith("10.8.0.") != true
                    }
                    .mapNotNull { it.hostAddress }
                    .forEach { candidates.add(it) }
            }
        } catch (_: Throwable) {
        }
        candidates.add(SingBoxConfigBuilder.DEFAULT_BOOTSTRAP_DNS_IP)
        candidates.add(DNS_CLOUDFLARE_IP)
        candidates.add("8.8.8.8")

        for (ip in candidates) {
            if (probeUdpDns(ip)) {
                return ip
            }
        }
        return SingBoxConfigBuilder.DEFAULT_BOOTSTRAP_DNS_IP
    }

    /**
     * Sends a minimal RFC 1035 A-record query for www.google.com to verify the bootstrap DNS
     * resolver actually responds (prevents picking a dead/blocked DNS IP).
     */
    private fun probeUdpDns(dnsIp: String): Boolean {
        return try {
            val query = byteArrayOf(
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x03, 'w'.code.toByte(), 'w'.code.toByte(), 'w'.code.toByte(),
                0x06, 'g'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte(), 'g'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
                0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
                0x00, 0x00, 0x01, 0x00, 0x01
            )
            DatagramSocket().use { sock ->
                sock.soTimeout = 350
                val dest = InetAddress.getByName(dnsIp)
                sock.send(DatagramPacket(query, query.size, dest, 53))
                val resp = ByteArray(256)
                val pkt = DatagramPacket(resp, resp.size)
                sock.receive(pkt)
                pkt.length >= 12 && resp[0] == 0x12.toByte() && resp[1] == 0x34.toByte()
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun evaluateUnderlyingNetworkChange(cm: ConnectivityManager, lostTriggered: Boolean) {
        if (activeServerId == null || !ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) return
        val previous = currentUnderlyingNetwork
        val wasLost = networkWasLost
        val best = pickBestPhysicalNetwork(cm, availablePhysicalNetworks, previous)

        if (best == null) {
            if (wasLost) return
            reconnectDebounceJob?.cancel()
            reconnectDebounceJob = serviceScope.launch {
                delay(NETWORK_LOST_DEBOUNCE_MS)
                if (activeServerId == null || !ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) return@launch
                val node = activeNode ?: return@launch
                val recheck = pickBestPhysicalNetwork(cm, availablePhysicalNetworks, currentUnderlyingNetwork)
                if (recheck != null) {
                    if (recheck != currentUnderlyingNetwork || networkWasLost) {
                        networkWasLost = false
                        currentUnderlyingNetwork = recheck
                        networkChangePending.set(true)
                        updateNotification(
                            title = "BlueGuardVPN · ${node.countryName}",
                            text = "Смена сети — переподключение..."
                        )
                    }
                } else {
                    currentUnderlyingNetwork = null
                    networkWasLost = true
                    VpnRuntimeState.setReconnecting(node, "Ожидание сети...")
                    updateNotification(
                        title = "BlueGuardVPN · ${node.countryName}",
                        text = "Ожидание сети..."
                    )
                }
            }
            return
        }

        if (previous == null && !wasLost) {
            currentUnderlyingNetwork = best
            return
        }

        if (best == previous && !wasLost) {
            // Standby network appeared/vanished or previous network flickered back before debounce expired.
            reconnectDebounceJob?.cancel()
            return
        }

        reconnectDebounceJob?.cancel()
        val debounceMs = if (lostTriggered) NETWORK_LOST_DEBOUNCE_MS else NETWORK_DEBOUNCE_MS
        reconnectDebounceJob = serviceScope.launch {
            delay(debounceMs)
            if (activeServerId == null || !ReconnectPolicy.shouldAutoReconnect(pausedForPayment, userDisconnectRequested)) return@launch
            val node = activeNode ?: return@launch
            val settled = pickBestPhysicalNetwork(cm, availablePhysicalNetworks, currentUnderlyingNetwork)
                ?: return@launch
            val currentlyLost = networkWasLost
            if (settled == currentUnderlyingNetwork && !currentlyLost) return@launch
            networkWasLost = false
            currentUnderlyingNetwork = settled
            networkChangePending.set(true)
            updateNotification(
                title = "BlueGuardVPN · ${node.countryName}",
                text = if (currentlyLost) {
                    "Сеть восстановлена — переподключение..."
                } else {
                    "Смена сети — переподключение..."
                }
            )
        }
    }

    private fun registerNetworkCallback() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        availablePhysicalNetworks.clear()
        @Suppress("DEPRECATION")
        cm.allNetworks.forEach { net ->
            if (physicalNetworkScore(cm.getNetworkCapabilities(net)) >= 0) {
                availablePhysicalNetworks.add(net)
            }
        }
        currentUnderlyingNetwork = pickBestPhysicalNetwork(cm, availablePhysicalNetworks, null)
        networkWasLost = false
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (physicalNetworkScore(cm.getNetworkCapabilities(network)) >= 0) {
                    availablePhysicalNetworks.add(network)
                    evaluateUnderlyingNetworkChange(cm, lostTriggered = false)
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (physicalNetworkScore(networkCapabilities) >= 0) {
                    availablePhysicalNetworks.add(network)
                } else {
                    availablePhysicalNetworks.remove(network)
                }
                evaluateUnderlyingNetworkChange(cm, lostTriggered = false)
            }

            override fun onLost(network: Network) {
                availablePhysicalNetworks.remove(network)
                evaluateUnderlyingNetworkChange(cm, lostTriggered = true)
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun unregisterNetworkCallback() {
        reconnectDebounceJob?.cancel()
        reconnectDebounceJob = null
        availablePhysicalNetworks.clear()
        currentUnderlyingNetwork = null
        networkWasLost = false
        networkChangePending.set(false)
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
        const val ACTION_RELOAD_SPLIT = "org.blueguard.vpn.action.RELOAD_SPLIT"
        const val EXTRA_SERVER_ID = "server_id"

        private const val PREFS_NAME = "blueguard_vpn_state"
        private const val KEY_ACTIVE_SERVER_ID = "active_server_id"
        private const val CHANNEL_ID = "blueguard_vpn_status"
        private const val NOTIFICATION_ID = 1001
        private const val REQ_OPEN_APP = 10
        private const val REQ_DISCONNECT = 11
        private const val TUN_MTU = 1280
        private const val INSTAGRAM_PACKAGE_NAME = "com.instagram.android"
        private const val TUN_IPV4_ADDR = "10.8.0.2"
        private const val TUN_IPV4_PREFIX = 24
        private const val TUN_IPV6_ULA_ADDR = "fd00:4247::2"
        private const val DNS_CLOUDFLARE_IP = "1.1.1.1"
        private const val DNS_QUAD9_IP = "9.9.9.9"
        private const val NOTIFICATION_BLUE = 0xFF0F52BA.toInt()
        private const val STATS_POLL_INTERVAL_MS = 2000L
        private const val FG_POLL_INTERVAL_MS = 1000L
        private const val IDLE_POLL_INTERVAL_MS = 3000L
        private const val SCREEN_OFF_POLL_INTERVAL_MS = 5000L
        private const val DIAG_ACTIVE_INTERVAL_MS = 10_000L
        private const val DIAG_IDLE_INTERVAL_MS = 60_000L
        private const val PROCESS_STOP_WAIT_MS = 150L
        private const val STALL_THRESHOLD_MS = 5_000L
        private const val HEALTHY_RESET_MS = 30_000L
        private const val MAX_PROBE_FAILURES = 2
        private const val NETWORK_DEBOUNCE_MS = 1200L
        private const val NETWORK_LOST_DEBOUNCE_MS = 1500L
        private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
        private val FATAL_LOG_REGEX = Regex("(^|\\s)FATAL([\\[:\\s]|$)")
        private val DETERMINISTIC_SINGBOX_ERROR_MARKERS = listOf(
            "decode config",
            "unknown field",
            "unknown type",
            "unsupported",
            "initialize outbound",
            "parse config",
            "invalid uuid",
            "invalid method",
            "invalid key",
            "invalid address",
            "invalid port",
            "invalid reality",
            "no such file"
        )
    }
}
