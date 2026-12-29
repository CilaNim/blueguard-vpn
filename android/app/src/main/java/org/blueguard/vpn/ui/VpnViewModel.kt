package org.blueguard.vpn.ui

import android.content.Context
import android.content.Intent
import android.os.Debug
import androidx.annotation.Keep
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import org.blueguard.vpn.BuildConfig
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.AppUpdater
import org.blueguard.vpn.core.BlueGuardJson
import org.blueguard.vpn.core.DnsProtocol
import org.blueguard.vpn.core.InstallOutcome
import org.blueguard.vpn.core.NativeBridge
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.core.TunnelSnapshot
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.core.UpdateCheckResult
import org.blueguard.vpn.core.UpdateDownloadResult
import org.blueguard.vpn.core.UpdateProgressCallback
import org.blueguard.vpn.core.UpdateState
import org.blueguard.vpn.core.VersionManifest
import org.blueguard.vpn.core.extractNativeError
import org.blueguard.vpn.vpn.BlueGuardVpnService
import org.blueguard.vpn.vpn.VpnDiagnostics
import org.blueguard.vpn.vpn.VpnRuntimeState
import java.io.File

data class UpdateUiState(
    val isChecking: Boolean = false,
    val isDownloading: Boolean = false,
    val downloadProgress: Int = 0,
    val availableManifest: VersionManifest? = null,
    val downloadedApkPath: String? = null,
    val lastCheckUnix: Long = 0L,
    val upToDateMessage: String? = null,
    val errorMessage: String? = null,
    val bannerDismissed: Boolean = false,
    val awaitingInstallPermission: Boolean = false
)

data class VpnUiState(
    val engineReady: Boolean = false,
    val snapshot: TunnelSnapshot = TunnelSnapshot(),
    val servers: List<ServerNode> = emptyList(),
    val allServersSnapshot: List<ServerNode> = emptyList(),
    val selectedServerId: String? = null,
    val searchQuery: String = "",
    val protocolFilter: ProtocolKind? = null,
    val settings: AppSettings = AppSettings(),
    val ramMb: Float = 0f,
    val isRefreshing: Boolean = false,
    val isImporting: Boolean = false,
    val isBusyAction: Boolean = false,
    val exportedLogs: String? = null,
    val infoMessage: String? = null,
    val errorMessage: String? = null,
    val updateState: UpdateUiState = UpdateUiState()
) {
    val selectedServer: ServerNode?
        get() = servers.firstOrNull { it.id == selectedServerId }
            ?: allServersSnapshot.firstOrNull { it.id == selectedServerId }
            ?: snapshot.activeServer
            ?: servers.firstOrNull()
}

class VpnViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(VpnUiState())
    val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()

    private var isUiForeground: Boolean = false
    private var statsJob: Job? = null

    init {
        observeVpnRuntime()
    }

    fun setUiForeground(active: Boolean) {
        if (isUiForeground == active) return
        isUiForeground = active
        if (active) {
            startStatsLoop()
        } else {
            statsJob?.cancel()
            statsJob = null
        }
    }

    private fun observeVpnRuntime() {
        viewModelScope.launch {
            VpnRuntimeState.state.collect { live ->
                _uiState.update { current ->
                    val merged = current.snapshot.copy(
                        status = live.status,
                        activeServer = live.activeServer ?: current.snapshot.activeServer,
                        txBps = live.txBps,
                        rxBps = live.rxBps,
                        txTotalBytes = live.txTotalBytes,
                        rxTotalBytes = live.rxTotalBytes,
                        uptimeSecs = live.uptimeSecs
                    )
                    val nextError = when (live.status) {
                        is TunnelStatus.Error,
                        TunnelStatus.Reconnecting -> live.errorMessage
                        TunnelStatus.Connected -> if (
                            current.snapshot.status is TunnelStatus.Error ||
                            current.snapshot.status is TunnelStatus.Reconnecting ||
                            current.snapshot.status is TunnelStatus.Connecting
                        ) {
                            null
                        } else {
                            current.errorMessage
                        }
                        else -> current.errorMessage
                    }
                    if (merged == current.snapshot && nextError == current.errorMessage) {
                        current
                    } else {
                        current.copy(
                            snapshot = merged,
                            errorMessage = nextError
                        )
                    }
                }
            }
        }
    }

    fun initialize(dbPath: String) {
        if (_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val ok = withContext(Dispatchers.IO) {
                    NativeBridge.initEngine(dbPath)
                }
                if (!ok) {
                    _uiState.update {
                        it.copy(
                            engineReady = false,
                            errorMessage = "Не удалось инициализировать локальную базу VPN."
                        )
                    }
                    return@launch
                }
                _uiState.update { it.copy(engineReady = true, errorMessage = null) }
                loadInitialData()
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        engineReady = false,
                        errorMessage = "Ошибка загрузки ядра: ${t.message ?: t.javaClass.simpleName}"
                    )
                }
            }
        }
    }

    private fun loadInitialData() {
        viewModelScope.launch {
            try {
                val loadedSettings = withContext(Dispatchers.IO) {
                    val raw = NativeBridge.getSettingsJson()
                    if (raw.isBlank() || extractNativeError(raw) != null) {
                        AppSettings()
                    } else {
                        BlueGuardJson.decodeFromString<AppSettings>(raw)
                    }
                }
                val loadedServers = withContext(Dispatchers.IO) {
                    queryServersInternal("", null)
                }
                val initialSnapshot = withContext(Dispatchers.IO) {
                    fetchSnapshotInternal()
                }
                val persistedUpdateState = withContext(Dispatchers.IO) {
                    try {
                        NativeBridge.recordInstalledVersion(
                            BuildConfig.VERSION_CODE,
                            BuildConfig.VERSION_NAME
                        )
                    } catch (_: Throwable) {
                        // Best-effort version tracking.
                    }
                    fetchUpdateStateInternal()
                }
                _uiState.update { current ->
                    val fallbackId = loadedServers.firstOrNull()?.id
                    val filtered = filterServersInMemory(
                        loadedServers,
                        current.searchQuery,
                        current.protocolFilter
                    )
                    current.copy(
                        settings = loadedSettings,
                        allServersSnapshot = loadedServers,
                        servers = filtered,
                        selectedServerId = current.selectedServerId ?: fallbackId,
                        snapshot = initialSnapshot ?: current.snapshot,
                        updateState = current.updateState.copy(
                            lastCheckUnix = persistedUpdateState?.lastCheckUnix
                                ?: current.updateState.lastCheckUnix
                        )
                    )
                }
                val nowUnix = System.currentTimeMillis() / 1000L
                val lastCheck = persistedUpdateState?.lastCheckUnix ?: 0L
                if (!isVpnActiveNow() && (lastCheck <= 0L || (nowUnix - lastCheck) > AppUpdater.AUTO_CHECK_INTERVAL_SECS)) {
                    checkForUpdates(manual = false)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Не удалось загрузить данные: ${t.message ?: "ошибка"}")
                }
            }
        }
    }

    private fun isVpnActiveNow(): Boolean {
        val status = VpnRuntimeState.state.value.status
        return status is TunnelStatus.Connected ||
            status is TunnelStatus.Connecting ||
            status is TunnelStatus.Reconnecting
    }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = viewModelScope.launch {
            var tick = 0
            while (isActive && isUiForeground) {
                // Sample expensive kernel Debug.getMemoryInfo() every 5th tick (~5s active / ~15s idle)
                val measuredRam = if (tick % 5 == 0) {
                    withContext(Dispatchers.Default) { readProcessRamMb() }
                } else {
                    0f
                }
                tick++
                val snap = if (_uiState.value.engineReady) {
                    try {
                        withContext(Dispatchers.IO) { fetchSnapshotInternal() }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        null
                    }
                } else {
                    null
                }
                _uiState.update { current ->
                    val live = VpnRuntimeState.state.value
                    val liveActive = live.status is TunnelStatus.Connected ||
                        live.status is TunnelStatus.Connecting ||
                        live.status is TunnelStatus.Reconnecting ||
                        live.status is TunnelStatus.Error
                    val baseSnap = snap ?: current.snapshot
                    val effectiveSnap = if (liveActive) {
                        baseSnap.copy(
                            status = live.status,
                            activeServer = live.activeServer ?: baseSnap.activeServer,
                            txBps = live.txBps,
                            rxBps = live.rxBps,
                            txTotalBytes = live.txTotalBytes,
                            rxTotalBytes = live.rxTotalBytes,
                            uptimeSecs = live.uptimeSecs
                        )
                    } else {
                        baseSnap
                    }
                    val nextRam = if (measuredRam > 0f) measuredRam else current.ramMb
                    if (effectiveSnap == current.snapshot && nextRam == current.ramMb) {
                        current
                    } else {
                        current.copy(
                            ramMb = nextRam,
                            snapshot = effectiveSnap
                        )
                    }
                }
                delay(if (isVpnActiveNow()) STATS_ACTIVE_INTERVAL_MS else STATS_IDLE_INTERVAL_MS)
            }
        }
    }

    private fun readProcessRamMb(): Float {
        return try {
            val memInfo = Debug.MemoryInfo()
            Debug.getMemoryInfo(memInfo)
            val pssMb = memInfo.totalPss / 1024f
            if (pssMb > 0f) {
                pssMb
            } else {
                readRuntimeFallbackMb()
            }
        } catch (_: Throwable) {
            readRuntimeFallbackMb()
        }
    }

    private fun readRuntimeFallbackMb(): Float {
        val rt = Runtime.getRuntime()
        val usedBytes = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)
        return usedBytes / (1024f * 1024f)
    }

    private fun fetchSnapshotInternal(): TunnelSnapshot? {
        val raw = NativeBridge.getSnapshotJson()
        if (raw.isBlank() || extractNativeError(raw) != null) return null
        return try {
            BlueGuardJson.decodeFromString<TunnelSnapshot>(raw)
        } catch (_: Throwable) {
            null
        }
    }

    private fun queryServersInternal(query: String, protocol: ProtocolKind?): List<ServerNode> {
        val protoArg = protocol?.wireName.orEmpty()
        val raw = NativeBridge.listServersJson(query.trim(), protoArg)
        val err = extractNativeError(raw)
        if (err != null) throw IllegalStateException(err)
        if (raw.isBlank()) return emptyList()
        return BlueGuardJson.decodeFromString<List<ServerNode>>(raw)
    }

    private fun filterServersInMemory(
        source: List<ServerNode>,
        query: String,
        protocol: ProtocolKind?
    ): List<ServerNode> {
        val q = query.trim().lowercase()
        return source
            .filter { node ->
                val protoOk = protocol == null || node.protocol == protocol
                if (!protoOk) return@filter false
                if (q.isEmpty()) return@filter true
                node.name.lowercase().contains(q) ||
                    node.countryName.lowercase().contains(q) ||
                    node.countryCode.lowercase().contains(q) ||
                    node.city.lowercase().contains(q) ||
                    node.host.lowercase().contains(q)
            }
            .sortedWith(
                compareByDescending<ServerNode> { it.isFavorite }
                    .thenByDescending { it.mediaReady }
                    .thenBy { it.pingMs ?: Int.MAX_VALUE }
                    .thenBy { it.countryName }
            )
    }

    fun selectServer(server: ServerNode) {
        _uiState.update { current ->
            val isLive = current.snapshot.status is TunnelStatus.Connected ||
                current.snapshot.status is TunnelStatus.Connecting ||
                current.snapshot.status is TunnelStatus.Reconnecting
            current.copy(
                selectedServerId = server.id,
                errorMessage = null,
                snapshot = if (isLive) {
                    current.snapshot
                } else {
                    current.snapshot.copy(activeServer = server)
                }
            )
        }
    }

    fun onSearchQueryChange(query: String) {
        _uiState.update { current ->
            current.copy(
                searchQuery = query,
                servers = filterServersInMemory(
                    current.allServersSnapshot,
                    query,
                    current.protocolFilter
                ),
                errorMessage = null
            )
        }
    }

    fun onProtocolFilterChange(protocol: ProtocolKind?) {
        _uiState.update { current ->
            current.copy(
                protocolFilter = protocol,
                servers = filterServersInMemory(
                    current.allServersSnapshot,
                    current.searchQuery,
                    protocol
                ),
                errorMessage = null
            )
        }
    }

    fun refreshServers() {
        if (!_uiState.value.engineReady || _uiState.value.isRefreshing) return
        _uiState.update { it.copy(isRefreshing = true, errorMessage = null, infoMessage = null) }
        viewModelScope.launch {
            try {
                val resultJson = withContext(Dispatchers.IO) {
                    NativeBridge.refreshServersJson()
                }
                val err = extractNativeError(resultJson)
                if (err != null) {
                    _uiState.update {
                        it.copy(isRefreshing = false, errorMessage = "Обновление не удалось: $err")
                    }
                    return@launch
                }
                val allList = withContext(Dispatchers.IO) {
                    queryServersInternal("", null)
                }
                _uiState.update { current ->
                    val filtered = filterServersInMemory(
                        allList,
                        current.searchQuery,
                        current.protocolFilter
                    )
                    current.copy(
                        isRefreshing = false,
                        allServersSnapshot = allList,
                        servers = filtered,
                        selectedServerId = current.selectedServerId ?: allList.firstOrNull()?.id,
                        infoMessage = "Серверы обновлены: ${allList.size}"
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isRefreshing = false,
                        errorMessage = "Не удалось обновить список: ${t.message ?: "ошибка сети"}"
                    )
                }
            }
        }
    }

    fun importConfig(rawConfig: String, onSuccess: () -> Unit) {
        val trimmed = rawConfig.trim()
        if (trimmed.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Вставьте содержимое конфига перед импортом.") }
            return
        }
        if (!_uiState.value.engineReady || _uiState.value.isImporting) return
        _uiState.update { it.copy(isImporting = true, errorMessage = null, infoMessage = null) }
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    NativeBridge.importConfigJson(trimmed)
                }
                val err = extractNativeError(res)
                if (err != null) {
                    _uiState.update {
                        it.copy(isImporting = false, errorMessage = "Ошибка импорта: $err")
                    }
                    return@launch
                }
                val imported = try {
                    BlueGuardJson.decodeFromString<List<ServerNode>>(res)
                } catch (_: Throwable) {
                    emptyList()
                }
                val allList = withContext(Dispatchers.IO) {
                    queryServersInternal("", null)
                }
                _uiState.update { current ->
                    val filtered = filterServersInMemory(
                        allList,
                        current.searchQuery,
                        current.protocolFilter
                    )
                    current.copy(
                        isImporting = false,
                        allServersSnapshot = allList,
                        servers = filtered,
                        selectedServerId = imported.firstOrNull()?.id ?: current.selectedServerId,
                        infoMessage = if (imported.isNotEmpty()) {
                            "Импортировано узлов: ${imported.size}"
                        } else {
                            "Конфигурация добавлена"
                        }
                    )
                }
                onSuccess()
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isImporting = false,
                        errorMessage = "Сбой импорта: ${t.message ?: "неверный формат"}"
                    )
                }
            }
        }
    }

    fun toggleFavorite(serverId: String) {
        // Optimistic instant flip in memory (0 ms UI feedback)
        _uiState.update { current ->
            val updatedAll = current.allServersSnapshot.map { node ->
                if (node.id == serverId) node.copy(isFavorite = !node.isFavorite) else node
            }
            current.copy(
                allServersSnapshot = updatedAll,
                servers = filterServersInMemory(
                    updatedAll,
                    current.searchQuery,
                    current.protocolFilter
                )
            )
        }
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    NativeBridge.toggleFavorite(serverId)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                // Revert on persistence error
                _uiState.update { current ->
                    val revertedAll = current.allServersSnapshot.map { node ->
                        if (node.id == serverId) node.copy(isFavorite = !node.isFavorite) else node
                    }
                    current.copy(
                        allServersSnapshot = revertedAll,
                        servers = filterServersInMemory(
                            revertedAll,
                            current.searchQuery,
                            current.protocolFilter
                        ),
                        errorMessage = "Не удалось обновить избранное: ${t.message ?: "сбой"}"
                    )
                }
            }
        }
    }

    fun markConnecting() {
        _uiState.update { current ->
            current.copy(
                errorMessage = null,
                snapshot = current.snapshot.copy(status = TunnelStatus.Connecting)
            )
        }
    }

    fun notifyDisconnectRequested() {
        _uiState.update { current ->
            current.copy(
                isBusyAction = true,
                errorMessage = null
            )
        }
        viewModelScope.launch {
            delay(400L)
            val snap = if (_uiState.value.engineReady) {
                try {
                    withContext(Dispatchers.IO) { fetchSnapshotInternal() }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                    null
                }
            } else {
                null
            }
            _uiState.update { current ->
                current.copy(
                    isBusyAction = false,
                    snapshot = snap ?: current.snapshot.copy(status = TunnelStatus.Disconnected)
                )
            }
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val next = transform(_uiState.value.settings)
        _uiState.update { it.copy(settings = next, errorMessage = null) }
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val json = BlueGuardJson.encodeToString(next)
                val saved = withContext(Dispatchers.IO) {
                    NativeBridge.saveSettingsJson(json)
                }
                if (!saved) {
                    _uiState.update {
                        it.copy(errorMessage = "Не удалось сохранить настройки.")
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Ошибка сохранения настроек: ${t.message ?: "сбой"}")
                }
            }
        }
    }

    fun updateDns(protocol: DnsProtocol, primary: String, secondary: String) {
        val p = primary.trim()
        val s = secondary.trim()
        if (p.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Укажите основной DNS-адрес.") }
            return
        }
        updateSettings {
            it.copy(
                dnsProtocol = protocol,
                dnsPrimary = p,
                dnsSecondary = s.ifEmpty { p }
            )
        }
        _uiState.update { it.copy(infoMessage = "DNS-настройки сохранены") }
    }

    fun updateSplitTunnelRules(appsRaw: String, domainsRaw: String) {
        val apps = parseCommaOrLines(appsRaw)
        val domains = parseCommaOrLines(domainsRaw)
        updateSettings {
            it.copy(
                splitExcludedApps = apps,
                splitExcludedDomains = domains
            )
        }
        _uiState.update { it.copy(infoMessage = "Список исключений обновлён") }
    }

    fun setInstagramOptimization(enabled: Boolean, context: Context? = null) {
        updateSettingsAndReload(context) { it.copy(instagramOptimization = enabled) }
    }

    fun setInstagramDirectBypass(enabled: Boolean, context: Context? = null) {
        updateSettingsAndReload(context) { it.copy(instagramDirectBypass = enabled) }
    }

    private fun updateSettingsAndReload(
        context: Context?,
        transform: (AppSettings) -> AppSettings
    ) {
        val appContext = context?.applicationContext
        val next = transform(_uiState.value.settings)
        _uiState.update { it.copy(settings = next, errorMessage = null) }
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val json = BlueGuardJson.encodeToString(next)
                val saved = withContext(Dispatchers.IO) {
                    NativeBridge.saveSettingsJson(json)
                }
                if (saved) {
                    if (appContext != null) {
                        reloadActiveSplitTunnel(appContext)
                    }
                } else {
                    _uiState.update {
                        it.copy(errorMessage = "Не удалось сохранить настройки.")
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Ошибка сохранения настроек: ${t.message ?: "сбой"}")
                }
            }
        }
    }

    fun reloadActiveSplitTunnel(context: Context) {
        val status = VpnRuntimeState.state.value.status
        val isActive = status is TunnelStatus.Connected ||
            status is TunnelStatus.Connecting ||
            status is TunnelStatus.Reconnecting
        if (!isActive) return
        val appContext = context.applicationContext
        val intent = Intent(appContext, BlueGuardVpnService::class.java).apply {
            action = BlueGuardVpnService.ACTION_RELOAD_SPLIT
        }
        try {
            appContext.startService(intent)
        } catch (_: Throwable) {
        }
    }

    fun exportLogs(context: android.content.Context? = null) {
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val rustLogs = withContext(Dispatchers.IO) {
                    NativeBridge.exportLogs()
                }
                val diagLogs = withContext(Dispatchers.IO) {
                    VpnDiagnostics.dump(context)
                }
                val err = extractNativeError(rustLogs)
                if (err != null && diagLogs.isBlank()) {
                    _uiState.update { it.copy(errorMessage = "Экспорт логов: $err") }
                } else {
                    val combined = buildString {
                        if (diagLogs.isNotBlank()) {
                            appendLine("=== Диагностика VPN / sing-box ===")
                            appendLine(diagLogs)
                        }
                        if (err == null && rustLogs.isNotBlank()) {
                            if (isNotEmpty()) appendLine()
                            appendLine("=== Локальный журнал ядра ===")
                            appendLine(rustLogs)
                        }
                    }.trim()
                    _uiState.update {
                        it.copy(
                            exportedLogs = combined.ifBlank { "Локальный журнал пуст." },
                            errorMessage = null
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Не удалось экспортировать логи: ${t.message ?: "сбой"}")
                }
            }
        }
    }

    fun dismissExportedLogs() {
        _uiState.update { it.copy(exportedLogs = null) }
    }

    fun clearLogs(context: android.content.Context? = null) {
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val cleared = withContext(Dispatchers.IO) {
                    VpnDiagnostics.clear(context)
                    NativeBridge.clearLogs()
                }
                _uiState.update {
                    if (cleared) {
                        it.copy(infoMessage = "Локальные логи очищены", errorMessage = null)
                    } else {
                        it.copy(errorMessage = "Не удалось очистить логи.")
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Ошибка очистки логов: ${t.message ?: "сбой"}")
                }
            }
        }
    }

    fun setError(message: String) {
        _uiState.update { it.copy(errorMessage = message) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun clearInfo() {
        _uiState.update { it.copy(infoMessage = null) }
    }

    fun cleanStaleUpdates(context: Context) {
        val appContext = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            AppUpdater.cleanStaleFiles(appContext)
        }
    }

    private fun fetchUpdateStateInternal(): UpdateState? {
        return try {
            val raw = NativeBridge.getUpdateStateJson().trim()
            if (raw.isEmpty() || raw == "null" || extractNativeError(raw) != null) {
                null
            } else {
                BlueGuardJson.decodeFromString<UpdateState>(raw)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun checkForUpdates(manual: Boolean) {
        if (!manual && isVpnActiveNow()) {
            return
        }
        val currentState = _uiState.value
        if (!currentState.engineReady ||
            currentState.updateState.isChecking ||
            currentState.updateState.isDownloading
        ) {
            return
        }

        _uiState.update { current ->
            current.copy(
                updateState = current.updateState.copy(
                    isChecking = true,
                    errorMessage = null,
                    upToDateMessage = if (manual) null else current.updateState.upToDateMessage
                )
            )
        }

        viewModelScope.launch {
            try {
                val (result, persisted) = withContext(Dispatchers.IO) {
                    val raw = NativeBridge.checkForUpdateJson(
                        BuildConfig.VERSION_CODE,
                        BuildConfig.VERSION_NAME,
                        BuildConfig.VERSION_JSON_URL
                    )
                    val parsed = if (raw.isBlank()) {
                        UpdateCheckResult(error = "Пустой ответ при проверке обновлений.")
                    } else {
                        try {
                            BlueGuardJson.decodeFromString<UpdateCheckResult>(raw)
                        } catch (_: Throwable) {
                            UpdateCheckResult(
                                error = extractNativeError(raw)
                                    ?: "Не удалось разобрать ответ сервера обновлений."
                            )
                        }
                    }
                    parsed to fetchUpdateStateInternal()
                }

                val updatedLastCheck = persisted?.lastCheckUnix?.takeIf { it > 0L }
                    ?: (System.currentTimeMillis() / 1000L)

                _uiState.update { current ->
                    val prev = current.updateState
                    when {
                        !result.error.isNullOrBlank() -> current.copy(
                            updateState = prev.copy(
                                isChecking = false,
                                lastCheckUnix = updatedLastCheck,
                                errorMessage = if (manual) result.error else prev.errorMessage,
                                upToDateMessage = null
                            )
                        )

                        result.available && result.manifest != null -> {
                            val manifest = result.manifest
                            if (manifest.android == null) {
                                current.copy(
                                    updateState = prev.copy(
                                        isChecking = false,
                                        lastCheckUnix = updatedLastCheck,
                                        availableManifest = null,
                                        downloadedApkPath = null,
                                        errorMessage = null,
                                        upToDateMessage = if (manual) {
                                            "Вышла версия v${manifest.versionName}, APK для Android ещё готовится."
                                        } else {
                                            null
                                        }
                                    )
                                )
                            } else {
                                val sameVersion = prev.availableManifest?.versionCode == manifest.versionCode
                                val keptPath = if (sameVersion) {
                                    prev.downloadedApkPath?.takeIf { File(it).exists() }
                                } else {
                                    null
                                }
                                current.copy(
                                    updateState = prev.copy(
                                        isChecking = false,
                                        lastCheckUnix = updatedLastCheck,
                                        availableManifest = manifest,
                                        downloadedApkPath = keptPath,
                                        bannerDismissed = if (manual) false else prev.bannerDismissed,
                                        errorMessage = null,
                                        upToDateMessage = null
                                    )
                                )
                            }
                        }

                        else -> current.copy(
                            updateState = prev.copy(
                                isChecking = false,
                                lastCheckUnix = updatedLastCheck,
                                availableManifest = null,
                                downloadedApkPath = null,
                                bannerDismissed = false,
                                errorMessage = null,
                                upToDateMessage = if (manual) "У вас актуальная версия" else null
                            )
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            isChecking = false,
                            errorMessage = if (manual) {
                                "Не удалось проверить обновления: ${t.message ?: "ошибка сети"}"
                            } else {
                                current.updateState.errorMessage
                            }
                        )
                    )
                }
            }
        }
    }

    fun downloadAndInstallUpdate(context: Context) {
        val currentState = _uiState.value
        val manifest = currentState.updateState.availableManifest ?: return
        val asset = manifest.android
        if (asset == null) {
            _uiState.update { current ->
                current.copy(
                    updateState = current.updateState.copy(
                        errorMessage = "Для этой версии отсутствует APK для Android."
                    )
                )
            }
            return
        }
        if (!currentState.engineReady || currentState.updateState.isDownloading) return

        val appContext = context.applicationContext
        _uiState.update { current ->
            current.copy(
                updateState = current.updateState.copy(
                    isDownloading = true,
                    downloadProgress = 0,
                    downloadedApkPath = null,
                    bannerDismissed = false,
                    errorMessage = null,
                    upToDateMessage = null,
                    awaitingInstallPermission = false
                )
            )
        }

        viewModelScope.launch {
            try {
                val destDir = withContext(Dispatchers.IO) {
                    AppUpdater.updatesDir(appContext).absolutePath
                }
                val filename = AppUpdater.apkFilename(manifest.versionName)
                val callback = object : UpdateProgressCallback {
                    @Keep
                    override fun onProgress(percent: Int) {
                        val clamped = percent.coerceIn(0, 100)
                        _uiState.update { current ->
                            if (current.updateState.downloadProgress == clamped) {
                                current
                            } else {
                                current.copy(
                                    updateState = current.updateState.copy(
                                        downloadProgress = clamped
                                    )
                                )
                            }
                        }
                    }
                }

                val result = withContext(Dispatchers.IO) {
                    val raw = NativeBridge.downloadUpdateWithProgress(
                        assetUrl = asset.url,
                        expectedSha256 = asset.sha256,
                        destDir = destDir,
                        filename = filename,
                        callback = callback
                    )
                    if (raw.isBlank()) {
                        UpdateDownloadResult(error = "Пустой ответ при загрузке обновления.")
                    } else {
                        try {
                            BlueGuardJson.decodeFromString<UpdateDownloadResult>(raw)
                        } catch (_: Throwable) {
                            UpdateDownloadResult(
                                error = extractNativeError(raw)
                                    ?: "Ошибка обработки результата загрузки."
                            )
                        }
                    }
                }

                val downloadedPath = result.path
                if (!result.error.isNullOrBlank() || downloadedPath.isNullOrBlank()) {
                    _uiState.update { current ->
                        current.copy(
                            updateState = current.updateState.copy(
                                isDownloading = false,
                                errorMessage = result.error ?: "Не удалось скачать обновление."
                            )
                        )
                    }
                    return@launch
                }

                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            isDownloading = false,
                            downloadProgress = 100,
                            downloadedApkPath = downloadedPath,
                            errorMessage = null
                        )
                    )
                }

                installApkInternal(appContext, File(downloadedPath))
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            isDownloading = false,
                            errorMessage = "Сбой загрузки: ${t.message ?: "ошибка сети"}"
                        )
                    )
                }
            }
        }
    }

    fun installDownloadedUpdate(context: Context) {
        val path = _uiState.value.updateState.downloadedApkPath ?: return
        val file = File(path)
        if (!file.exists() || !file.isFile || file.length() <= 0L) {
            _uiState.update { current ->
                current.copy(
                    updateState = current.updateState.copy(
                        downloadedApkPath = null,
                        errorMessage = "Файл APK был удалён системой. Нажмите «Обновить» ещё раз."
                    )
                )
            }
            return
        }
        installApkInternal(context.applicationContext, file)
    }

    fun onResumeCheckInstallPermission(context: Context) {
        val update = _uiState.value.updateState
        if (!update.awaitingInstallPermission) return
        val path = update.downloadedApkPath ?: return
        val appContext = context.applicationContext
        if (AppUpdater.canRequestPackageInstalls(appContext)) {
            val file = File(path)
            if (file.exists() && file.isFile && file.length() > 0L) {
                installApkInternal(appContext, file)
            } else {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            awaitingInstallPermission = false,
                            downloadedApkPath = null,
                            errorMessage = "Файл APK не найден. Повторите загрузку обновления."
                        )
                    )
                }
            }
        }
    }

    private fun installApkInternal(appContext: Context, apkFile: File) {
        when (val outcome = AppUpdater.installApk(appContext, apkFile)) {
            InstallOutcome.Launched -> {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            awaitingInstallPermission = false,
                            errorMessage = null,
                            upToDateMessage = "Запущен установщик обновления"
                        )
                    )
                }
            }

            InstallOutcome.NeedsPermission -> {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            awaitingInstallPermission = true,
                            errorMessage = null,
                            upToDateMessage = "Разрешите установку из неизвестных источников и вернитесь в приложение."
                        )
                    )
                }
            }

            is InstallOutcome.Failed -> {
                _uiState.update { current ->
                    current.copy(
                        updateState = current.updateState.copy(
                            awaitingInstallPermission = false,
                            errorMessage = outcome.message
                        )
                    )
                }
            }
        }
    }

    fun dismissUpdateBanner() {
        _uiState.update { current ->
            current.copy(
                updateState = current.updateState.copy(bannerDismissed = true)
            )
        }
    }

    private fun parseCommaOrLines(raw: String): List<String> {
        return raw.split(',', '\n', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    companion object {
        private const val STATS_ACTIVE_INTERVAL_MS = 1000L
        private const val STATS_IDLE_INTERVAL_MS = 3000L
    }
}
