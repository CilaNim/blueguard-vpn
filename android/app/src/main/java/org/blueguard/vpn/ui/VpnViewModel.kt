package org.blueguard.vpn.ui

import android.os.Debug
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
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
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.BlueGuardJson
import org.blueguard.vpn.core.DnsProtocol
import org.blueguard.vpn.core.NativeBridge
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.core.TunnelSnapshot
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.core.extractNativeError
import org.blueguard.vpn.vpn.VpnDiagnostics
import org.blueguard.vpn.vpn.VpnRuntimeState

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
    val errorMessage: String? = null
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

    init {
        startStatsLoop()
        observeVpnRuntime()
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
                    current.copy(
                        snapshot = merged,
                        errorMessage = when (live.status) {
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
                    )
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
                        snapshot = initialSnapshot ?: current.snapshot
                    )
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

    private fun startStatsLoop() {
        viewModelScope.launch {
            var tick = 0
            while (isActive) {
                // Sample expensive kernel Debug.getMemoryInfo() every 5th tick (~10s active / ~20s idle)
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
                    current.copy(
                        ramMb = if (measuredRam > 0f) measuredRam else current.ramMb,
                        snapshot = effectiveSnap
                    )
                }
                val isConnected = VpnRuntimeState.state.value.status is TunnelStatus.Connected
                delay(if (isConnected) STATS_INTERVAL_MS else STATS_INTERVAL_MS * 2L)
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

    private fun parseCommaOrLines(raw: String): List<String> {
        return raw.split(',', '\n', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    companion object {
        private const val STATS_INTERVAL_MS = 2000L
    }
}
