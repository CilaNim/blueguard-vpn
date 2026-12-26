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
import org.blueguard.vpn.vpn.VpnRuntimeState

data class VpnUiState(
    val engineReady: Boolean = false,
    val snapshot: TunnelSnapshot = TunnelSnapshot(),
    val servers: List<ServerNode> = emptyList(),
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
        get() = snapshot.activeServer
            ?: servers.firstOrNull { it.id == selectedServerId }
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
                        errorMessage = if (live.status is TunnelStatus.Error) {
                            live.errorMessage
                        } else {
                            current.errorMessage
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
                    current.copy(
                        settings = loadedSettings,
                        servers = loadedServers,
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
            while (isActive) {
                val measuredRam = withContext(Dispatchers.Default) { readProcessRamMb() }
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
                        live.status is TunnelStatus.Reconnecting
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
                delay(STATS_INTERVAL_MS)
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

    fun selectServer(server: ServerNode) {
        _uiState.update { it.copy(selectedServerId = server.id, errorMessage = null) }
    }

    fun onSearchQueryChange(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        reloadServers()
    }

    fun onProtocolFilterChange(protocol: ProtocolKind?) {
        _uiState.update { it.copy(protocolFilter = protocol) }
        reloadServers()
    }

    private fun reloadServers() {
        if (!_uiState.value.engineReady) return
        val q = _uiState.value.searchQuery
        val proto = _uiState.value.protocolFilter
        viewModelScope.launch {
            try {
                val list = withContext(Dispatchers.IO) { queryServersInternal(q, proto) }
                _uiState.update { it.copy(servers = list, errorMessage = null) }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Ошибка фильтрации серверов: ${t.message ?: "сбой"}")
                }
            }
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
                val list = withContext(Dispatchers.IO) {
                    queryServersInternal(_uiState.value.searchQuery, _uiState.value.protocolFilter)
                }
                _uiState.update { current ->
                    current.copy(
                        isRefreshing = false,
                        servers = list,
                        selectedServerId = current.selectedServerId ?: list.firstOrNull()?.id,
                        infoMessage = "Серверы обновлены: ${list.size}"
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
                val updatedList = withContext(Dispatchers.IO) {
                    queryServersInternal(_uiState.value.searchQuery, _uiState.value.protocolFilter)
                }
                _uiState.update { current ->
                    current.copy(
                        isImporting = false,
                        servers = updatedList,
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
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    NativeBridge.toggleFavorite(serverId)
                }
                val updated = withContext(Dispatchers.IO) {
                    queryServersInternal(_uiState.value.searchQuery, _uiState.value.protocolFilter)
                }
                _uiState.update { it.copy(servers = updated) }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(errorMessage = "Не удалось обновить избранное: ${t.message ?: "сбой"}")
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

    fun exportLogs() {
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val logs = withContext(Dispatchers.IO) {
                    NativeBridge.exportLogs()
                }
                val err = extractNativeError(logs)
                if (err != null) {
                    _uiState.update { it.copy(errorMessage = "Экспорт логов: $err") }
                } else {
                    _uiState.update {
                        it.copy(
                            exportedLogs = logs.ifBlank { "Локальный журнал пуст." },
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

    fun clearLogs() {
        if (!_uiState.value.engineReady) return
        viewModelScope.launch {
            try {
                val cleared = withContext(Dispatchers.IO) {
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
