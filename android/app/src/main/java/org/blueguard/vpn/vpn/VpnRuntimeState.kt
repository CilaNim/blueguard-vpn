package org.blueguard.vpn.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.core.TunnelStatus

data class VpnLiveState(
    val status: TunnelStatus = TunnelStatus.Disconnected,
    val activeServer: ServerNode? = null,
    val txBps: Long = 0L,
    val rxBps: Long = 0L,
    val txTotalBytes: Long = 0L,
    val rxTotalBytes: Long = 0L,
    val uptimeSecs: Long = 0L,
    val errorMessage: String? = null
)

object VpnRuntimeState {
    private val _state = MutableStateFlow(VpnLiveState())
    val state: StateFlow<VpnLiveState> = _state.asStateFlow()

    fun setConnecting(server: ServerNode?) {
        _state.value = VpnLiveState(
            status = TunnelStatus.Connecting,
            activeServer = server
        )
    }

    fun setReconnecting(server: ServerNode?, reason: String? = null) {
        _state.update {
            it.copy(
                status = TunnelStatus.Reconnecting,
                activeServer = server ?: it.activeServer,
                errorMessage = reason
            )
        }
    }

    fun setConnected(
        server: ServerNode,
        txBps: Long,
        rxBps: Long,
        txTotalBytes: Long,
        rxTotalBytes: Long,
        uptimeSecs: Long
    ) {
        _state.value = VpnLiveState(
            status = TunnelStatus.Connected,
            activeServer = server,
            txBps = txBps,
            rxBps = rxBps,
            txTotalBytes = txTotalBytes,
            rxTotalBytes = rxTotalBytes,
            uptimeSecs = uptimeSecs,
            errorMessage = null
        )
    }

    fun setError(message: String) {
        _state.update {
            it.copy(
                status = TunnelStatus.Error(message),
                errorMessage = message,
                txBps = 0L,
                rxBps = 0L
            )
        }
    }

    fun setDisconnected() {
        _state.value = VpnLiveState(status = TunnelStatus.Disconnected)
    }
}
