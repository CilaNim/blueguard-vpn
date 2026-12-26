package org.blueguard.vpn.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.serialization.decodeFromString
import org.blueguard.vpn.MainActivity
import org.blueguard.vpn.R
import org.blueguard.vpn.core.BlueGuardJson
import org.blueguard.vpn.core.NativeBridge
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.core.extractNativeError
import java.io.File

/**
 * Quick Settings (Control Center) tile for one-tap BlueGuard VPN toggle.
 */
class BlueGuardTileService : TileService() {

    private var scope: CoroutineScope? = null
    private var observeJob: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        updateTile(VpnRuntimeState.state.value)
        val newScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        scope = newScope
        observeJob = newScope.launch {
            VpnRuntimeState.state.collect { live ->
                updateTile(live)
            }
        }
    }

    override fun onStopListening() {
        observeJob?.cancel()
        observeJob = null
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val live = VpnRuntimeState.state.value
        val isActive = live.status is TunnelStatus.Connected ||
            live.status is TunnelStatus.Connecting ||
            live.status is TunnelStatus.Reconnecting

        if (isActive) {
            val stopIntent = Intent(this, BlueGuardVpnService::class.java).apply {
                action = BlueGuardVpnService.ACTION_DISCONNECT
            }
            startService(stopIntent)
            updateTile(live.copy(status = TunnelStatus.Disconnected))
            return
        }

        // If VPN permission hasn't been granted yet, open the app so Android can show the prompt.
        if (VpnService.prepare(this) != null) {
            openMainApp()
            return
        }

        val targetServerId = live.activeServer?.id ?: findBestServerId()
        if (targetServerId.isNullOrBlank()) {
            openMainApp()
            return
        }

        val startIntent = Intent(this, BlueGuardVpnService::class.java).apply {
            action = BlueGuardVpnService.ACTION_CONNECT
            putExtra(BlueGuardVpnService.EXTRA_SERVER_ID, targetServerId)
        }
        ContextCompat.startForegroundService(this, startIntent)
        updateTile(live.copy(status = TunnelStatus.Connecting))
    }

    private fun updateTile(live: VpnLiveState) {
        val tile = qsTile ?: return
        tile.icon = Icon.createWithResource(this, R.drawable.ic_vpn_shield)
        tile.label = getString(R.string.vpn_tile_label)

        when (live.status) {
            TunnelStatus.Connected -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val country = live.activeServer?.countryName?.takeIf { it.isNotBlank() }
                    tile.subtitle = country ?: getString(R.string.vpn_tile_active)
                }
            }

            TunnelStatus.Connecting, TunnelStatus.Reconnecting -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = getString(R.string.vpn_tile_connecting)
                }
            }

            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = getString(R.string.vpn_tile_inactive)
                }
            }
        }
        tile.updateTile()
    }

    private fun findBestServerId(): String? {
        return try {
            val dbFile = File(filesDir, "blueguard.db")
            NativeBridge.initEngine(dbFile.absolutePath)
            val raw = NativeBridge.listServersJson("", "")
            if (raw.isBlank() || extractNativeError(raw) != null) return null
            val list = BlueGuardJson.decodeFromString<List<ServerNode>>(raw)
            if (list.isEmpty()) return null
            list.firstOrNull { it.isFavorite }?.id
                ?: list.filter { it.pingMs != null }.minByOrNull { it.pingMs!! }?.id
                ?: list.first().id
        } catch (_: Throwable) {
            null
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openMainApp() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
