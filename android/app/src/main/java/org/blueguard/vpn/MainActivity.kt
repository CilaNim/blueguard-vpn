package org.blueguard.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color as AndroidColor
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.ui.VpnViewModel
import org.blueguard.vpn.ui.screens.CountriesScreen
import org.blueguard.vpn.ui.screens.DashboardScreen
import org.blueguard.vpn.ui.screens.SettingsScreen
import org.blueguard.vpn.ui.theme.BlueGuardColors
import org.blueguard.vpn.ui.theme.BlueGuardTheme
import org.blueguard.vpn.vpn.BlueGuardVpnService
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: VpnViewModel by viewModels()
    private var pendingServerId: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val serverId = pendingServerId
        pendingServerId = null
        if (result.resultCode == Activity.RESULT_OK && !serverId.isNullOrBlank()) {
            startVpnService(serverId)
        } else {
            viewModel.setError("Разрешение на создание VPN-туннеля не выдано.")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(
                AndroidColor.WHITE,
                AndroidColor.WHITE
            ),
            navigationBarStyle = SystemBarStyle.light(
                AndroidColor.WHITE,
                AndroidColor.WHITE
            )
        )
        super.onCreate(savedInstanceState)

        val dbPath = File(filesDir, "blueguard.db").absolutePath
        viewModel.cleanStaleUpdates(applicationContext)
        viewModel.initialize(dbPath)
        requestNotificationPermissionIfNeeded()

        setContent {
            BlueGuardTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                var currentTab by rememberSaveable { mutableIntStateOf(0) }

                Scaffold(
                    containerColor = BlueGuardColors.Background,
                    bottomBar = {
                        Box(modifier = Modifier.background(BlueGuardColors.Background)) {
                            HorizontalDivider(
                                thickness = 1.dp,
                                color = BlueGuardColors.SecondaryContainer
                            )
                            NavigationBar(
                                containerColor = BlueGuardColors.Background,
                                tonalElevation = 0.dp
                            ) {
                                val navColors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = BlueGuardColors.Primary,
                                    selectedTextColor = BlueGuardColors.Primary,
                                    indicatorColor = BlueGuardColors.SecondaryContainer,
                                    unselectedIconColor = BlueGuardColors.OnSurfaceVariant,
                                    unselectedTextColor = BlueGuardColors.OnSurfaceVariant
                                )

                                NavigationBarItem(
                                    selected = currentTab == 0,
                                    onClick = { currentTab = 0 },
                                    icon = { ShieldNavGlyph(selected = currentTab == 0) },
                                    label = { Text(stringResource(R.string.nav_dashboard)) },
                                    colors = navColors
                                )
                                NavigationBarItem(
                                    selected = currentTab == 1,
                                    onClick = { currentTab = 1 },
                                    icon = { GlobeNavGlyph(selected = currentTab == 1) },
                                    label = { Text(stringResource(R.string.nav_countries)) },
                                    colors = navColors
                                )
                                NavigationBarItem(
                                    selected = currentTab == 2,
                                    onClick = { currentTab = 2 },
                                    icon = { SlidersNavGlyph(selected = currentTab == 2) },
                                    label = { Text(stringResource(R.string.nav_settings)) },
                                    colors = navColors
                                )
                            }
                        }
                    }
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(BlueGuardColors.Background)
                            .padding(innerPadding)
                    ) {
                        when (currentTab) {
                            0 -> DashboardScreen(
                                uiState = uiState,
                                onToggleConnection = { handleConnectionToggle() },
                                onOpenServers = { currentTab = 1 },
                                onDismissError = { viewModel.clearError() },
                                onDownloadUpdate = {
                                    viewModel.downloadAndInstallUpdate(applicationContext)
                                },
                                onInstallUpdate = {
                                    viewModel.installDownloadedUpdate(applicationContext)
                                },
                                onDismissUpdateBanner = viewModel::dismissUpdateBanner
                            )

                            1 -> CountriesScreen(
                                uiState = uiState,
                                onSearchChange = viewModel::onSearchQueryChange,
                                onProtocolFilterChange = viewModel::onProtocolFilterChange,
                                onRefresh = viewModel::refreshServers,
                                onImportConfig = viewModel::importConfig,
                                onSelectServer = { node ->
                                    val status = uiState.snapshot.status
                                    val isLive = status is TunnelStatus.Connected ||
                                        status is TunnelStatus.Connecting ||
                                        status is TunnelStatus.Reconnecting
                                    viewModel.selectServer(node)
                                    currentTab = 0
                                    if (isLive && node.id != uiState.snapshot.activeServer?.id) {
                                        startVpnService(node.id)
                                    }
                                },
                                onToggleFavorite = viewModel::toggleFavorite,
                                onDismissError = viewModel::clearError,
                                onDismissInfo = viewModel::clearInfo
                            )

                            else -> SettingsScreen(
                                uiState = uiState,
                                onUpdateSettings = viewModel::updateSettings,
                                onSaveDns = viewModel::updateDns,
                                onSaveSplitRules = viewModel::updateSplitTunnelRules,
                                onExportLogs = { viewModel.exportLogs(applicationContext) },
                                onDismissLogs = viewModel::dismissExportedLogs,
                                onClearLogs = { viewModel.clearLogs(applicationContext) },
                                onDismissError = viewModel::clearError,
                                onDismissInfo = viewModel::clearInfo,
                                onCheckUpdates = { viewModel.checkForUpdates(manual = true) },
                                onDownloadUpdate = {
                                    viewModel.downloadAndInstallUpdate(applicationContext)
                                },
                                onInstallUpdate = {
                                    viewModel.installDownloadedUpdate(applicationContext)
                                }
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.setUiForeground(true)
    }

    override fun onStop() {
        viewModel.setUiForeground(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        viewModel.onResumeCheckInstallPermission(applicationContext)
    }

    private fun handleConnectionToggle() {
        val state = viewModel.uiState.value
        val activeStatus = state.snapshot.status
        val isActive = activeStatus is TunnelStatus.Connected ||
            activeStatus is TunnelStatus.Connecting ||
            activeStatus is TunnelStatus.Reconnecting

        if (isActive) {
            stopVpnService()
            return
        }

        val target = state.selectedServer
        if (target == null) {
            viewModel.setError("Сначала выберите сервер или обновите список узлов.")
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingServerId = target.id
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService(target.id)
        }
    }

    private fun startVpnService(serverId: String) {
        viewModel.markConnecting()
        val intent = Intent(this, BlueGuardVpnService::class.java).apply {
            action = BlueGuardVpnService.ACTION_CONNECT
            putExtra(BlueGuardVpnService.EXTRA_SERVER_ID, serverId)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, BlueGuardVpnService::class.java).apply {
            action = BlueGuardVpnService.ACTION_DISCONNECT
        }
        startService(intent)
        viewModel.notifyDisconnectRequested()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}

@Composable
private fun ShieldNavGlyph(selected: Boolean) {
    val color = if (selected) BlueGuardColors.Primary else BlueGuardColors.OnSurfaceVariant
    val strokeW = if (selected) 2.2f else 1.7f
    Canvas(modifier = Modifier.size(22.dp)) {
        val w = size.width
        val h = size.height
        val path = Path().apply {
            moveTo(w * 0.5f, h * 0.1f)
            lineTo(w * 0.86f, h * 0.24f)
            lineTo(w * 0.86f, h * 0.52f)
            cubicTo(w * 0.86f, h * 0.72f, w * 0.69f, h * 0.86f, w * 0.5f, h * 0.92f)
            cubicTo(w * 0.31f, h * 0.86f, w * 0.14f, h * 0.72f, w * 0.14f, h * 0.52f)
            lineTo(w * 0.14f, h * 0.24f)
            close()
        }
        drawPath(
            path = path,
            color = color,
            style = Stroke(width = strokeW.dp.toPx(), join = StrokeJoin.Round)
        )
    }
}

@Composable
private fun GlobeNavGlyph(selected: Boolean) {
    val color = if (selected) BlueGuardColors.Primary else BlueGuardColors.OnSurfaceVariant
    val strokeW = if (selected) 2.1f else 1.7f
    Canvas(modifier = Modifier.size(22.dp)) {
        val stroke = strokeW.dp.toPx()
        val r = size.minDimension * 0.41f
        val center = Offset(size.width / 2f, size.height / 2f)
        drawCircle(
            color = color,
            radius = r,
            center = center,
            style = Stroke(width = stroke)
        )
        drawLine(
            color = color,
            start = Offset(center.x - r, center.y),
            end = Offset(center.x + r, center.y),
            strokeWidth = stroke
        )
        drawOval(
            color = color,
            topLeft = Offset(center.x - r * 0.48f, center.y - r),
            size = Size(r * 0.96f, r * 2f),
            style = Stroke(width = stroke)
        )
    }
}

@Composable
private fun SlidersNavGlyph(selected: Boolean) {
    val color = if (selected) BlueGuardColors.Primary else BlueGuardColors.OnSurfaceVariant
    val strokeW = if (selected) 2.1f else 1.7f
    Canvas(modifier = Modifier.size(22.dp)) {
        val w = size.width
        val h = size.height
        val stroke = strokeW.dp.toPx()
        val yPositions = listOf(h * 0.25f, h * 0.5f, h * 0.75f)
        val knobX = listOf(w * 0.36f, w * 0.68f, w * 0.44f)
        yPositions.forEachIndexed { idx, y ->
            drawLine(
                color = color,
                start = Offset(w * 0.14f, y),
                end = Offset(w * 0.86f, y),
                strokeWidth = stroke,
                cap = StrokeCap.Round
            )
            drawCircle(
                color = BlueGuardColors.Background,
                radius = 3.dp.toPx(),
                center = Offset(knobX[idx], y)
            )
            drawCircle(
                color = color,
                radius = 3.dp.toPx(),
                center = Offset(knobX[idx], y),
                style = Stroke(width = stroke)
            )
        }
    }
}
