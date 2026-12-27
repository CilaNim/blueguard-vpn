package org.blueguard.vpn.ui.screens

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.core.VersionManifest
import org.blueguard.vpn.ui.UpdateUiState
import org.blueguard.vpn.ui.VpnUiState
import org.blueguard.vpn.ui.theme.BlueGuardColors
import java.util.Locale

@Composable
fun DashboardScreen(
    uiState: VpnUiState,
    onToggleConnection: () -> Unit,
    onOpenServers: () -> Unit,
    onDismissError: () -> Unit,
    onDownloadUpdate: () -> Unit = {},
    onInstallUpdate: () -> Unit = {},
    onDismissUpdateBanner: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val status = uiState.snapshot.status
    val isConnected = status is TunnelStatus.Connected
    val isConnecting = status is TunnelStatus.Connecting || status is TunnelStatus.Reconnecting
    val isError = status is TunnelStatus.Error

    val displayRamMb = if (uiState.ramMb > 0f) uiState.ramMb else uiState.snapshot.ramMb
    val statusLabel = when (status) {
        TunnelStatus.Disconnected -> "Отключено"
        TunnelStatus.Connecting -> "Подключение…"
        TunnelStatus.Connected -> "Защищено"
        TunnelStatus.Reconnecting -> "Переподключение…"
        is TunnelStatus.Error -> "Ошибка подключения"
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(BlueGuardColors.Background)
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    text = "BlueGuard VPN",
                    style = MaterialTheme.typography.headlineSmall,
                    color = BlueGuardColors.OnBackground
                )
                Spacer(modifier = Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(text = uiState.settings.dnsProtocol.name)
                    if (uiState.settings.killSwitch) {
                        StatusPill(text = "Kill Switch")
                    }
                }
            }

            StatsCornerBox(
                ramMb = displayRamMb,
                txBps = uiState.snapshot.txBps,
                rxBps = uiState.snapshot.rxBps
            )
        }

        val bannerMessage = uiState.errorMessage
            ?: (status as? TunnelStatus.Error)?.detail
        if (!bannerMessage.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(14.dp))
            ErrorBanner(
                message = bannerMessage,
                onDismiss = onDismissError
            )
        }

        val updateManifest = uiState.updateState.availableManifest
        if (updateManifest != null && !uiState.updateState.bannerDismissed) {
            Spacer(modifier = Modifier.height(12.dp))
            UpdateBannerCard(
                manifest = updateManifest,
                updateState = uiState.updateState,
                onUpdate = onDownloadUpdate,
                onInstall = onInstallUpdate,
                onDismiss = onDismissUpdateBanner
            )
        }

        Spacer(modifier = Modifier.weight(1f))

        PowerButtonWithPulse(
            isConnected = isConnected,
            isConnecting = isConnecting,
            isError = isError,
            onClick = onToggleConnection
        )

        Spacer(modifier = Modifier.height(24.dp))

        Text(
            text = statusLabel,
            style = MaterialTheme.typography.titleLarge,
            color = when {
                isConnected -> BlueGuardColors.Primary
                isError -> BlueGuardColors.OnSurfaceVariant
                else -> BlueGuardColors.OnBackground
            }
        )

        Spacer(modifier = Modifier.height(8.dp))

        val externalIpText = uiState.snapshot.externalIp?.takeIf { it.isNotBlank() }
        Text(
            text = if (externalIpText != null) {
                "Внешний IP: $externalIpText"
            } else {
                "Внешний IP: не определён"
            },
            style = MaterialTheme.typography.bodyMedium,
            color = BlueGuardColors.OnSurfaceVariant
        )

        if (isConnected && uiState.snapshot.uptimeSecs > 0L) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Время в сети: ${formatUptime(uiState.snapshot.uptimeSecs)}",
                style = MaterialTheme.typography.bodySmall,
                color = BlueGuardColors.Secondary
            )
        }

        Spacer(modifier = Modifier.weight(1f))

        SelectedServerCard(
            uiState = uiState,
            onClick = onOpenServers
        )
    }
}

@Composable
private fun StatsCornerBox(
    ramMb: Float,
    txBps: Long,
    rxBps: Long
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = BlueGuardColors.SurfaceVariant,
        border = BorderStroke(1.dp, BlueGuardColors.SecondaryContainer)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.End
        ) {
            Text(
                text = String.format(Locale.US, "RAM: %.1f MB", ramMb),
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = BlueGuardColors.OnSurfaceVariant
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = "↑ ${formatRate(txBps)}  ↓ ${formatRate(rxBps)}",
                style = MaterialTheme.typography.labelSmall,
                color = BlueGuardColors.Primary
            )
        }
    }
}

@Composable
private fun PowerButtonWithPulse(
    isConnected: Boolean,
    isConnecting: Boolean,
    isError: Boolean,
    onClick: () -> Unit
) {
    val buttonFill = when {
        isConnected -> BlueGuardColors.Primary
        isConnecting -> BlueGuardColors.PrimaryDark
        else -> BlueGuardColors.Background
    }
    val borderColor = when {
        isConnected -> BlueGuardColors.Primary
        isConnecting -> BlueGuardColors.Secondary
        isError -> BlueGuardColors.ErrorBorder
        else -> BlueGuardColors.Primary
    }
    val glyphColor = when {
        isConnected || isConnecting -> BlueGuardColors.White
        isError -> BlueGuardColors.OnSurfaceVariant
        else -> BlueGuardColors.Primary
    }

    Box(
        modifier = Modifier.size(252.dp),
        contentAlignment = Alignment.Center
    ) {
        // Run pulse animations ONLY while Connected/Connecting (0 GPU/CPU frames when idle)
        val activePulse = if (isConnected || isConnecting) {
            val infiniteTransition = rememberInfiniteTransition(label = "vpn_pulse")
            val a by infiniteTransition.animateFloat(
                initialValue = 0f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 1900, easing = FastOutSlowInEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "pulse_a"
            )
            val b by infiniteTransition.animateFloat(
                initialValue = 0f,
                targetValue = 1f,
                animationSpec = infiniteRepeatable(
                    animation = tween(
                        durationMillis = 1900,
                        delayMillis = 950,
                        easing = FastOutSlowInEasing
                    ),
                    repeatMode = RepeatMode.Restart
                ),
                label = "pulse_b"
            )
            a to b
        } else {
            null
        }

        if (activePulse != null) {
            val (pulseA, pulseB) = activePulse
            Canvas(modifier = Modifier.fillMaxSize()) {
                val baseRadius = size.minDimension * 0.34f
                val maxExpand = size.minDimension * 0.16f
                val ringBaseColor = if (isConnected) {
                    BlueGuardColors.White
                } else {
                    BlueGuardColors.PaleBlue
                }

                listOf(pulseA, pulseB).forEach { progress ->
                    val outerRadius = baseRadius + maxExpand * progress
                    val alpha = (1f - progress).coerceIn(0f, 1f) * 0.65f
                    drawCircle(
                        color = ringBaseColor.copy(alpha = alpha),
                        radius = outerRadius,
                        style = Stroke(width = 3.dp.toPx())
                    )
                    if (isConnected) {
                        drawCircle(
                            color = BlueGuardColors.Secondary.copy(alpha = alpha * 0.45f),
                            radius = outerRadius + 4.dp.toPx(),
                            style = Stroke(width = 2.dp.toPx())
                        )
                    }
                }
            }
        }

        Box(
            modifier = Modifier
                .size(176.dp)
                .clip(CircleShape)
                .background(buttonFill)
                .border(
                    width = if (isConnected) 4.dp else 3.dp,
                    color = borderColor,
                    shape = CircleShape
                )
                .clickable(
                    role = Role.Button,
                    onClickLabel = if (isConnected) "Отключить VPN" else "Подключить VPN",
                    onClick = onClick
                ),
            contentAlignment = Alignment.Center
        ) {
            if (isConnected && activePulse != null) {
                val pulseA = activePulse.first
                Canvas(modifier = Modifier.size(156.dp)) {
                    val pulseAlpha = (1f - pulseA).coerceIn(0f, 1f) * 0.5f
                    drawCircle(
                        color = BlueGuardColors.White.copy(alpha = pulseAlpha),
                        radius = (size.minDimension / 2f) * (0.72f + 0.25f * pulseA),
                        style = Stroke(width = 2.5.dp.toPx())
                    )
                }
            }

            Canvas(modifier = Modifier.size(64.dp)) {
                val strokeWidth = 5.5.dp.toPx()
                val arcPadding = strokeWidth
                val arcSize = size.minDimension - arcPadding * 2f
                drawArc(
                    color = glyphColor,
                    startAngle = -52f,
                    sweepAngle = 284f,
                    useCenter = false,
                    topLeft = Offset(arcPadding, arcPadding),
                    size = Size(arcSize, arcSize),
                    style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
                )
                drawLine(
                    color = glyphColor,
                    start = Offset(size.width / 2f, arcPadding * 0.35f),
                    end = Offset(size.width / 2f, size.height * 0.44f),
                    strokeWidth = strokeWidth,
                    cap = StrokeCap.Round
                )
            }
        }
    }
}

@Composable
private fun SelectedServerCard(
    uiState: VpnUiState,
    onClick: () -> Unit
) {
    val node = uiState.selectedServer
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        color = BlueGuardColors.SurfaceVariant,
        border = BorderStroke(1.dp, BlueGuardColors.SoftBorder)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(BlueGuardColors.SecondaryContainer),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = node?.countryCode?.uppercase(Locale.US)?.take(2) ?: "—",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = BlueGuardColors.OnSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = node?.name ?: "Сервер не выбран",
                    style = MaterialTheme.typography.titleMedium,
                    color = BlueGuardColors.OnBackground,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = if (node != null) {
                        val ping = node.pingMs?.let { "$it мс" } ?: "пингуется"
                        "${node.countryName.ifBlank { node.host }} · ${node.protocol.wireName} · $ping"
                    } else {
                        "Откройте раздел «Серверы» и обновите список"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Spacer(modifier = Modifier.width(8.dp))

            Text(
                text = "Сменить",
                style = MaterialTheme.typography.labelLarge,
                color = BlueGuardColors.Primary
            )
        }
    }
}

@Composable
private fun StatusPill(text: String) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = BlueGuardColors.SecondaryContainer
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
            color = BlueGuardColors.OnSurfaceVariant
        )
    }
}

@Composable
private fun UpdateBannerCard(
    manifest: VersionManifest,
    updateState: UpdateUiState,
    onUpdate: () -> Unit,
    onInstall: () -> Unit,
    onDismiss: () -> Unit
) {
    val hasError = !updateState.errorMessage.isNullOrBlank()
    val hasDownloadedApk = !updateState.downloadedApkPath.isNullOrBlank()

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = BlueGuardColors.SurfaceVariant,
        border = BorderStroke(
            width = 1.dp,
            color = if (hasError) BlueGuardColors.ErrorBorder else BlueGuardColors.Secondary
        )
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Доступна v${manifest.versionName}",
                    style = MaterialTheme.typography.titleMedium,
                    color = BlueGuardColors.OnBackground,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (!updateState.isDownloading) {
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Позже",
                        modifier = Modifier.clickable(onClick = onDismiss),
                        style = MaterialTheme.typography.labelLarge,
                        color = BlueGuardColors.OnSurfaceVariant
                    )
                }
            }

            if (manifest.changelog.isNotBlank()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = manifest.changelog,
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (updateState.isDownloading) {
                Spacer(modifier = Modifier.height(10.dp))
                LinearProgressIndicator(
                    progress = { updateState.downloadProgress.coerceIn(0, 100) / 100f },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(6.dp)
                        .clip(RoundedCornerShape(3.dp)),
                    color = BlueGuardColors.Primary,
                    trackColor = BlueGuardColors.SecondaryContainer
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Загрузка: ${updateState.downloadProgress}%",
                    style = MaterialTheme.typography.labelSmall,
                    color = BlueGuardColors.Primary
                )
            }

            if (hasError) {
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(8.dp),
                    color = BlueGuardColors.Background,
                    border = BorderStroke(1.dp, BlueGuardColors.ErrorBorder)
                ) {
                    Text(
                        text = updateState.errorMessage.orEmpty(),
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (!updateState.isDownloading) {
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = if (hasDownloadedApk) onInstall else onUpdate,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BlueGuardColors.Primary,
                        contentColor = BlueGuardColors.White
                    )
                ) {
                    Text(text = if (hasDownloadedApk) "Установить" else "Обновить")
                }
            }
        }
    }
}

@Composable
fun ErrorBanner(
    message: String,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = BlueGuardColors.Background,
        border = BorderStroke(1.5.dp, BlueGuardColors.ErrorBorder)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = message,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodySmall,
                color = BlueGuardColors.OnSurfaceVariant
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = "Скрыть",
                modifier = Modifier.clickable(onClick = onDismiss),
                style = MaterialTheme.typography.labelLarge,
                color = BlueGuardColors.Primary
            )
        }
    }
}

private fun formatRate(bps: Long): String {
    val safe = bps.coerceAtLeast(0L)
    return when {
        safe >= 1_000_000L -> String.format(Locale.US, "%.1f МБ/с", safe / 1_000_000f)
        safe >= 1_000L -> String.format(Locale.US, "%.0f КБ/с", safe / 1_000f)
        else -> "$safe Б/с"
    }
}

private fun formatUptime(secs: Long): String {
    val h = secs / 3600L
    val m = (secs % 3600L) / 60L
    val s = secs % 60L
    return if (h > 0L) {
        String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    } else {
        String.format(Locale.US, "%02d:%02d", m, s)
    }
}
