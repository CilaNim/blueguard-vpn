package org.blueguard.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.ServerNode
import org.blueguard.vpn.ui.VpnUiState
import org.blueguard.vpn.ui.theme.BlueGuardColors
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun CountriesScreen(
    uiState: VpnUiState,
    onSearchChange: (String) -> Unit,
    onProtocolFilterChange: (ProtocolKind?) -> Unit,
    onRefresh: () -> Unit,
    onImportConfig: (String, () -> Unit) -> Unit,
    onSelectServer: (ServerNode) -> Unit,
    onToggleFavorite: (String) -> Unit,
    onDismissError: () -> Unit,
    onDismissInfo: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showImportDialog by rememberSaveable { mutableStateOf(false) }
    var importText by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(BlueGuardColors.Background)
            .padding(horizontal = 20.dp, vertical = 16.dp)
    ) {
        Text(
            text = "Серверы",
            style = MaterialTheme.typography.headlineSmall,
            color = BlueGuardColors.OnBackground
        )

        Spacer(modifier = Modifier.height(12.dp))

        OutlinedTextField(
            value = uiState.searchQuery,
            onValueChange = onSearchChange,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            placeholder = {
                Text(
                    text = "Поиск по стране или коду ISO",
                    color = BlueGuardColors.SubtleBlue
                )
            },
            trailingIcon = {
                if (uiState.searchQuery.isNotEmpty()) {
                    Text(
                        text = "Сброс",
                        modifier = Modifier
                            .padding(end = 12.dp)
                            .clickable { onSearchChange("") },
                        style = MaterialTheme.typography.labelSmall,
                        color = BlueGuardColors.Primary
                    )
                }
            },
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = BlueGuardColors.Primary,
                unfocusedBorderColor = BlueGuardColors.SoftBorder,
                focusedContainerColor = BlueGuardColors.Background,
                unfocusedContainerColor = BlueGuardColors.SurfaceVariant,
                focusedTextColor = BlueGuardColors.OnBackground,
                unfocusedTextColor = BlueGuardColors.OnBackground,
                cursorColor = BlueGuardColors.Primary
            )
        )

        Spacer(modifier = Modifier.height(10.dp))

        val filterOptions: List<Pair<String, ProtocolKind?>> = listOf(
            "Все" to null,
            "WG" to ProtocolKind.WireGuard,
            "VLESS" to ProtocolKind.Vless,
            "SS" to ProtocolKind.Shadowsocks,
            "OVPN" to ProtocolKind.OpenVpn
        )

        LazyRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            items(filterOptions) { (label, proto) ->
                val selected = uiState.protocolFilter == proto
                ProtocolChip(
                    label = label,
                    selected = selected,
                    onClick = { onProtocolFilterChange(proto) }
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = onRefresh,
                enabled = !uiState.isRefreshing,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = BlueGuardColors.Primary,
                    contentColor = BlueGuardColors.White,
                    disabledContainerColor = BlueGuardColors.PaleBlue,
                    disabledContentColor = BlueGuardColors.White
                )
            ) {
                Text(
                    text = if (uiState.isRefreshing) "Обновление…" else "Обновить список серверов",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            OutlinedButton(
                onClick = { showImportDialog = true },
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, BlueGuardColors.Primary),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = BlueGuardColors.Primary
                )
            ) {
                Text(text = "Импорт")
            }
        }

        if (uiState.isRefreshing) {
            Spacer(modifier = Modifier.height(10.dp))
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp)),
                color = BlueGuardColors.Primary,
                trackColor = BlueGuardColors.SecondaryContainer
            )
        }

        if (!uiState.errorMessage.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(10.dp))
            ErrorBanner(message = uiState.errorMessage, onDismiss = onDismissError)
        } else if (!uiState.infoMessage.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(10.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = BlueGuardColors.SecondaryContainer
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = uiState.infoMessage,
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant
                    )
                    Text(
                        text = "ОК",
                        modifier = Modifier.clickable(onClick = onDismissInfo),
                        style = MaterialTheme.typography.labelLarge,
                        color = BlueGuardColors.Primary
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        val candidatePool = uiState.allServersSnapshot.ifEmpty { uiState.servers }
        val optimalNode = candidatePool.firstOrNull {
            it.source.equals("cloudflare-warp", ignoreCase = true)
        } ?: candidatePool.firstOrNull { it.mediaReady }

        if (uiState.servers.isEmpty() && optimalNode == null) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = "Список серверов пуст",
                        style = MaterialTheme.typography.titleMedium,
                        color = BlueGuardColors.OnBackground
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Нажмите «Обновить список серверов» или импортируйте конфиг",
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 12.dp)
            ) {
                if (optimalNode != null) {
                    item(key = "optimal_warp_media") {
                        OptimalMediaCard(
                            node = optimalNode,
                            isSelected = optimalNode.id == uiState.selectedServer?.id,
                            onSelect = { onSelectServer(optimalNode) }
                        )
                    }
                }
                if (uiState.servers.isEmpty()) {
                    item(key = "empty_filtered_hint") {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 32.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "По текущему фильтру другие серверы не найдены",
                                style = MaterialTheme.typography.bodySmall,
                                color = BlueGuardColors.OnSurfaceVariant
                            )
                        }
                    }
                } else {
                    items(uiState.servers, key = { it.id }) { node ->
                        val isSelected = node.id == uiState.selectedServer?.id
                        ServerCard(
                            node = node,
                            isSelected = isSelected,
                            onSelect = { onSelectServer(node) },
                            onToggleFavorite = { onToggleFavorite(node.id) }
                        )
                    }
                }
            }
        }
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = {
                if (!uiState.isImporting) showImportDialog = false
            },
            containerColor = BlueGuardColors.Background,
            titleContentColor = BlueGuardColors.OnBackground,
            textContentColor = BlueGuardColors.OnSurfaceVariant,
            title = { Text(text = "Импорт конфигурации") },
            text = {
                Column {
                    Text(
                        text = "Вставьте содержимое .conf (WireGuard), .ovpn, vless:// или ss://",
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = importText,
                        onValueChange = { importText = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(160.dp),
                        shape = RoundedCornerShape(10.dp),
                        placeholder = {
                            Text(
                                text = "[Interface]\nPrivateKey = …",
                                color = BlueGuardColors.SubtleBlue
                            )
                        },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = BlueGuardColors.Primary,
                            unfocusedBorderColor = BlueGuardColors.SoftBorder,
                            focusedContainerColor = BlueGuardColors.Background,
                            unfocusedContainerColor = BlueGuardColors.SurfaceVariant,
                            focusedTextColor = BlueGuardColors.OnBackground,
                            unfocusedTextColor = BlueGuardColors.OnBackground,
                            cursorColor = BlueGuardColors.Primary
                        )
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = !uiState.isImporting,
                    onClick = {
                        onImportConfig(importText) {
                            importText = ""
                            showImportDialog = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BlueGuardColors.Primary,
                        contentColor = BlueGuardColors.White
                    )
                ) {
                    Text(text = if (uiState.isImporting) "Импорт…" else "Добавить")
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !uiState.isImporting,
                    onClick = { showImportDialog = false }
                ) {
                    Text(text = "Отмена", color = BlueGuardColors.OnSurfaceVariant)
                }
            }
        )
    }
}

@Composable
private fun ProtocolChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = if (selected) BlueGuardColors.Primary else BlueGuardColors.SurfaceVariant,
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) BlueGuardColors.Primary else BlueGuardColors.SoftBorder
        )
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) BlueGuardColors.White else BlueGuardColors.OnSurfaceVariant
        )
    }
}

@Composable
private fun OptimalMediaCard(
    node: ServerNode,
    isSelected: Boolean,
    onSelect: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onSelect),
        shape = RoundedCornerShape(14.dp),
        color = if (isSelected) BlueGuardColors.SecondaryContainer else BlueGuardColors.SurfaceVariant,
        border = BorderStroke(
            width = if (isSelected) 1.5.dp else 1.dp,
            color = if (isSelected) BlueGuardColors.Primary else BlueGuardColors.Secondary
        )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(BlueGuardColors.Primary),
                contentAlignment = Alignment.Center
            ) {
                BoltGlyph()
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Оптимальный (WARP / Медиа)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = BlueGuardColors.OnBackground,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Быстрый обход блокировок для Instagram / Reels",
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MediaBadge(inverted = isSelected)
                    val pingLabel = node.pingMs?.let { "${node.protocol.wireName} · $it мс" }
                        ?: node.protocol.wireName
                    Text(
                        text = pingLabel,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = BlueGuardColors.PrimaryDark
                    )
                }
            }
        }
    }
}

@Composable
private fun MediaBadge(inverted: Boolean = false) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = if (inverted) BlueGuardColors.Background else BlueGuardColors.SecondaryContainer,
        border = BorderStroke(0.5.dp, BlueGuardColors.SoftBorder)
    ) {
        Text(
            text = "Медиа",
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = BlueGuardColors.PrimaryDark,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
private fun BoltGlyph() {
    Canvas(modifier = Modifier.size(20.dp)) {
        val w = size.width
        val h = size.height
        val path = Path().apply {
            moveTo(w * 0.58f, h * 0.08f)
            lineTo(w * 0.22f, h * 0.54f)
            lineTo(w * 0.50f, h * 0.54f)
            lineTo(w * 0.42f, h * 0.92f)
            lineTo(w * 0.78f, h * 0.44f)
            lineTo(w * 0.50f, h * 0.44f)
            close()
        }
        drawPath(path = path, color = BlueGuardColors.White, style = Fill)
    }
}

@Composable
private fun ServerCard(
    node: ServerNode,
    isSelected: Boolean,
    onSelect: () -> Unit,
    onToggleFavorite: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onSelect),
        shape = RoundedCornerShape(14.dp),
        color = if (isSelected) BlueGuardColors.SecondaryContainer.copy(alpha = 0.42f) else BlueGuardColors.SurfaceVariant,
        border = BorderStroke(
            width = if (isSelected) 1.5.dp else 1.dp,
            color = if (isSelected) BlueGuardColors.Primary else BlueGuardColors.SecondaryContainer
        )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(
                        if (isSelected) BlueGuardColors.Primary else BlueGuardColors.SecondaryContainer
                    ),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = node.countryCode.uppercase(Locale.US).take(2).ifBlank { "—" },
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = if (isSelected) BlueGuardColors.White else BlueGuardColors.OnSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = node.name.ifBlank { node.host },
                        style = MaterialTheme.typography.titleMedium,
                        color = BlueGuardColors.OnBackground,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (node.mediaReady) {
                        MediaBadge()
                    }
                }
                Spacer(modifier = Modifier.height(3.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = node.protocol.wireName,
                        style = MaterialTheme.typography.labelSmall,
                        color = BlueGuardColors.Primary
                    )
                    Text(
                        text = node.countryName.ifBlank { node.city.ifBlank { node.host } },
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    val pingText = node.pingMs?.let { "$it мс" }
                    if (pingText != null) {
                        Text(
                            text = pingText,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = BlueGuardColors.PrimaryDark
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.width(6.dp))

            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(onClick = onToggleFavorite),
                contentAlignment = Alignment.Center
            ) {
                StarGlyph(filled = node.isFavorite)
            }
        }
    }
}

@Composable
private fun StarGlyph(filled: Boolean) {
    Canvas(modifier = Modifier.size(20.dp)) {
        val cx = size.width / 2f
        val cy = size.height / 2f
        val outerR = size.minDimension * 0.45f
        val innerR = outerR * 0.45f
        val path = Path()
        for (i in 0 until 10) {
            val radius = if (i % 2 == 0) outerR else innerR
            val angle = (-90.0 + i * 36.0) * (PI / 180.0)
            val x = cx + (radius * cos(angle)).toFloat()
            val y = cy + (radius * sin(angle)).toFloat()
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        path.close()
        if (filled) {
            drawPath(path = path, color = BlueGuardColors.Primary, style = Fill)
        } else {
            drawPath(
                path = path,
                color = BlueGuardColors.Secondary,
                style = Stroke(width = 1.6.dp.toPx(), join = StrokeJoin.Round)
            )
        }
    }
}
