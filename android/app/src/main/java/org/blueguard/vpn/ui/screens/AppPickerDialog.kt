package org.blueguard.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.blueguard.vpn.ui.theme.BlueGuardColors
import org.blueguard.vpn.vpn.InstalledAppItem
import org.blueguard.vpn.vpn.PaymentApps

@Composable
fun AppPickerDialog(
    initialSelected: Set<String>,
    onDismiss: () -> Unit,
    onSave: (Set<String>) -> Unit
) {
    val ctx = LocalContext.current
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var isLoading by remember { mutableStateOf(true) }
    var search by remember { mutableStateOf("") }
    var filterTab by remember { mutableIntStateOf(0) } // 0=Все, 1=Выбранные, 2=Банки/оплата
    var selected by remember { mutableStateOf(initialSelected) }

    LaunchedEffect(ctx) {
        apps = withContext(Dispatchers.IO) {
            PaymentApps.loadInstalledApps(ctx)
        }
        isLoading = false
    }

    val filtered = remember(apps, search, filterTab, selected) {
        val q = search.trim().lowercase()
        apps.filter { item ->
            val tabOk = when (filterTab) {
                1 -> item.packageName in selected
                2 -> item.isSuggestedPayment
                else -> true
            }
            if (!tabOk) return@filter false
            if (q.isEmpty()) return@filter true
            item.label.lowercase().contains(q) || item.packageName.lowercase().contains(q)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = BlueGuardColors.Background,
        titleContentColor = BlueGuardColors.OnBackground,
        title = {
            Column {
                Text(text = "Выбор приложений")
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Выбрано: ${selected.size} · VPN отключается при входе в них",
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant
                )
            }
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    shape = RoundedCornerShape(10.dp),
                    placeholder = {
                        Text(
                            text = "Поиск по названию или пакету",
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

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    PickerChip(
                        label = "Все",
                        selected = filterTab == 0,
                        onClick = { filterTab = 0 },
                        modifier = Modifier.weight(1f)
                    )
                    PickerChip(
                        label = "Выбр. (${selected.size})",
                        selected = filterTab == 1,
                        onClick = { filterTab = 1 },
                        modifier = Modifier.weight(1f)
                    )
                    PickerChip(
                        label = "Банки",
                        selected = filterTab == 2,
                        onClick = { filterTab = 2 },
                        modifier = Modifier.weight(1f)
                    )
                }

                Spacer(modifier = Modifier.height(8.dp))

                when {
                    isLoading -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Загрузка списка приложений…",
                                style = MaterialTheme.typography.bodySmall,
                                color = BlueGuardColors.OnSurfaceVariant
                            )
                        }
                    }

                    filtered.isEmpty() -> {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(220.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Ничего не найдено",
                                style = MaterialTheme.typography.bodySmall,
                                color = BlueGuardColors.OnSurfaceVariant
                            )
                        }
                    }

                    else -> {
                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 180.dp, max = 320.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            items(filtered, key = { it.packageName }) { item ->
                                val isChecked = item.packageName in selected
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable {
                                            selected = if (isChecked) {
                                                selected - item.packageName
                                            } else {
                                                selected + item.packageName
                                            }
                                        },
                                    shape = RoundedCornerShape(10.dp),
                                    color = if (isChecked) {
                                        BlueGuardColors.SecondaryContainer.copy(alpha = 0.45f)
                                    } else {
                                        BlueGuardColors.SurfaceVariant
                                    },
                                    border = BorderStroke(
                                        1.dp,
                                        if (isChecked) BlueGuardColors.Primary else BlueGuardColors.SecondaryContainer
                                    )
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 8.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Checkbox(
                                            checked = isChecked,
                                            onCheckedChange = { checked ->
                                                selected = if (checked) {
                                                    selected + item.packageName
                                                } else {
                                                    selected - item.packageName
                                                }
                                            },
                                            colors = CheckboxDefaults.colors(
                                                checkedColor = BlueGuardColors.Primary,
                                                uncheckedColor = BlueGuardColors.Secondary,
                                                checkmarkColor = BlueGuardColors.White
                                            )
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = item.label,
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Medium,
                                                color = BlueGuardColors.OnBackground,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = item.packageName,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = BlueGuardColors.SubtleBlue,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(selected) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = BlueGuardColors.Primary,
                    contentColor = BlueGuardColors.White
                )
            ) {
                Text(text = "Сохранить (${selected.size})")
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (selected.isNotEmpty()) {
                    TextButton(onClick = { selected = emptySet() }) {
                        Text(text = "Сбросить", color = BlueGuardColors.Primary)
                    }
                }
                TextButton(onClick = onDismiss) {
                    Text(text = "Отмена", color = BlueGuardColors.OnSurfaceVariant)
                }
            }
        }
    )
}

@Composable
private fun PickerChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(8.dp),
        color = if (selected) BlueGuardColors.Primary else BlueGuardColors.SurfaceVariant,
        border = BorderStroke(
            1.dp,
            if (selected) BlueGuardColors.Primary else BlueGuardColors.SoftBorder
        )
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 6.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = if (selected) BlueGuardColors.White else BlueGuardColors.OnSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
