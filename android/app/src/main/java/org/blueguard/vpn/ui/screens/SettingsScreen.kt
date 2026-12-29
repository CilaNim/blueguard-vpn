package org.blueguard.vpn.ui.screens

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.blueguard.vpn.BuildConfig
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.AppUpdater
import org.blueguard.vpn.core.DnsProtocol
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.SettingsBackup
import org.blueguard.vpn.core.TunnelStatus
import org.blueguard.vpn.ui.VpnUiState
import org.blueguard.vpn.ui.theme.BlueGuardColors
import org.blueguard.vpn.vpn.BlueGuardVpnService
import org.blueguard.vpn.vpn.PaymentApps
import org.blueguard.vpn.vpn.VpnRuntimeState

@Composable
fun SettingsScreen(
    uiState: VpnUiState,
    onUpdateSettings: ((AppSettings) -> AppSettings) -> Unit,
    onSaveDns: (DnsProtocol, String, String) -> Unit,
    onSaveSplitRules: (String, String) -> Unit,
    onExportLogs: () -> Unit,
    onDismissLogs: () -> Unit,
    onClearLogs: () -> Unit,
    onDismissError: () -> Unit,
    onDismissInfo: () -> Unit,
    onCheckUpdates: () -> Unit = {},
    onDownloadUpdate: () -> Unit = {},
    onInstallUpdate: () -> Unit = {},
    onSetInstagramOptimization: ((Boolean, Context) -> Unit)? = null,
    onSetInstagramDirectBypass: ((Boolean, Context) -> Unit)? = null,
    onReloadSplitTunnel: ((Context) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val settings = uiState.settings
    var appsInput by remember { mutableStateOf(settings.splitExcludedApps.joinToString("\n")) }
    var domainsInput by remember { mutableStateOf(settings.splitExcludedDomains.joinToString("\n")) }
    var dnsPrimaryInput by remember { mutableStateOf(settings.dnsPrimary) }
    var dnsSecondaryInput by remember { mutableStateOf(settings.dnsSecondary) }
    var dnsProtocolDraft by remember { mutableStateOf(settings.dnsProtocol) }

    LaunchedEffect(settings.dnsPrimary, settings.dnsSecondary, settings.dnsProtocol) {
        dnsPrimaryInput = settings.dnsPrimary
        dnsSecondaryInput = settings.dnsSecondary
        dnsProtocolDraft = settings.dnsProtocol
    }

    LaunchedEffect(settings.splitExcludedApps, settings.splitExcludedDomains) {
        appsInput = settings.splitExcludedApps.joinToString("\n")
        domainsInput = settings.splitExcludedDomains.joinToString("\n")
    }

    val clipboardManager = LocalClipboardManager.current

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(BlueGuardColors.Background),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text(
                text = "Настройки",
                style = MaterialTheme.typography.headlineSmall,
                color = BlueGuardColors.OnBackground
            )
        }

        if (!uiState.errorMessage.isNullOrBlank()) {
            item {
                ErrorBanner(message = uiState.errorMessage, onDismiss = onDismissError)
            }
        } else if (!uiState.infoMessage.isNullOrBlank()) {
            item {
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
        }

        item {
            val ctx = LocalContext.current
            SettingsCard(title = "Подключение и защита") {
                ToggleRow(
                    title = "Оптимизация для Instagram и медиа",
                    subtitle = "MTU 1280, MSS 1240, фильтр AAAA на IPv4, умный сброс UDP:443 и приоритет WARP / media_ready",
                    checked = settings.instagramOptimization,
                    onCheckedChange = { checked ->
                        val appCtx = ctx.applicationContext
                        if (onSetInstagramOptimization != null) {
                            onSetInstagramOptimization(checked, appCtx)
                        } else {
                            onUpdateSettings { it.copy(instagramOptimization = checked) }
                            if (onReloadSplitTunnel != null) {
                                onReloadSplitTunnel(appCtx)
                            } else {
                                defaultReloadSplitTunnel(appCtx)
                            }
                        }
                    }
                )
                BlueDivider()
                ToggleRow(
                    title = "Прямой доступ для Instagram (Без VPN)",
                    subtitle = "Приложение com.instagram.android идёт напрямую мимо VPN без обрыва туннеля",
                    checked = settings.instagramDirectBypass,
                    onCheckedChange = { checked ->
                        val appCtx = ctx.applicationContext
                        if (onSetInstagramDirectBypass != null) {
                            onSetInstagramDirectBypass(checked, appCtx)
                        } else {
                            onUpdateSettings { it.copy(instagramDirectBypass = checked) }
                            if (onReloadSplitTunnel != null) {
                                onReloadSplitTunnel(appCtx)
                            } else {
                                defaultReloadSplitTunnel(appCtx)
                            }
                        }
                    }
                )
                BlueDivider()
                ToggleRow(
                    title = "Автоподключение при старте",
                    subtitle = "Поднимать туннель к выбранному серверу при открытии",
                    checked = settings.autoConnect,
                    onCheckedChange = { checked ->
                        onUpdateSettings { it.copy(autoConnect = checked) }
                    }
                )
                BlueDivider()
                ToggleRow(
                    title = "Kill Switch",
                    subtitle = "Блокировать трафик мимо VPN через системный режим VpnService",
                    checked = settings.killSwitch,
                    onCheckedChange = { checked ->
                        onUpdateSettings { it.copy(killSwitch = checked) }
                    }
                )
                BlueDivider()
                ToggleRow(
                    title = "Блокировка IPv6-утечек",
                    subtitle = "Направлять весь IPv6-трафик внутрь туннеля",
                    checked = settings.blockIpv6,
                    onCheckedChange = { checked ->
                        onUpdateSettings { it.copy(blockIpv6 = checked) }
                    }
                )
                BlueDivider()
                ToggleRow(
                    title = "Split Tunneling",
                    subtitle = "Исключать выбранные приложения и домены из туннеля",
                    checked = settings.splitTunneling,
                    onCheckedChange = { checked ->
                        onUpdateSettings { it.copy(splitTunneling = checked) }
                    }
                )

                if (settings.splitTunneling) {
                    Spacer(modifier = Modifier.height(10.dp))
                    SettingsTextField(
                        value = appsInput,
                        onValueChange = { appsInput = it },
                        label = "Исключённые приложения (пакеты)",
                        placeholder = "org.example.bank",
                        singleLine = false
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    SettingsTextField(
                        value = domainsInput,
                        onValueChange = { domainsInput = it },
                        label = "Исключённые домены",
                        placeholder = "example.local, lan",
                        singleLine = false
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = { onSaveSplitRules(appsInput, domainsInput) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = BlueGuardColors.Primary,
                            contentColor = BlueGuardColors.White
                        )
                    ) {
                        Text(text = "Сохранить исключения")
                    }
                }
            }
        }

        item {
            SettingsCard(title = "Предпочтительный протокол") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ProtocolKind.entries.forEach { proto ->
                        val selected = settings.preferredProtocol == proto
                        SegmentOption(
                            label = proto.wireName,
                            selected = selected,
                            onClick = {
                                onUpdateSettings { it.copy(preferredProtocol = proto) }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        item {
            SettingsCard(title = "Зашифрованный DNS") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    DnsProtocol.entries.forEach { dnsProto ->
                        SegmentOption(
                            label = dnsProto.name,
                            selected = dnsProtocolDraft == dnsProto,
                            onClick = {
                                dnsProtocolDraft = dnsProto
                                if (dnsProto == DnsProtocol.DoH && !dnsPrimaryInput.startsWith("https://")) {
                                    dnsPrimaryInput = "https://1.1.1.1/dns-query"
                                    dnsSecondaryInput = "https://dns.quad9.net/dns-query"
                                } else if (dnsProto == DnsProtocol.DoT && dnsPrimaryInput.startsWith("https://")) {
                                    dnsPrimaryInput = "1.1.1.1:853"
                                    dnsSecondaryInput = "9.9.9.9:853"
                                }
                            },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                SettingsTextField(
                    value = dnsPrimaryInput,
                    onValueChange = { dnsPrimaryInput = it },
                    label = "Основной DNS",
                    placeholder = if (dnsProtocolDraft == DnsProtocol.DoH) {
                        "https://1.1.1.1/dns-query"
                    } else {
                        "1.1.1.1:853"
                    },
                    singleLine = true
                )
                Spacer(modifier = Modifier.height(8.dp))
                SettingsTextField(
                    value = dnsSecondaryInput,
                    onValueChange = { dnsSecondaryInput = it },
                    label = "Резервный DNS",
                    placeholder = if (dnsProtocolDraft == DnsProtocol.DoH) {
                        "https://dns.quad9.net/dns-query"
                    } else {
                        "9.9.9.9:853"
                    },
                    singleLine = true
                )
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = { onSaveDns(dnsProtocolDraft, dnsPrimaryInput, dnsSecondaryInput) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BlueGuardColors.Primary,
                        contentColor = BlueGuardColors.White
                    )
                ) {
                    Text(text = "Сохранить DNS")
                }
            }
        }

        item {
            SettingsCard(title = "Локальные логи") {
                Text(
                    text = "Хранятся только на устройстве. Без телеметрии и отправки во внешние сервисы.",
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = onExportLogs,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = BlueGuardColors.Primary,
                            contentColor = BlueGuardColors.White
                        )
                    ) {
                        Text(text = "Экспорт логов")
                    }

                    OutlinedButton(
                        onClick = onClearLogs,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BlueGuardColors.ErrorBorder),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = BlueGuardColors.OnSurfaceVariant
                        )
                    ) {
                        Text(text = "Очистить логи")
                    }
                }
            }
        }

        item {
            val update = uiState.updateState
            val manifest = update.availableManifest
            val hasDownloadedApk = !update.downloadedApkPath.isNullOrBlank()

            SettingsCard(title = "Обновления") {
                Text(
                    text = "Текущая версия: v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                    style = MaterialTheme.typography.bodyMedium,
                    color = BlueGuardColors.OnBackground
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "Последняя проверка: ${AppUpdater.formatLastCheck(update.lastCheckUnix)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant
                )

                if (update.isChecking) {
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = BlueGuardColors.Primary,
                        trackColor = BlueGuardColors.SecondaryContainer
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Проверка обновлений…",
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.Primary
                    )
                } else if (update.isDownloading) {
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        progress = { update.downloadProgress.coerceIn(0, 100) / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = BlueGuardColors.Primary,
                        trackColor = BlueGuardColors.SecondaryContainer
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Загрузка v${manifest?.versionName.orEmpty()}: ${update.downloadProgress}%",
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.Primary
                    )
                } else if (!update.errorMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        color = BlueGuardColors.Background,
                        border = BorderStroke(1.dp, BlueGuardColors.ErrorBorder)
                    ) {
                        Text(
                            text = update.errorMessage,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = BlueGuardColors.OnSurfaceVariant
                        )
                    }
                } else if (manifest != null) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "Доступна версия v${manifest.versionName}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = BlueGuardColors.Primary
                    )
                    if (manifest.changelog.isNotBlank()) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = manifest.changelog,
                            style = MaterialTheme.typography.bodySmall,
                            color = BlueGuardColors.OnSurfaceVariant
                        )
                    }
                } else if (!update.upToDateMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = update.upToDateMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.Primary
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                if (manifest != null && !update.isDownloading) {
                    Button(
                        onClick = if (hasDownloadedApk) onInstallUpdate else onDownloadUpdate,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = BlueGuardColors.Primary,
                            contentColor = BlueGuardColors.White
                        )
                    ) {
                        Text(
                            text = if (hasDownloadedApk) {
                                "Установить APK"
                            } else {
                                "Скачать и установить"
                            }
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onCheckUpdates,
                        enabled = uiState.engineReady && !update.isChecking,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BlueGuardColors.Primary),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = BlueGuardColors.Primary
                        )
                    ) {
                        Text(text = "Проверить обновления")
                    }
                } else {
                    Button(
                        onClick = onCheckUpdates,
                        enabled = uiState.engineReady && !update.isChecking && !update.isDownloading,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = BlueGuardColors.Primary,
                            contentColor = BlueGuardColors.White
                        )
                    ) {
                        Text(text = "Проверить обновления")
                    }
                }
            }
        }

        item {
            val ctx = LocalContext.current
            val lifecycleOwner = LocalLifecycleOwner.current
            var usageGranted by remember { mutableStateOf(PaymentApps.hasUsageStatsPermission(ctx)) }
            var autoPauseEnabled by remember { mutableStateOf(PaymentApps.isAutoPauseEnabled(ctx)) }
            var directDnsFallback by remember { mutableStateOf(PaymentApps.isDirectDnsFallbackEnabled(ctx)) }
            var selectedApps by remember { mutableStateOf(PaymentApps.getSelectedBypassApps(ctx)) }
            var showAppPicker by remember { mutableStateOf(false) }

            DisposableEffect(lifecycleOwner, ctx) {
                val observer = LifecycleEventObserver { _, event ->
                    if (event == Lifecycle.Event.ON_RESUME) {
                        usageGranted = PaymentApps.hasUsageStatsPermission(ctx)
                        selectedApps = PaymentApps.getSelectedBypassApps(ctx)
                    }
                }
                lifecycleOwner.lifecycle.addObserver(observer)
                onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
            }

            SettingsCard(title = "Приложения без VPN и автопауза") {
                ToggleRow(
                    title = "Автопауза VPN в выбранных приложениях",
                    subtitle = "По умолчанию выключено: выбранные приложения мгновенно идут мимо VPN (Split Tunneling) без обрыва туннеля. Если включить — VPN будет полностью ставиться на паузу при входе в них.",
                    checked = autoPauseEnabled,
                    onCheckedChange = { checked ->
                        autoPauseEnabled = checked
                        PaymentApps.setAutoPauseEnabled(ctx, checked)
                    }
                )
                Spacer(modifier = Modifier.height(10.dp))
                Button(
                    onClick = { showAppPicker = true },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BlueGuardColors.Primary,
                        contentColor = BlueGuardColors.White
                    )
                ) {
                    Text(text = "Выбрать приложения (${selectedApps.size})")
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { PaymentApps.openUsageStatsSettings(ctx) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BlueGuardColors.Primary),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = BlueGuardColors.Primary
                    )
                ) {
                    Text(
                        text = if (usageGranted) {
                            "Доступ выдан · Открыть настройки"
                        } else {
                            "Разрешить отслеживание приложений"
                        }
                    )
                }
                if (!usageGranted) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Если переключатель серый (Android 13+/HyperOS): Настройки → Приложения → BlueGuard VPN → ⋮ → Разрешить ограниченные настройки.",
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnSurfaceVariant
                    )
                }
                BlueDivider()
                ToggleRow(
                    title = "Прямой DoH DNS (резервный режим)",
                    subtitle = "Включи, если сайты бесконечно грузятся: отправляет AdGuard DoH напрямую по TLS мимо прокси",
                    checked = directDnsFallback,
                    onCheckedChange = { checked ->
                        directDnsFallback = checked
                        PaymentApps.setDirectDnsFallbackEnabled(ctx, checked)
                    }
                )
            }

            if (showAppPicker) {
                AppPickerDialog(
                    initialSelected = selectedApps,
                    onDismiss = { showAppPicker = false },
                    onSave = { updated ->
                        PaymentApps.saveSelectedBypassApps(ctx, updated)
                        selectedApps = updated
                        showAppPicker = false
                    }
                )
            }
        }

        item {
            val ctx = LocalContext.current
            var showRestoreDialog by remember { mutableStateOf(false) }
            var restoreText by remember { mutableStateOf("") }
            var backupStatus by remember { mutableStateOf<String?>(null) }

            SettingsCard(title = "Резервная копия настроек") {
                Text(
                    text = "Сохраняет выбранные приложения, настройки DNS и импортированные серверы (включая WARP/VLESS) в буфер обмена.",
                    style = MaterialTheme.typography.bodySmall,
                    color = BlueGuardColors.OnSurfaceVariant
                )
                if (!backupStatus.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = backupStatus!!,
                        style = MaterialTheme.typography.labelSmall,
                        color = BlueGuardColors.Primary
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = {
                            val json = SettingsBackup.exportJson(
                                ctx,
                                settings,
                                uiState.allServersSnapshot.ifEmpty { uiState.servers }
                            )
                            clipboardManager.setText(AnnotatedString(json))
                            backupStatus = "Копия скопирована в буфер обмена"
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = BlueGuardColors.Primary,
                            contentColor = BlueGuardColors.White
                        )
                    ) {
                        Text(text = "Экспорт")
                    }

                    OutlinedButton(
                        onClick = {
                            restoreText = clipboardManager.getText()?.text.orEmpty()
                            showRestoreDialog = true
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BlueGuardColors.Primary),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = BlueGuardColors.Primary
                        )
                    ) {
                        Text(text = "Импорт")
                    }
                }
            }

            if (showRestoreDialog) {
                AlertDialog(
                    onDismissRequest = { showRestoreDialog = false },
                    containerColor = BlueGuardColors.Background,
                    titleContentColor = BlueGuardColors.OnBackground,
                    title = { Text(text = "Восстановление настроек") },
                    text = {
                        SettingsTextField(
                            value = restoreText,
                            onValueChange = { restoreText = it },
                            label = "JSON резервной копии",
                            placeholder = "{\"version\":1,...}",
                            singleLine = false
                        )
                    },
                    confirmButton = {
                        Button(
                            onClick = {
                                val res = SettingsBackup.importJson(ctx, restoreText) { restored ->
                                    onUpdateSettings { restored }
                                }
                                backupStatus = res.getOrElse { it.message ?: "Ошибка импорта" }
                                showRestoreDialog = false
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = BlueGuardColors.Primary,
                                contentColor = BlueGuardColors.White
                            )
                        ) {
                            Text(text = "Восстановить")
                        }
                    },
                    dismissButton = {
                        TextButton(onClick = { showRestoreDialog = false }) {
                            Text(text = "Отмена", color = BlueGuardColors.OnSurfaceVariant)
                        }
                    }
                )
            }
        }
    }

    val logs = uiState.exportedLogs
    if (logs != null) {
        AlertDialog(
            onDismissRequest = onDismissLogs,
            containerColor = BlueGuardColors.Background,
            titleContentColor = BlueGuardColors.OnBackground,
            title = { Text(text = "Локальные логи") },
            text = {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp),
                    shape = RoundedCornerShape(10.dp),
                    color = BlueGuardColors.SurfaceVariant,
                    border = BorderStroke(1.dp, BlueGuardColors.SecondaryContainer)
                ) {
                    Text(
                        text = logs,
                        modifier = Modifier
                            .padding(10.dp)
                            .verticalScroll(rememberScrollState()),
                        style = MaterialTheme.typography.bodySmall,
                        color = BlueGuardColors.OnBackground
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(logs))
                        onDismissLogs()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BlueGuardColors.Primary,
                        contentColor = BlueGuardColors.White
                    )
                ) {
                    Text(text = "Скопировать")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissLogs) {
                    Text(text = "Закрыть", color = BlueGuardColors.OnSurfaceVariant)
                }
            }
        )
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = BlueGuardColors.SurfaceVariant,
        border = BorderStroke(1.dp, BlueGuardColors.SecondaryContainer)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = BlueGuardColors.OnSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            content()
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                color = BlueGuardColors.OnBackground
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = BlueGuardColors.OnSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = BlueGuardColors.White,
                checkedTrackColor = BlueGuardColors.Primary,
                checkedBorderColor = BlueGuardColors.Primary,
                uncheckedThumbColor = BlueGuardColors.Primary,
                uncheckedTrackColor = BlueGuardColors.Background,
                uncheckedBorderColor = BlueGuardColors.SoftBorder
            )
        )
    }
}

@Composable
private fun SegmentOption(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = if (selected) BlueGuardColors.Primary else BlueGuardColors.Background,
        border = BorderStroke(
            width = 1.dp,
            color = if (selected) BlueGuardColors.Primary else BlueGuardColors.SoftBorder
        )
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(vertical = 8.dp),
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) BlueGuardColors.White else BlueGuardColors.OnSurfaceVariant,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center
        )
    }
}

@Composable
private fun SettingsTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    singleLine: Boolean
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth(),
        singleLine = singleLine,
        minLines = if (singleLine) 1 else 2,
        maxLines = if (singleLine) 1 else 4,
        shape = RoundedCornerShape(10.dp),
        label = { Text(text = label, color = BlueGuardColors.OnSurfaceVariant) },
        placeholder = { Text(text = placeholder, color = BlueGuardColors.SubtleBlue) },
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = BlueGuardColors.Primary,
            unfocusedBorderColor = BlueGuardColors.SoftBorder,
            focusedContainerColor = BlueGuardColors.Background,
            unfocusedContainerColor = BlueGuardColors.Background,
            focusedTextColor = BlueGuardColors.OnBackground,
            unfocusedTextColor = BlueGuardColors.OnBackground,
            cursorColor = BlueGuardColors.Primary
        )
    )
}

@Composable
private fun BlueDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(vertical = 6.dp),
        thickness = 1.dp,
        color = BlueGuardColors.SecondaryContainer
    )
}

private fun defaultReloadSplitTunnel(context: Context) {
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
