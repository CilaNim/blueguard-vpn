package org.blueguard.vpn.core

import androidx.annotation.Keep
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.descriptors.element
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

object NativeBridge {
    init {
        System.loadLibrary("blueguard_core")
    }

    external fun initEngine(dbPath: String): Boolean
    external fun refreshServersJson(): String
    external fun listServersJson(query: String, protocol: String): String
    external fun importConfigJson(raw: String): String
    external fun toggleFavorite(serverId: String): Boolean
    external fun startTunnelWithFd(serverId: String, tunFd: Int): String
    external fun stopTunnel(): String
    external fun getSnapshotJson(): String
    external fun getSettingsJson(): String
    external fun saveSettingsJson(settingsJson: String): Boolean
    external fun exportLogs(): String
    external fun clearLogs(): Boolean
    external fun checkForUpdateJson(
        currentVersionCode: Int,
        currentVersionName: String,
        versionUrl: String
    ): String
    external fun downloadUpdateWithProgress(
        assetUrl: String,
        expectedSha256: String,
        destDir: String,
        filename: String,
        callback: UpdateProgressCallback
    ): String
    external fun getUpdateStateJson(): String
    external fun recordInstalledVersion(versionCode: Int, versionName: String): Boolean
}

@Keep
interface UpdateProgressCallback {
    @Keep
    fun onProgress(percent: Int)
}

val BlueGuardJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    isLenient = true
    explicitNulls = false
}

@Serializable
enum class ProtocolKind(val wireName: String) {
    @SerialName("WG")
    WireGuard("WG"),

    @SerialName("VLESS")
    Vless("VLESS"),

    @SerialName("SS")
    Shadowsocks("SS"),

    @SerialName("OVPN")
    OpenVpn("OVPN")
}

@Serializable
enum class DnsProtocol {
    @SerialName("DoH")
    DoH,

    @SerialName("DoT")
    DoT
}

@Serializable
data class ServerNode(
    val id: String = "",
    val name: String = "",
    @SerialName("country_code") val countryCode: String = "",
    @SerialName("country_name") val countryName: String = "",
    val city: String = "",
    val host: String = "",
    val port: Int = 0,
    val protocol: ProtocolKind = ProtocolKind.WireGuard,
    @SerialName("ping_ms") val pingMs: Int? = null,
    @SerialName("speed_mbps") val speedMbps: Float? = null,
    @SerialName("load_pct") val loadPct: Int? = null,
    @SerialName("is_favorite") val isFavorite: Boolean = false,
    val source: String = "",
    @SerialName("raw_config") val rawConfig: String = "",
    @SerialName("public_key") val publicKey: String? = null,
    @SerialName("last_checked_unix") val lastCheckedUnix: Long = 0L,
    @SerialName("media_ready") val mediaReady: Boolean = false
)

@Serializable(with = TunnelStatusSerializer::class)
sealed interface TunnelStatus {
    data object Disconnected : TunnelStatus
    data object Connecting : TunnelStatus
    data object Connected : TunnelStatus
    data object Reconnecting : TunnelStatus
    data class Error(val detail: String) : TunnelStatus
}

object TunnelStatusSerializer : KSerializer<TunnelStatus> {
    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("TunnelStatus") {
        element<String>("state")
        element<String>("detail", isOptional = true)
    }

    override fun serialize(encoder: Encoder, value: TunnelStatus) {
        val jsonEncoder = encoder as? JsonEncoder
            ?: throw SerializationException("TunnelStatusSerializer supports JSON only")
        val obj = when (value) {
            TunnelStatus.Disconnected -> buildJsonObject { put("state", "Disconnected") }
            TunnelStatus.Connecting -> buildJsonObject { put("state", "Connecting") }
            TunnelStatus.Connected -> buildJsonObject { put("state", "Connected") }
            TunnelStatus.Reconnecting -> buildJsonObject { put("state", "Reconnecting") }
            is TunnelStatus.Error -> buildJsonObject {
                put("state", "Error")
                put("detail", value.detail)
            }
        }
        jsonEncoder.encodeJsonElement(obj)
    }

    override fun deserialize(decoder: Decoder): TunnelStatus {
        val jsonDecoder = decoder as? JsonDecoder
            ?: throw SerializationException("TunnelStatusSerializer supports JSON only")
        val element = jsonDecoder.decodeJsonElement()
        if (element is JsonPrimitive && element.isString) {
            return when (element.content) {
                "Disconnected" -> TunnelStatus.Disconnected
                "Connecting" -> TunnelStatus.Connecting
                "Connected" -> TunnelStatus.Connected
                "Reconnecting" -> TunnelStatus.Reconnecting
                else -> TunnelStatus.Error(element.content)
            }
        }
        val obj = element.jsonObject
        return when (val state = obj["state"]?.jsonPrimitive?.contentOrNull) {
            "Disconnected" -> TunnelStatus.Disconnected
            "Connecting" -> TunnelStatus.Connecting
            "Connected" -> TunnelStatus.Connected
            "Reconnecting" -> TunnelStatus.Reconnecting
            "Error" -> TunnelStatus.Error(
                obj["detail"]?.jsonPrimitive?.contentOrNull ?: "Ошибка туннеля"
            )
            else -> TunnelStatus.Error(state ?: "Неизвестное состояние")
        }
    }
}

@Serializable
data class TunnelSnapshot(
    val status: TunnelStatus = TunnelStatus.Disconnected,
    @SerialName("active_server") val activeServer: ServerNode? = null,
    @SerialName("external_ip") val externalIp: String? = null,
    @SerialName("ram_mb") val ramMb: Float = 0f,
    @SerialName("tx_bps") val txBps: Long = 0L,
    @SerialName("rx_bps") val rxBps: Long = 0L,
    @SerialName("tx_total_bytes") val txTotalBytes: Long = 0L,
    @SerialName("rx_total_bytes") val rxTotalBytes: Long = 0L,
    @SerialName("uptime_secs") val uptimeSecs: Long = 0L,
    @SerialName("kill_switch_active") val killSwitchActive: Boolean = false,
    @SerialName("dns_mode") val dnsMode: String = "DoH"
)

@Serializable
data class AppSettings(
    @SerialName("auto_connect") val autoConnect: Boolean = false,
    @SerialName("kill_switch") val killSwitch: Boolean = true,
    @SerialName("block_ipv6") val blockIpv6: Boolean = true,
    @SerialName("split_tunneling") val splitTunneling: Boolean = false,
    @SerialName("split_excluded_apps") val splitExcludedApps: List<String> = emptyList(),
    @SerialName("split_excluded_domains") val splitExcludedDomains: List<String> = emptyList(),
    @SerialName("preferred_protocol") val preferredProtocol: ProtocolKind = ProtocolKind.WireGuard,
    @SerialName("dns_primary") val dnsPrimary: String = "https://dns.adguard-dns.com/dns-query",
    @SerialName("dns_secondary") val dnsSecondary: String = "https://dns.adguard-dns.com/dns-query",
    @SerialName("dns_protocol") val dnsProtocol: DnsProtocol = DnsProtocol.DoH,
    @SerialName("instagram_optimization") val instagramOptimization: Boolean = true,
    @SerialName("instagram_direct_bypass") val instagramDirectBypass: Boolean = false
)

fun extractNativeError(rawJson: String): String? {
    if (rawJson.isBlank()) return "Пустой ответ от ядра VPN"
    return try {
        val element = BlueGuardJson.parseToJsonElement(rawJson)
        val obj = element as? JsonObject ?: return null
        obj["error"]?.jsonPrimitive?.contentOrNull
    } catch (_: Exception) {
        null
    }
}

@Serializable
data class PlatformAsset(
    val url: String,
    val sha256: String
)

@Serializable
data class VersionManifest(
    @SerialName("version_code") val versionCode: Int,
    @SerialName("version_name") val versionName: String,
    val changelog: String = "",
    val android: PlatformAsset? = null,
    val windows: PlatformAsset? = null,
    val ios: PlatformAsset? = null
)

@Serializable
data class UpdateCheckResult(
    val available: Boolean = false,
    val manifest: VersionManifest? = null,
    val error: String? = null
)

@Serializable
data class UpdateDownloadResult(
    val path: String? = null,
    val error: String? = null
)

@Serializable
data class UpdateState(
    @SerialName("current_version_code") val currentVersionCode: Int = 0,
    @SerialName("current_version_name") val currentVersionName: String = "",
    @SerialName("last_check_unix") val lastCheckUnix: Long = 0L,
    @SerialName("last_remote_version_code") val lastRemoteVersionCode: Int? = null,
    @SerialName("last_remote_version_name") val lastRemoteVersionName: String? = null
)
