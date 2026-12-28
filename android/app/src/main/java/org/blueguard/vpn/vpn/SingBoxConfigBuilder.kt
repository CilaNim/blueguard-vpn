package org.blueguard.vpn.vpn

import android.net.Uri
import android.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.blueguard.vpn.core.AppSettings
import org.blueguard.vpn.core.DnsProtocol
import org.blueguard.vpn.core.ProtocolKind
import org.blueguard.vpn.core.ServerNode

object SingBoxConfigBuilder {
    const val LOCAL_SOCKS_HOST = "127.0.0.1"
    const val LOCAL_SOCKS_PORT = 10808
    const val DEFAULT_BOOTSTRAP_DNS_IP = "94.140.14.14"
    private val IPV4_LITERAL = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun buildTProxyYaml(mtu: Int, blockIpv6: Boolean): String {
        val sb = StringBuilder()
        sb.appendLine("tunnel:")
        sb.appendLine("  name: tun0")
        sb.appendLine("  mtu: $mtu")
        sb.appendLine("  multi-queue: false")
        sb.appendLine("  ipv4: 10.8.0.2")
        if (blockIpv6) {
            sb.appendLine("  ipv6: 'fd00:4247::2'")
        }
        sb.appendLine("socks5:")
        sb.appendLine("  port: $LOCAL_SOCKS_PORT")
        sb.appendLine("  address: $LOCAL_SOCKS_HOST")
        sb.appendLine("  udp: 'udp'")
        sb.appendLine("misc:")
        sb.appendLine("  task-stack-size: 86016")
        sb.appendLine("  tcp-buffer-size: 65536")
        sb.appendLine("  max-session-count: 512")
        sb.appendLine("  connect-timeout: 10000")
        sb.appendLine("  tcp-read-write-timeout: 300000")
        sb.appendLine("  udp-read-write-timeout: 60000")
        sb.appendLine("  udp-new-timeout: 10000")
        sb.appendLine("  log-level: error")
        return sb.toString()
    }

    fun buildSingBoxConfig(
        node: ServerNode,
        settings: AppSettings,
        bootstrapDnsIp: String = DEFAULT_BOOTSTRAP_DNS_IP,
        directDnsFallback: Boolean = false,
        instagramOptimization: Boolean = settings.instagramOptimization
    ): String {
        val isWireGuard = node.protocol == ProtocolKind.WireGuard
        val isWarpNode = node.source.equals("cloudflare-warp", ignoreCase = true)
        val outboundOrEndpoint = when (node.protocol) {
            ProtocolKind.Vless -> buildVlessOutbound(node)
            ProtocolKind.Shadowsocks -> buildShadowsocksOutbound(node)
            ProtocolKind.WireGuard -> buildWireGuardEndpoint(node)
            ProtocolKind.OpenVpn -> throw IllegalArgumentException(
                "OpenVPN не поддерживается движком sing-box. Выберите VLESS, SS или WireGuard."
            )
        }

        val localDnsServer = bootstrapDnsIp.trim()
            .takeIf { IPV4_LITERAL.matches(it) }
            ?: DEFAULT_BOOTSTRAP_DNS_IP
        val remoteDnsObject = buildRemoteDnsServer(settings, directDnsFallback)

        val root = buildJsonObject {
            put(
                "log",
                buildJsonObject {
                    put("level", "warn")
                    put("timestamp", true)
                }
            )
            put(
                "dns",
                buildJsonObject {
                    put(
                        "servers",
                        buildJsonArray {
                            add(remoteDnsObject)
                            // Explicit IP-based bootstrap DNS (NEVER type: "local", broken on standalone Android libsingbox.so)
                            add(
                                buildJsonObject {
                                    put("tag", "local-dns")
                                    put("type", "udp")
                                    put("server", localDnsServer)
                                }
                            )
                        }
                    )
                    put("final", "remote-dns")
                    put("strategy", if (settings.blockIpv6) "ipv4_only" else "prefer_ipv4")
                }
            )
            put(
                "inbounds",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("type", "socks")
                            put("tag", "socks-in")
                            put("listen", LOCAL_SOCKS_HOST)
                            put("listen_port", LOCAL_SOCKS_PORT)
                        }
                    )
                }
            )
            if (isWireGuard) {
                put(
                    "endpoints",
                    buildJsonArray {
                        add(outboundOrEndpoint)
                    }
                )
            }
            put(
                "outbounds",
                buildJsonArray {
                    if (!isWireGuard) {
                        add(outboundOrEndpoint)
                    }
                    add(
                        buildJsonObject {
                            put("type", "direct")
                            put("tag", "direct")
                        }
                    )
                }
            )
            put(
                "route",
                buildJsonObject {
                    put("default_domain_resolver", "local-dns")
                    put(
                        "rules",
                        buildJsonArray {
                            // 1. Sniff TLS SNI / HTTP Host / DNS / QUIC with bounded latency for Telegram MTProto & WhatsApp (5222)
                            add(
                                buildJsonObject {
                                    put("action", "sniff")
                                    put("timeout", "150ms")
                                }
                            )
                            // 2. Hijack ALL plain DNS (port 53 unconditionally, regardless of sniff result)
                            //    plus any sniffed DNS on non-standard ports into sing-box remote-dns.
                            add(
                                buildJsonObject {
                                    put("port", buildJsonArray { add(JsonPrimitive(53)) })
                                    put("action", "hijack-dns")
                                }
                            )
                            add(
                                buildJsonObject {
                                    put("protocol", "dns")
                                    put("action", "hijack-dns")
                                }
                            )
                            // 3. Reject IPv6 BEFORE port 853 direct rule so Android Private DNS immediately
                            //    uses IPv4 (avoids ENETUNREACH -> "No access to private DNS server" on IPv4-only LTE).
                            if (settings.blockIpv6) {
                                add(
                                    buildJsonObject {
                                        put("ip_cidr", buildJsonArray { add(JsonPrimitive("::/0")) })
                                        put("action", "reject")
                                    }
                                )
                            }
                            // 4. Allow Android Private DNS (IPv4 DoT/DoQ port 853) & AdGuard IPs directly
                            //    (encrypted TLS, avoids proxy nodes that block port 853).
                            add(
                                buildJsonObject {
                                    put("ip_version", 4)
                                    put("port", buildJsonArray { add(JsonPrimitive(853)) })
                                    put("outbound", "direct")
                                }
                            )
                            add(
                                buildJsonObject {
                                    put(
                                        "ip_cidr",
                                        buildJsonArray {
                                            add(JsonPrimitive("94.140.14.14/32"))
                                            add(JsonPrimitive("94.140.15.15/32"))
                                        }
                                    )
                                    put("outbound", "direct")
                                }
                            )
                            // 5. Reject QUIC/HTTP3 (UDP:443) for TCP/VLESS/SS outbounds when Instagram optimization
                            //    is enabled so Meta/YouTube immediately switch to HTTP/2 over TCP.
                            //    Keep UDP:443 open for WireGuard / Cloudflare WARP endpoints so QUIC works natively.
                            if (instagramOptimization && !isWireGuard && !isWarpNode) {
                                add(
                                    buildJsonObject {
                                        put("network", "udp")
                                        put("port", 443)
                                        put("action", "reject")
                                    }
                                )
                            }
                            add(
                                buildJsonObject {
                                    put("ip_is_private", true)
                                    put("outbound", "direct")
                                }
                            )
                            add(
                                buildJsonObject {
                                    put("domain_suffix", buildJsonArray { add(JsonPrimitive(".kg")) })
                                    put("outbound", "direct")
                                }
                            )
                        }
                    )
                    put("final", "proxy")
                }
            )
        }
        return root.toString()
    }

    private fun buildRemoteDnsServer(
        settings: AppSettings,
        directDnsFallback: Boolean = false
    ): JsonObject {
        val raw = settings.dnsPrimary.trim().ifEmpty { "https://dns.adguard-dns.com/dns-query" }
        val lower = raw.lowercase()

        var dnsType = "udp"
        var server = "dns.adguard-dns.com"
        var serverPort: Int? = null
        var path: String? = null

        when {
            lower.startsWith("https://") -> {
                dnsType = "https"
                val uri = try {
                    Uri.parse(raw)
                } catch (_: Throwable) {
                    null
                }
                server = uri?.host?.trim()?.removePrefix("[")?.removeSuffix("]")
                    ?.takeIf { it.isNotEmpty() } ?: "dns.adguard-dns.com"
                val port = uri?.port ?: -1
                if (port in 1..65535 && port != 443) {
                    serverPort = port
                }
                path = uri?.encodedPath?.takeIf { it.isNotBlank() && it != "/" } ?: "/dns-query"
            }

            lower.startsWith("tls://") -> {
                dnsType = "tls"
                val uri = try {
                    Uri.parse(raw)
                } catch (_: Throwable) {
                    null
                }
                server = uri?.host?.trim()?.removePrefix("[")?.removeSuffix("]")
                    ?.takeIf { it.isNotEmpty() } ?: "1.1.1.1"
                val port = uri?.port ?: -1
                serverPort = if (port in 1..65535) port else 853
            }

            else -> {
                val parsed = parseHostOptionalPort(raw)
                server = parsed.first.ifEmpty { DEFAULT_BOOTSTRAP_DNS_IP }
                val port = parsed.second
                val isDoT = settings.dnsProtocol == DnsProtocol.DoT || port == 853
                if (isDoT) {
                    dnsType = "tls"
                    serverPort = if (port != null && port in 1..65535) port else 853
                } else {
                    dnsType = "udp"
                    if (port != null && port in 1..65535 && port != 53) {
                        serverPort = port
                    }
                }
            }
        }

        // Map well-known DoH/DoT hostnames directly to their verified IP + TLS SNI
        // so encrypted DNS works with ZERO UDP:53 bootstrap dependency (prevents DNS deadlocks).
        val lowerServer = server.lowercase()
        var tlsServerName: String? = null
        if (dnsType == "https" || dnsType == "tls") {
            when {
                lowerServer == "dns.adguard-dns.com" || lowerServer == "unfiltered.adguard-dns.com" -> {
                    tlsServerName = server
                    server = DEFAULT_BOOTSTRAP_DNS_IP
                }

                lowerServer == "cloudflare-dns.com" || lowerServer == "one.one.one.one" -> {
                    tlsServerName = server
                    server = "1.1.1.1"
                }

                lowerServer == "dns.quad9.net" -> {
                    tlsServerName = server
                    server = "9.9.9.9"
                }

                lowerServer == "dns.google" -> {
                    tlsServerName = server
                    server = "8.8.8.8"
                }
            }
        }

        val isIpLiteral = IPV4_LITERAL.matches(server) || server.contains(':')
        return buildJsonObject {
            put("tag", "remote-dns")
            put("type", dnsType)
            put("server", server)
            if (serverPort != null) {
                put("server_port", serverPort)
            }
            if (path != null) {
                put("path", path)
            }
            if (tlsServerName != null) {
                put(
                    "tls",
                    buildJsonObject {
                        put("enabled", true)
                        put("server_name", tlsServerName)
                    }
                )
            }
            // Route hijacked app DNS through the VPN server by default to prevent ISP DNS leaks & geo mismatches;
            // allow direct encrypted DoH fallback when the user enables it or auto-healing triggers.
            if (!directDnsFallback) {
                put("detour", "proxy")
            }
            if (!isIpLiteral) {
                put("domain_resolver", "local-dns")
            }
        }
    }

    private fun parseHostOptionalPort(input: String): Pair<String, Int?> {
        val trimmed = input.trim().substringBefore('/').substringBefore('?')
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket > 1) {
                val host = trimmed.substring(1, closeBracket)
                val rest = trimmed.substring(closeBracket + 1)
                val port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() else null
                return host to port
            }
        }
        val colonCount = trimmed.count { it == ':' }
        if (colonCount == 1) {
            val idx = trimmed.indexOf(':')
            val host = trimmed.substring(0, idx).trim()
            val port = trimmed.substring(idx + 1).trim().toIntOrNull()
            if (host.isNotEmpty() && port != null && port in 1..65535) {
                return host to port
            }
        }
        return trimmed to null
    }

    private fun buildVlessOutbound(node: ServerNode): JsonObject {
        val raw = node.rawConfig.trim()
        val uri = Uri.parse(raw)
        val uuid = uri.userInfo?.trim().orEmpty()
        require(uuid.isNotEmpty()) { "VLESS UUID отсутствует в конфиге сервера" }

        val server = uri.host?.trim()?.removePrefix("[")?.removeSuffix("]")
            ?.takeIf { it.isNotEmpty() } ?: node.host
        val port = if (uri.port > 0) uri.port else node.port
        require(port in 1..65535) { "Неверный порт VLESS: $port" }

        val params = mutableMapOf<String, String>()
        for (name in uri.queryParameterNames) {
            val v = uri.getQueryParameter(name)
            if (v != null) params[name.lowercase()] = v
        }

        val security = params["security"]?.lowercase().orEmpty()
        val transportType = params["type"]?.lowercase().orEmpty()
        val flow = params["flow"].orEmpty()
        val sni = params["sni"]?.takeIf { it.isNotBlank() }
            ?: params["host"]?.takeIf { it.isNotBlank() }
            ?: server
        val fp = params["fp"]?.takeIf { it.isNotBlank() } ?: "chrome"
        val pbk = params["pbk"].orEmpty()
        val sid = params["sid"].orEmpty()
        val path = params["path"]?.takeIf { it.isNotBlank() } ?: "/"
        val hostHeader = params["host"]?.takeIf { it.isNotBlank() } ?: sni
        val alpnList = params["alpn"]
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()

        return buildJsonObject {
            put("type", "vless")
            put("tag", "proxy")
            put("server", server)
            put("server_port", port)
            put("uuid", uuid)
            put("connect_timeout", "10s")
            put("tcp_keep_alive", "120s")
            put("tcp_keep_alive_interval", "45s")
            put("udp_fragment", true)
            if (flow.isNotBlank()) {
                put("flow", flow)
            }
            if (security == "tls" || security == "reality") {
                put(
                    "tls",
                    buildJsonObject {
                        put("enabled", true)
                        put("server_name", sni)
                        if (alpnList.isNotEmpty()) {
                            put(
                                "alpn",
                                JsonArray(alpnList.map { JsonPrimitive(it) })
                            )
                        }
                        put(
                            "utls",
                            buildJsonObject {
                                put("enabled", true)
                                put("fingerprint", fp)
                            }
                        )
                        if (security == "reality") {
                            require(pbk.isNotBlank()) { "VLESS Reality: отсутствует public_key (pbk)" }
                            put(
                                "reality",
                                buildJsonObject {
                                    put("enabled", true)
                                    put("public_key", pbk)
                                    put("short_id", sid)
                                }
                            )
                        }
                    }
                )
            }
            when (transportType) {
                "ws" -> {
                    put(
                        "transport",
                        buildJsonObject {
                            put("type", "ws")
                            put("path", path)
                            put(
                                "headers",
                                buildJsonObject {
                                    put("Host", hostHeader)
                                }
                            )
                        }
                    )
                }

                "grpc" -> {
                    val serviceName = params["servicename"] ?: params["path"].orEmpty()
                    put(
                        "transport",
                        buildJsonObject {
                            put("type", "grpc")
                            put("service_name", serviceName)
                        }
                    )
                }

                "http" -> {
                    put(
                        "transport",
                        buildJsonObject {
                            put("type", "http")
                            put("path", path)
                            put("host", buildJsonArray { add(JsonPrimitive(hostHeader)) })
                        }
                    )
                }

                "xhttp", "splithttp" -> {
                    throw IllegalArgumentException(
                        "Транспорт xhttp/splithttp (Xray) не поддерживается sing-box. Выберите WS/Reality/SS или WireGuard."
                    )
                }
            }
        }
    }

    private fun buildShadowsocksOutbound(node: ServerNode): JsonObject {
        val raw = node.rawConfig.trim()
        require(raw.startsWith("ss://", ignoreCase = true)) { "Неверный формат Shadowsocks URI" }
        val withoutScheme = raw.substring(5)
        val noFragment = withoutScheme.substringBefore('#')
        val authority = noFragment.substringBefore('?').trimEnd('/')

        val method: String
        val password: String
        val server: String
        val port: Int

        if (authority.contains('@')) {
            val userinfo = authority.substringBeforeLast('@')
            val hostport = authority.substringAfterLast('@')
            val decoded = decodeBase64Flexible(userinfo) ?: userinfo
            val sep = decoded.indexOf(':')
            require(sep > 0) { "Неверные данные авторизации Shadowsocks" }
            method = decoded.substring(0, sep).trim()
            password = decoded.substring(sep + 1)
            val hp = splitHostPort(hostport)
            server = hp.first
            port = hp.second
        } else {
            val decoded = decodeBase64Flexible(authority)
                ?: throw IllegalArgumentException("Ошибка декодирования Shadowsocks base64")
            val creds = decoded.substringBeforeLast('@')
            val hostport = decoded.substringAfterLast('@')
            val sep = creds.indexOf(':')
            require(sep > 0) { "Неверные данные авторизации Shadowsocks" }
            method = creds.substring(0, sep).trim()
            password = creds.substring(sep + 1)
            val hp = splitHostPort(hostport)
            server = hp.first
            port = hp.second
        }

        require(method.isNotEmpty() && password.isNotEmpty()) { "Неверные данные авторизации Shadowsocks" }
        return buildJsonObject {
            put("type", "shadowsocks")
            put("tag", "proxy")
            put("server", server)
            put("server_port", port)
            put("method", method)
            put("password", password)
            put("connect_timeout", "10s")
            put("tcp_keep_alive", "120s")
            put("tcp_keep_alive_interval", "45s")
            put("udp_fragment", true)
        }
    }

    private fun buildWireGuardEndpoint(node: ServerNode): JsonObject {
        var section = ""
        var privKey = ""
        var pubKey = ""
        var psk = ""
        var address = "10.0.0.2/32"
        var endpoint = "${node.host}:${node.port}"
        var mtu = 1280
        var keepAlive = 0

        for (rawLine in node.rawConfig.lines()) {
            val line = rawLine.substringBefore('#').substringBefore(';').trim()
            if (line.isEmpty()) continue
            if (line.equals("[Interface]", ignoreCase = true)) {
                section = "interface"
                continue
            }
            if (line.equals("[Peer]", ignoreCase = true)) {
                section = "peer"
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val k = line.substring(0, eq).trim().lowercase()
            val v = line.substring(eq + 1).trim()
            when (section to k) {
                "interface" to "privatekey" -> privKey = v
                "interface" to "address" -> address = v.split(",").first().trim()
                "interface" to "mtu" -> mtu = v.toIntOrNull() ?: mtu
                "peer" to "publickey" -> pubKey = v
                "peer" to "presharedkey" -> psk = v
                "peer" to "endpoint" -> endpoint = v
                "peer" to "persistentkeepalive" -> keepAlive = v.toIntOrNull()?.coerceAtLeast(0) ?: keepAlive
            }
        }
        require(privKey.isNotBlank()) { "WireGuard PrivateKey отсутствует в конфиге сервера" }
        require(pubKey.isNotBlank()) { "WireGuard PublicKey отсутствует в конфиге сервера" }
        val hp = splitHostPort(endpoint)
        return buildJsonObject {
            put("type", "wireguard")
            put("tag", "proxy")
            put("address", buildJsonArray { add(JsonPrimitive(address)) })
            put("private_key", privKey)
            put("mtu", mtu)
            put(
                "peers",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("address", hp.first)
                            put("port", hp.second)
                            put("public_key", pubKey)
                            if (psk.isNotBlank()) put("pre_shared_key", psk)
                            if (keepAlive > 0) put("persistent_keepalive_interval", keepAlive)
                            put("allowed_ips", buildJsonArray { add(JsonPrimitive("0.0.0.0/0")) })
                        }
                    )
                }
            )
        }
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        val trimmed = hostPort.trim()
        return if (trimmed.startsWith("[")) {
            val endBracket = trimmed.indexOf("]:")
            require(endBracket > 0) { "Неверный IPv6 endpoint: $trimmed" }
            val host = trimmed.substring(1, endBracket)
            val port = trimmed.substring(endBracket + 2).toIntOrNull()
            require(port != null && port in 1..65535) { "Неверный порт IPv6 endpoint: $trimmed" }
            host to port
        } else {
            val colon = trimmed.lastIndexOf(':')
            require(colon > 0) { "Неверный endpoint: $trimmed" }
            val host = trimmed.substring(0, colon)
            val port = trimmed.substring(colon + 1).toIntOrNull()
            require(port != null && port in 1..65535) { "Неверный порт endpoint: $trimmed" }
            host to port
        }
    }

    private fun decodeBase64Flexible(input: String): String? {
        val compact = input.filterNot { it.isWhitespace() }
        val flags = listOf(
            Base64.DEFAULT,
            Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP
        )
        for (f in flags) {
            try {
                val bytes = Base64.decode(compact, f)
                val s = String(bytes, Charsets.UTF_8)
                if (s.contains(':')) return s
            } catch (_: IllegalArgumentException) {
            }
        }
        return null
    }
}
