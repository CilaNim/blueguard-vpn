import Foundation

enum AppGroupConstants {
    static let suiteName = "group.com.blueguard.vpn"
    static let tunnelBundleIdentifier = "org.blueguard.vpn.tunnel"
    static let defaultVersionJsonURL = "https://pub-blueguard.r2.dev/version.json"
    static let memoryLimitMB: Float = 50.0
    static let defaultReconnectDelayMs: UInt64 = 3000

    // Minimal keys shared between the app and PacketTunnelExtension.
    static let activeWgConfigKey = "bg_active_wg_conf"
    static let activeServerNameKey = "bg_active_server_name"
    static let activeEndpointKey = "bg_active_endpoint"
    static let killSwitchKey = "bg_kill_switch"
    static let dnsModeKey = "bg_dns_mode"
    static let dnsServerIPKey = "bg_dns_server_ip"
    static let splitEnabledKey = "bg_split_enabled"
    static let excludedRoutesCSVKey = "bg_excluded_routes_csv"
    static let instagramOptimizationKey = "bg_instagram_opt"
    static let instagramDirectBypassKey = "bg_instagram_direct"
    static let instagramBypassDomains: [String] = [
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net"
    ]

    // App-only persistence stored in the shared group container.
    static let savedServersKey = "bg_app_servers_v1"
    static let selectedServerIDKey = "bg_app_selected_server_id"
    static let settingsKey = "bg_app_settings_v1"
    static let lastUpdateCheckKey = "bg_app_last_update_check"

    // Telemetry written by PacketTunnelExtension for lightweight dashboard polling.
    static let telemetryRssMBKey = "bg_tunnel_rss_mb"
    static let telemetryMemoryLimitMBKey = "bg_tunnel_memory_limit_mb"
    static let telemetryStatusMessageKey = "bg_tunnel_status_message"
    static let telemetryLastUpdatedKey = "bg_tunnel_last_updated"
    static let telemetryTxBytesKey = "bg_tunnel_tx_bytes"
    static let telemetryRxBytesKey = "bg_tunnel_rx_bytes"
    static let telemetryConnectedSinceKey = "bg_tunnel_connected_since"
    static let telemetryActiveEndpointKey = "bg_tunnel_active_endpoint"
}

enum ProtocolKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case wg = "WG"
    case vless = "VLESS"
    case ss = "SS"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .wg: return "WireGuard"
        case .vless: return "VLESS"
        case .ss: return "Shadowsocks"
        }
    }

    var isSupportedNatively: Bool {
        self == .wg
    }
}

enum ProtocolFilter: String, CaseIterable, Identifiable, Sendable {
    case all = "Все"
    case wg = "WG"
    case vless = "VLESS"
    case ss = "SS"

    var id: String { rawValue }

    var protocolKind: ProtocolKind? {
        switch self {
        case .all: return nil
        case .wg: return .wg
        case .vless: return .vless
        case .ss: return .ss
        }
    }
}

enum DnsMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case doh = "DoH"
    case dot = "DoT"

    var id: String { rawValue }

    var description: String {
        switch self {
        case .doh: return "DNS over HTTPS"
        case .dot: return "DNS over TLS"
        }
    }
}

enum DnsPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case cloudflare = "1.1.1.1"
    case quad9 = "9.9.9.9"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .cloudflare: return "Cloudflare (1.1.1.1)"
        case .quad9: return "Quad9 (9.9.9.9)"
        }
    }

    var dohURL: String {
        switch self {
        case .cloudflare: return "https://cloudflare-dns.com/dns-query"
        case .quad9: return "https://dns.quad9.net/dns-query"
        }
    }

    var dotServerName: String {
        switch self {
        case .cloudflare: return "cloudflare-dns.com"
        case .quad9: return "dns.quad9.net"
        }
    }
}

enum VpnConnectionState: Equatable, Sendable {
    case disconnected
    case connecting
    case connected
    case reconnecting
    case disconnecting
    case error(String)

    var title: String {
        switch self {
        case .disconnected: return "Отключено"
        case .connecting: return "Подключение..."
        case .connected: return "Защищено"
        case .reconnecting: return "Переподключение..."
        case .disconnecting: return "Отключение..."
        case .error: return "Ошибка"
        }
    }

    var subtitle: String {
        switch self {
        case .disconnected: return "Нажмите, чтобы запустить защищённый туннель"
        case .connecting: return "Устанавливается шифрованный WireGuard-канал"
        case .connected: return "Весь трафик защищён внутри туннеля"
        case .reconnecting: return "Восстановление соединения по таймеру 3 с"
        case .disconnecting: return "Завершение активной VPN-сессии"
        case .error(let message): return message
        }
    }

    var isBusy: Bool {
        switch self {
        case .connecting, .reconnecting, .disconnecting:
            return true
        case .disconnected, .connected, .error:
            return false
        }
    }

    var isConnected: Bool {
        if case .connected = self {
            return true
        }
        return false
    }
}

struct ServerProfile: Identifiable, Codable, Equatable, Sendable {
    var id: UUID
    var name: String
    var countryCode: String
    var countryName: String
    var city: String
    var host: String
    var port: Int
    var protocolKind: ProtocolKind
    var pingMs: Int?
    var isFavorite: Bool
    var mediaReady: Bool = false
    var rawConfig: String
    var importedAt: Date

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case countryCode
        case countryName
        case city
        case host
        case port
        case protocolKind
        case pingMs
        case isFavorite
        case mediaReady
        case rawConfig
        case importedAt
    }

    init(
        id: UUID,
        name: String,
        countryCode: String,
        countryName: String,
        city: String,
        host: String,
        port: Int,
        protocolKind: ProtocolKind,
        pingMs: Int? = nil,
        isFavorite: Bool = false,
        mediaReady: Bool = false,
        rawConfig: String,
        importedAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.countryCode = countryCode
        self.countryName = countryName
        self.city = city
        self.host = host
        self.port = port
        self.protocolKind = protocolKind
        self.pingMs = pingMs
        self.isFavorite = isFavorite
        self.mediaReady = mediaReady
        self.rawConfig = rawConfig
        self.importedAt = importedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        countryCode = try container.decode(String.self, forKey: .countryCode)
        countryName = try container.decode(String.self, forKey: .countryName)
        city = try container.decode(String.self, forKey: .city)
        host = try container.decode(String.self, forKey: .host)
        port = try container.decode(Int.self, forKey: .port)
        protocolKind = try container.decode(ProtocolKind.self, forKey: .protocolKind)
        pingMs = try container.decodeIfPresent(Int.self, forKey: .pingMs)
        isFavorite = try container.decodeIfPresent(Bool.self, forKey: .isFavorite) ?? false
        mediaReady = try container.decodeIfPresent(Bool.self, forKey: .mediaReady) ?? false
        rawConfig = try container.decode(String.self, forKey: .rawConfig)
        importedAt = try container.decodeIfPresent(Date.self, forKey: .importedAt) ?? Date()
    }

    var endpointDisplay: String {
        if host.contains(":") && !host.hasPrefix("[") {
            return "[\(host)]:\(port)"
        }
        return "\(host):\(port)"
    }

    var locationDisplay: String {
        let trimmedCity = city.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedCountry = countryName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedCity.isEmpty && !trimmedCountry.isEmpty {
            return "\(trimmedCountry), \(trimmedCity)"
        }
        if !trimmedCountry.isEmpty {
            return trimmedCountry
        }
        if !trimmedCity.isEmpty {
            return trimmedCity
        }
        return host
    }
}

enum WireGuardConfigParser {
    struct ParsedEndpoint: Equatable, Sendable {
        let host: String
        let port: Int
        var display: String {
            if host.contains(":") && !host.hasPrefix("[") {
                return "[\(host)]:\(port)"
            }
            return "\(host):\(port)"
        }
    }

    struct ValidationError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static func parseProfile(
        from rawConfig: String,
        fallbackName: String? = nil
    ) throws -> ServerProfile {
        let normalized = rawConfig
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard !normalized.isEmpty else {
            throw ValidationError(message: "Конфигурация WireGuard пуста.")
        }

        var section = ""
        var hasInterface = false
        var hasPeer = false
        var privateKey: String?
        var publicKey: String?
        var endpointRaw: String?

        for rawLine in normalized.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                if section == "interface" { hasInterface = true }
                if section == "peer" { hasPeer = true }
                continue
            }
            guard let eqIndex = line.firstIndex(of: "=") else { continue }
            let key = line[..<eqIndex].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: eqIndex)...].trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }

            if section == "interface" && key == "privatekey" {
                privateKey = value
            } else if section == "peer" && key == "publickey" {
                publicKey = value
            } else if section == "peer" && key == "endpoint" {
                endpointRaw = value
            }
        }

        guard hasInterface else {
            throw ValidationError(message: "Не найдена секция [Interface].")
        }
        guard privateKey != nil else {
            throw ValidationError(message: "В секции [Interface] отсутствует PrivateKey.")
        }
        guard hasPeer else {
            throw ValidationError(message: "Не найдена секция [Peer].")
        }
        guard publicKey != nil else {
            throw ValidationError(message: "В секции [Peer] отсутствует PublicKey.")
        }
        guard let endpointRaw else {
            throw ValidationError(message: "В секции [Peer] отсутствует Endpoint.")
        }
        guard let endpoint = parseEndpoint(endpointRaw) else {
            throw ValidationError(message: "Некорректный формат Endpoint: \(endpointRaw).")
        }

        let trimmedName = fallbackName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let resolvedName = trimmedName.isEmpty ? "WG \(endpoint.host)" : trimmedName

        return ServerProfile(
            id: UUID(),
            name: resolvedName,
            countryCode: "WG",
            countryName: "Пользовательский сервер",
            city: endpoint.host,
            host: endpoint.host,
            port: endpoint.port,
            protocolKind: .wg,
            pingMs: nil,
            isFavorite: false,
            rawConfig: normalized,
            importedAt: Date()
        )
    }

    static func parseEndpoint(_ raw: String) -> ParsedEndpoint? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        if value.hasPrefix("[") {
            guard let closeIdx = value.firstIndex(of: "]") else { return nil }
            let host = String(value[value.index(after: value.startIndex)..<closeIdx])
            let remainder = value[value.index(after: closeIdx)...]
            guard remainder.hasPrefix(":") else { return nil }
            let portString = String(remainder.dropFirst())
            guard let port = Int(portString), (1...65535).contains(port), !host.isEmpty else {
                return nil
            }
            return ParsedEndpoint(host: host, port: port)
        }

        guard let colonIdx = value.lastIndex(of: ":") else { return nil }
        let host = String(value[..<colonIdx]).trimmingCharacters(in: .whitespaces)
        let portString = String(value[value.index(after: colonIdx)...]).trimmingCharacters(in: .whitespaces)
        guard let port = Int(portString), (1...65535).contains(port), !host.isEmpty else {
            return nil
        }
        return ParsedEndpoint(host: host, port: port)
    }
}

struct TunnelSettings: Codable, Equatable, Sendable {
    var killSwitch: Bool = true
    var dnsMode: DnsMode = .doh
    var dnsPreset: DnsPreset = .cloudflare
    var splitTunnelingEnabled: Bool = false
    var excludedRoutesCSV: String = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
    var instagramOptimization: Bool = true
    var instagramDirectBypass: Bool = false

    enum CodingKeys: String, CodingKey {
        case killSwitch
        case dnsMode
        case dnsPreset
        case splitTunnelingEnabled
        case excludedRoutesCSV
        case instagramOptimization
        case instagramDirectBypass
    }

    init(
        killSwitch: Bool = true,
        dnsMode: DnsMode = .doh,
        dnsPreset: DnsPreset = .cloudflare,
        splitTunnelingEnabled: Bool = false,
        excludedRoutesCSV: String = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
        instagramOptimization: Bool = true,
        instagramDirectBypass: Bool = false
    ) {
        self.killSwitch = killSwitch
        self.dnsMode = dnsMode
        self.dnsPreset = dnsPreset
        self.splitTunnelingEnabled = splitTunnelingEnabled
        self.excludedRoutesCSV = excludedRoutesCSV
        self.instagramOptimization = instagramOptimization
        self.instagramDirectBypass = instagramDirectBypass
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        killSwitch = try container.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? true
        dnsMode = try container.decodeIfPresent(DnsMode.self, forKey: .dnsMode) ?? .doh
        dnsPreset = try container.decodeIfPresent(DnsPreset.self, forKey: .dnsPreset) ?? .cloudflare
        splitTunnelingEnabled = try container.decodeIfPresent(Bool.self, forKey: .splitTunnelingEnabled) ?? false
        excludedRoutesCSV = try container.decodeIfPresent(String.self, forKey: .excludedRoutesCSV)
            ?? "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
        instagramOptimization = try container.decodeIfPresent(Bool.self, forKey: .instagramOptimization) ?? true
        instagramDirectBypass = try container.decodeIfPresent(Bool.self, forKey: .instagramDirectBypass) ?? false
    }
}

struct PlatformAsset: Codable, Equatable, Sendable {
    let url: String
    let sha256: String

    var validHTTPSURL: URL? {
        guard let parsed = URL(string: url), parsed.scheme?.lowercased() == "https" else {
            return nil
        }
        return parsed
    }
}

struct VersionManifest: Codable, Equatable, Sendable {
    let versionCode: UInt32
    let versionName: String
    let changelog: String
    let android: PlatformAsset?
    let windows: PlatformAsset?
    let ios: PlatformAsset?

    enum CodingKeys: String, CodingKey {
        case versionCode = "version_code"
        case versionName = "version_name"
        case changelog
        case android
        case windows
        case ios
    }

    init(
        versionCode: UInt32,
        versionName: String,
        changelog: String = "",
        android: PlatformAsset? = nil,
        windows: PlatformAsset? = nil,
        ios: PlatformAsset? = nil
    ) {
        self.versionCode = versionCode
        self.versionName = versionName
        self.changelog = changelog
        self.android = android
        self.windows = windows
        self.ios = ios
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        versionCode = try container.decode(UInt32.self, forKey: .versionCode)
        versionName = try container.decode(String.self, forKey: .versionName)
        changelog = try container.decodeIfPresent(String.self, forKey: .changelog) ?? ""
        android = try container.decodeIfPresent(PlatformAsset.self, forKey: .android)
        windows = try container.decodeIfPresent(PlatformAsset.self, forKey: .windows)
        ios = try container.decodeIfPresent(PlatformAsset.self, forKey: .ios)
    }
}

struct TunnelTelemetry: Equatable, Sendable {
    var rssMB: Float = 0
    var memoryLimitMB: Float = AppGroupConstants.memoryLimitMB
    var statusMessage: String = ""
    var lastUpdated: Date?
    var txBytes: UInt64 = 0
    var rxBytes: UInt64 = 0
    var connectedSince: Date?
    var activeEndpoint: String = ""
}
