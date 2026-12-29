import Combine
import Foundation
import NetworkExtension
import os
#if canImport(UIKit)
import UIKit
#endif

@MainActor
final class VpnManager: ObservableObject {
    @Published private(set) var connectionState: VpnConnectionState = .disconnected
    @Published private(set) var servers: [ServerProfile] = []
    @Published var selectedServerID: UUID?
    @Published var settings: TunnelSettings = TunnelSettings()
    @Published private(set) var telemetry: TunnelTelemetry = TunnelTelemetry()
    @Published private(set) var availableUpdate: VersionManifest?
    @Published private(set) var isCheckingUpdates: Bool = false
    @Published private(set) var updateStatusText: String = "Ещё не проверялось"
    @Published private(set) var lastUpdateCheck: Date?
    @Published var alertMessage: String?

    private let logger = Logger(subsystem: "org.blueguard.vpn", category: "VpnManager")
    private let defaults: UserDefaults?
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var didEnterBackgroundObserver: NSObjectProtocol?
    private var willEnterForegroundObserver: NSObjectProtocol?
    private var telemetryTimer: Timer?
    private var isAppInForeground = true
    private var reconnectWorkItem: DispatchWorkItem?
    private var manualDisconnect = false
    private var reconnectAttempts = 0
    private let maxReconnectAttempts = 3

    var selectedServer: ServerProfile? {
        guard let selectedServerID else { return servers.first }
        return servers.first(where: { $0.id == selectedServerID }) ?? servers.first
    }

    var optimalMediaServer: ServerProfile? {
        servers.first(where: { $0.name.localizedCaseInsensitiveContains("warp") && $0.mediaReady })
            ?? servers.first(where: { $0.name.localizedCaseInsensitiveContains("warp") })
            ?? servers.first(where: { $0.mediaReady })
            ?? servers.first
    }

    var currentVersionName: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.3.7"
    }

    var currentVersionCode: UInt32 {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
           let parsed = UInt32(raw) {
            return parsed
        }
        return 23
    }

    var versionJsonURL: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "BGVersionJsonURL") as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return AppGroupConstants.defaultVersionJsonURL
    }

    var reconnectDelayMs: UInt64 {
        let fromCore = blueguard_ios_reconnect_delay_ms()
        return fromCore > 0 ? fromCore : AppGroupConstants.defaultReconnectDelayMs
    }

    init() {
        self.defaults = UserDefaults(suiteName: AppGroupConstants.suiteName)
        loadPersistedState()
        refreshTelemetry()
        observeStatusChanges()
        observeAppLifecycle()
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        if let didEnterBackgroundObserver {
            NotificationCenter.default.removeObserver(didEnterBackgroundObserver)
        }
        if let willEnterForegroundObserver {
            NotificationCenter.default.removeObserver(willEnterForegroundObserver)
        }
        telemetryTimer?.invalidate()
        reconnectWorkItem?.cancel()
    }

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == AppGroupConstants.tunnelBundleIdentifier
            }) {
                self.manager = existing
                applyNEStatus(existing.connection.status)
            } else {
                self.manager = managers.first
                if let status = managers.first?.connection.status {
                    applyNEStatus(status)
                }
            }
        } catch {
            logger.error("Failed to load VPN managers: \(error.localizedDescription, privacy: .public)")
            connectionState = .error("Не удалось загрузить профиль VPN.")
        }
        startTelemetryTimer()
    }

    func toggleConnection() async {
        switch connectionState {
        case .connected, .connecting, .reconnecting:
            disconnect()
        case .disconnected, .error:
            await connect()
        case .disconnecting:
            break
        }
    }

    func connect() async {
        guard let server = selectedServer else {
            alertMessage = "Сначала добавьте и выберите WireGuard-сервер во вкладке «Серверы»."
            return
        }
        guard server.protocolKind.isSupportedNatively else {
            alertMessage = "Нативный iOS-туннель поддерживает WireGuard (.conf). Выберите сервер с протоколом WG."
            return
        }

        manualDisconnect = false
        reconnectAttempts = 0
        cancelScheduledReconnect()
        connectionState = .connecting

        writeActiveTunnelPayload(server: server)

        do {
            let tunnelManager = try await ensureConfiguredManager(server: server)
            self.manager = tunnelManager
            try tunnelManager.connection.startVPNTunnel()
            logger.info("VPN tunnel start requested for \(server.endpointDisplay, privacy: .public)")
        } catch {
            logger.error("Failed to start VPN tunnel: \(error.localizedDescription, privacy: .public)")
            connectionState = .error("Не удалось запустить туннель: \(error.localizedDescription)")
        }
    }

    func disconnect() {
        manualDisconnect = true
        reconnectAttempts = 0
        cancelScheduledReconnect()
        guard let manager else {
            connectionState = .disconnected
            return
        }
        connectionState = .disconnecting
        manager.connection.stopVPNTunnel()
    }

    func selectServer(id: UUID) {
        selectedServerID = id
        defaults?.set(id.uuidString, forKey: AppGroupConstants.selectedServerIDKey)
        if let server = servers.first(where: { $0.id == id }), server.protocolKind == .wg {
            writeActiveTunnelPayload(server: server)
        }
    }

    @discardableResult
    func selectOptimalMediaServer() -> ServerProfile? {
        guard let server = optimalMediaServer else { return nil }
        selectServer(id: server.id)
        return server
    }

    func toggleFavorite(id: UUID) {
        guard let idx = servers.firstIndex(where: { $0.id == id }) else { return }
        servers[idx].isFavorite.toggle()
        persistServers()
    }

    func deleteServer(id: UUID) {
        servers.removeAll { $0.id == id }
        if selectedServerID == id {
            selectedServerID = servers.first?.id
            defaults?.set(selectedServerID?.uuidString, forKey: AppGroupConstants.selectedServerIDKey)
        }
        persistServers()
    }

    @discardableResult
    func importWireGuardConfig(_ rawConfig: String, name: String?) -> Result<ServerProfile, Error> {
        do {
            let profile = try WireGuardConfigParser.parseProfile(from: rawConfig, fallbackName: name)
            servers.insert(profile, at: 0)
            selectedServerID = profile.id
            persistServers()
            defaults?.set(profile.id.uuidString, forKey: AppGroupConstants.selectedServerIDKey)
            writeActiveTunnelPayload(server: profile)
            return .success(profile)
        } catch {
            return .failure(error)
        }
    }

    func persistSettingsLocally() {
        if let data = try? JSONEncoder().encode(settings) {
            defaults?.set(data, forKey: AppGroupConstants.settingsKey)
        }
        if let server = selectedServer, server.protocolKind == .wg {
            writeActiveTunnelPayload(server: server)
        }
    }

    func saveSettings() {
        persistSettingsLocally()
        Task { [weak self] in
            guard let self, let manager = self.manager, let server = self.selectedServer else { return }
            do {
                _ = try await self.configureProtocol(on: manager, server: server)
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            } catch {
                self.logger.error("Failed to sync VPN settings: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    func appendExcludedRoute(_ cidr: String) {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let existing = settings.excludedRoutesCSV
            .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == ";" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !existing.contains(trimmed) else { return }
        let updated = (existing + [trimmed]).joined(separator: ", ")
        settings.excludedRoutesCSV = updated
        saveSettings()
    }

    func checkForUpdates(manual: Bool) async {
        if !manual && connectionState.isConnected {
            return
        }
        guard !isCheckingUpdates else { return }
        isCheckingUpdates = true
        if manual {
            updateStatusText = "Проверка обновлений..."
        }
        defer { isCheckingUpdates = false }

        let versionCode = currentVersionCode
        let urlString = versionJsonURL
        let rawJSON = await Task.detached(priority: .utility) { () -> String? in
            Self.fetchUpdateJSONFromCore(currentVersionCode: versionCode, versionURL: urlString)
        }.value

        let now = Date()
        lastUpdateCheck = now
        defaults?.set(now.timeIntervalSince1970, forKey: AppGroupConstants.lastUpdateCheckKey)

        guard let rawJSON, !rawJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            updateStatusText = "Не удалось получить данные о версии."
            return
        }

        let trimmed = rawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "null" {
            availableUpdate = nil
            updateStatusText = "Установлена актуальная версия."
            return
        }

        guard let data = trimmed.data(using: .utf8) else {
            updateStatusText = "Некорректный ответ сервера обновлений."
            return
        }

        if let errorText = Self.extractErrorMessage(from: data) {
            updateStatusText = "Ошибка проверки: \(errorText)"
            return
        }

        if let available = Self.extractAvailabilityFlag(from: data), !available {
            availableUpdate = nil
            updateStatusText = "Установлена актуальная версия."
            return
        }

        guard let manifest = Self.decodeManifest(from: data) else {
            updateStatusText = "Не удалось разобрать манифест обновлений."
            return
        }

        if manifest.versionCode > currentVersionCode, manifest.ios != nil {
            availableUpdate = manifest
            updateStatusText = "Доступна версия v\(manifest.versionName)"
        } else if manifest.versionCode > currentVersionCode {
            availableUpdate = manifest
            updateStatusText = "Вышла v\(manifest.versionName) (сборка iOS ожидается)"
        } else {
            availableUpdate = nil
            updateStatusText = "Установлена актуальная версия."
        }
    }

    func refreshTelemetry() {
        let localRss = blueguard_ios_rss_mb()
        let limitFromCore = blueguard_ios_memory_limit_mb()
        let memoryLimit = limitFromCore > 0 ? limitFromCore : AppGroupConstants.memoryLimitMB

        let tunnelRss = defaults?.float(forKey: AppGroupConstants.telemetryRssMBKey) ?? 0
        let lastUpdatedUnix = defaults?.double(forKey: AppGroupConstants.telemetryLastUpdatedKey) ?? 0
        let lastUpdated = lastUpdatedUnix > 0 ? Date(timeIntervalSince1970: lastUpdatedUnix) : nil
        let isTunnelTelemetryFresh: Bool = {
            guard let lastUpdated else { return false }
            return Date().timeIntervalSince(lastUpdated) < 15.0 && tunnelRss > 0
        }()

        let txBytes = (defaults?.object(forKey: AppGroupConstants.telemetryTxBytesKey) as? NSNumber)?.uint64Value ?? 0
        let rxBytes = (defaults?.object(forKey: AppGroupConstants.telemetryRxBytesKey) as? NSNumber)?.uint64Value ?? 0
        let connectedUnix = defaults?.double(forKey: AppGroupConstants.telemetryConnectedSinceKey) ?? 0
        let connectedSince = connectedUnix > 0 ? Date(timeIntervalSince1970: connectedUnix) : nil
        let statusMessage = defaults?.string(forKey: AppGroupConstants.telemetryStatusMessageKey) ?? ""
        let activeEndpoint = defaults?.string(forKey: AppGroupConstants.telemetryActiveEndpointKey) ?? ""

        telemetry = TunnelTelemetry(
            rssMB: isTunnelTelemetryFresh ? tunnelRss : localRss,
            memoryLimitMB: memoryLimit,
            statusMessage: statusMessage,
            lastUpdated: lastUpdated,
            txBytes: txBytes,
            rxBytes: rxBytes,
            connectedSince: connectedSince,
            activeEndpoint: activeEndpoint
        )
    }

    private func loadPersistedState() {
        if let data = defaults?.data(forKey: AppGroupConstants.savedServersKey),
           let decoded = try? JSONDecoder().decode([ServerProfile].self, from: data) {
            servers = decoded
        }

        if let idString = defaults?.string(forKey: AppGroupConstants.selectedServerIDKey),
           let uuid = UUID(uuidString: idString) {
            selectedServerID = uuid
        } else {
            selectedServerID = servers.first?.id
        }

        if let settingsData = defaults?.data(forKey: AppGroupConstants.settingsKey),
           let decoded = try? JSONDecoder().decode(TunnelSettings.self, from: settingsData) {
            settings = decoded
        }

        let lastCheckUnix = defaults?.double(forKey: AppGroupConstants.lastUpdateCheckKey) ?? 0
        if lastCheckUnix > 0 {
            lastUpdateCheck = Date(timeIntervalSince1970: lastCheckUnix)
            updateStatusText = "Проверено ранее"
        }
    }

    private func persistServers() {
        if let data = try? JSONEncoder().encode(servers) {
            defaults?.set(data, forKey: AppGroupConstants.savedServersKey)
        }
    }

    private func writeActiveTunnelPayload(server: ServerProfile) {
        guard let defaults else { return }
        let effectiveExcludedCSV = Self.mergingInstagramDomains(
            into: settings.excludedRoutesCSV,
            enabled: settings.instagramDirectBypass
        )
        defaults.set(server.rawConfig, forKey: AppGroupConstants.activeWgConfigKey)
        defaults.set(server.name, forKey: AppGroupConstants.activeServerNameKey)
        defaults.set(server.endpointDisplay, forKey: AppGroupConstants.activeEndpointKey)
        defaults.set(settings.killSwitch, forKey: AppGroupConstants.killSwitchKey)
        defaults.set(settings.dnsMode.rawValue, forKey: AppGroupConstants.dnsModeKey)
        defaults.set(settings.dnsPreset.rawValue, forKey: AppGroupConstants.dnsServerIPKey)
        defaults.set(
            settings.splitTunnelingEnabled || settings.instagramDirectBypass,
            forKey: AppGroupConstants.splitEnabledKey
        )
        defaults.set(effectiveExcludedCSV, forKey: AppGroupConstants.excludedRoutesCSVKey)
        defaults.set(settings.instagramOptimization, forKey: AppGroupConstants.instagramOptimizationKey)
        defaults.set(settings.instagramDirectBypass, forKey: AppGroupConstants.instagramDirectBypassKey)
    }

    nonisolated static func mergingInstagramDomains(into csv: String, enabled: Bool) -> String {
        var entries = csv
            .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == ";" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard enabled else {
            return entries.joined(separator: ", ")
        }
        var seen = Set(entries.map { $0.lowercased() })
        for domain in AppGroupConstants.instagramBypassDomains {
            let lowered = domain.lowercased()
            if seen.insert(lowered).inserted {
                entries.append(domain)
            }
        }
        return entries.joined(separator: ", ")
    }

    private func ensureConfiguredManager(server: ServerProfile) async throws -> NETunnelProviderManager {
        let targetManager = self.manager ?? NETunnelProviderManager()
        _ = try await configureProtocol(on: targetManager, server: server)
        try await targetManager.saveToPreferences()
        try await targetManager.loadFromPreferences()
        return targetManager
    }

    private func configureProtocol(
        on targetManager: NETunnelProviderManager,
        server: ServerProfile
    ) async throws -> NETunnelProviderProtocol {
        let proto = (targetManager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroupConstants.tunnelBundleIdentifier
        proto.serverAddress = server.endpointDisplay
        proto.includeAllNetworks = settings.killSwitch
        proto.excludeLocalNetworks = true
        proto.providerConfiguration = [
            "serverName": server.name,
            "endpoint": server.endpointDisplay,
            "killSwitch": settings.killSwitch,
            "dnsMode": settings.dnsMode.rawValue,
            "dnsServer": settings.dnsPreset.rawValue,
            "splitEnabled": settings.splitTunnelingEnabled || settings.instagramDirectBypass,
            "instagramOptimization": settings.instagramOptimization,
            "instagramDirectBypass": settings.instagramDirectBypass
        ]
        targetManager.protocolConfiguration = proto
        targetManager.localizedDescription = "BlueGuardVPN"
        targetManager.isEnabled = true
        return proto
    }

    private func observeStatusChanges() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let status = connection.status
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let current = self.manager?.connection, current !== connection {
                    return
                }
                self.applyNEStatus(status)
            }
        }
    }

    private func applyNEStatus(_ status: NEVPNStatus) {
        switch status {
        case .connected:
            reconnectAttempts = 0
            cancelScheduledReconnect()
            connectionState = .connected
        case .connecting:
            connectionState = .connecting
        case .reasserting:
            connectionState = .reconnecting
        case .disconnecting:
            connectionState = .disconnecting
        case .disconnected:
            if !manualDisconnect && connectionState.isConnected && reconnectAttempts < maxReconnectAttempts {
                scheduleReconnect()
            } else {
                connectionState = .disconnected
            }
        case .invalid:
            connectionState = .error("Профиль VPN недействителен.")
        @unknown default:
            connectionState = .disconnected
        }
        refreshTelemetry()
    }

    private func scheduleReconnect() {
        cancelScheduledReconnect()
        reconnectAttempts += 1
        let delayMs = reconnectDelayMs
        connectionState = .reconnecting
        logger.info("Scheduling reconnect #\(self.reconnectAttempts) in \(delayMs) ms")

        let item = DispatchWorkItem { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, !self.manualDisconnect else { return }
                await self.connect()
            }
        }
        reconnectWorkItem = item
        DispatchQueue.main.asyncAfter(
            deadline: .now() + .milliseconds(Int(min(delayMs, 60_000))),
            execute: item
        )
    }

    private func cancelScheduledReconnect() {
        reconnectWorkItem?.cancel()
        reconnectWorkItem = nil
    }

    private func observeAppLifecycle() {
        #if canImport(UIKit)
        didEnterBackgroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isAppInForeground = false
                self.stopTelemetryTimer()
            }
        }
        willEnterForegroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isAppInForeground = true
                self.refreshTelemetry()
                self.startTelemetryTimer()
            }
        }
        #endif
    }

    private func stopTelemetryTimer() {
        telemetryTimer?.invalidate()
        telemetryTimer = nil
    }

    private func startTelemetryTimer() {
        guard isAppInForeground else { return }
        stopTelemetryTimer()
        telemetryTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.isAppInForeground else { return }
                self.refreshTelemetry()
            }
        }
    }

    nonisolated private static func fetchUpdateJSONFromCore(
        currentVersionCode: UInt32,
        versionURL: String
    ) -> String? {
        let ptr: UnsafeMutablePointer<CChar>? = versionURL.withCString { cURL in
            blueguard_ios_check_update_json(currentVersionCode, cURL)
        }
        guard let ptr else { return nil }
        defer { blueguard_ios_free_string(ptr) }
        return String(cString: ptr)
    }

    nonisolated private static func extractErrorMessage(from data: Data) -> String? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        if let err = obj["error"] as? String, !err.isEmpty {
            return err
        }
        return nil
    }

    nonisolated private static func extractAvailabilityFlag(from data: Data) -> Bool? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return obj["available"] as? Bool
    }

    nonisolated private static func decodeManifest(from data: Data) -> VersionManifest? {
        let decoder = JSONDecoder()
        if let direct = try? decoder.decode(VersionManifest.self, from: data) {
            return direct
        }
        if let wrapper = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            for key in ["manifest", "update", "latest"] {
                if let nested = wrapper[key],
                   JSONSerialization.isValidJSONObject(nested),
                   let nestedData = try? JSONSerialization.data(withJSONObject: nested),
                   let parsed = try? decoder.decode(VersionManifest.self, from: nestedData) {
                    return parsed
                }
            }
        }
        return nil
    }
}
