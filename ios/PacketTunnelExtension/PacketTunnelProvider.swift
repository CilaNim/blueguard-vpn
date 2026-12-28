import Darwin
import Foundation
import NetworkExtension
import os

/// Minimal-memory WireGuard packet tunnel extension backed by Rust `BlueGuardCore`.
/// Intentionally avoids SwiftUI/UIKit and never loads the full server list.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum Constants {
        static let appGroupSuite = "group.com.blueguard.vpn"
        static let activeWgConfigKey = "bg_active_wg_conf"
        static let activeEndpointKey = "bg_active_endpoint"
        static let killSwitchKey = "bg_kill_switch"
        static let dnsModeKey = "bg_dns_mode"
        static let dnsServerIPKey = "bg_dns_server_ip"
        static let splitEnabledKey = "bg_split_enabled"
        static let excludedRoutesCSVKey = "bg_excluded_routes_csv"
        static let instagramOptimizationKey = "bg_instagram_opt"
        static let instagramDirectBypassKey = "bg_instagram_direct"
        static let instagramBypassDomains = ["instagram.com", "cdninstagram.com", "fbcdn.net"]

        static let telemetryRssMBKey = "bg_tunnel_rss_mb"
        static let telemetryMemoryLimitMBKey = "bg_tunnel_memory_limit_mb"
        static let telemetryStatusMessageKey = "bg_tunnel_status_message"
        static let telemetryLastUpdatedKey = "bg_tunnel_last_updated"
        static let telemetryTxBytesKey = "bg_tunnel_tx_bytes"
        static let telemetryRxBytesKey = "bg_tunnel_rx_bytes"
        static let telemetryConnectedSinceKey = "bg_tunnel_connected_since"
        static let telemetryActiveEndpointKey = "bg_tunnel_active_endpoint"

        static let packetBufferCapacity = 65536
        static let maxUDPDgramBatch = 64
        static let tunnelMTU = 1280
        static let defaultTunnelIPv4 = "10.0.0.2"
        static let defaultTunnelSubnetMask = "255.255.255.255"
        static let defaultReconnectDelayMs: UInt64 = 3000
        static let fallbackMemoryLimitMB: Float = 50.0
        static let maxDomainLookups = 8
    }

    private enum TunnelError: LocalizedError {
        case missingConfig
        case invalidEndpoint(String)
        case coreInitFailed(String)

        var errorDescription: String? {
            switch self {
            case .missingConfig:
                return "Активная конфигурация WireGuard не найдена в App Group."
            case .invalidEndpoint(let raw):
                return "Некорректный Endpoint WireGuard: \(raw)"
            case .coreInitFailed(let detail):
                return "Ошибка инициализации ядра WireGuard: \(detail)"
            }
        }
    }

    private struct ParsedEndpoint {
        let host: String
        let port: Int
    }

    private struct TunnelConfig {
        let wgConfig: String
        let endpoint: ParsedEndpoint
        let tunnelAddress: String
        let tunnelSubnetMask: String
        let killSwitch: Bool
        let dnsMode: String
        let dnsServerIP: String
        let splitEnabled: Bool
        let excludedRoutesCSV: String
        let instagramOptimization: Bool
        let instagramDirectBypass: Bool
    }

    private let logger = Logger(subsystem: "org.blueguard.vpn.tunnel", category: "PacketTunnel")
    private let engineQueue = DispatchQueue(label: "org.blueguard.vpn.tunnel.engine", qos: .userInitiated)
    private lazy var defaults: UserDefaults? = UserDefaults(suiteName: Constants.appGroupSuite)

    // Guarded exclusively by `engineQueue`.
    private var engineHandle: Int32 = -1
    private var udpSession: NWUDPSession?
    private var sessionStateObservation: NSKeyValueObservation?
    private var wireTimer: DispatchSourceTimer?
    private var wireTimerSuspended = false
    private var memoryTimer: DispatchSourceTimer?
    private var activeConfig: TunnelConfig?
    private var isStopping = false
    private var reconnectScheduled = false
    private var isReadingPackets = false
    private var txBytes: UInt64 = 0
    private var rxBytes: UInt64 = 0
    private var connectedSinceUnix: TimeInterval = 0

    // Preallocated scratch buffers to keep extension RSS well below 50 MB.
    private var txScratch = [UInt8](repeating: 0, count: Constants.packetBufferCapacity)
    private var rxScratch = [UInt8](repeating: 0, count: Constants.packetBufferCapacity)

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        engineQueue.async { [weak self] in
            guard let self else {
                completionHandler(nil)
                return
            }

            self.isStopping = false
            self.reconnectScheduled = false
            self.txBytes = 0
            self.rxBytes = 0
            self.connectedSinceUnix = Date().timeIntervalSince1970

            let config: TunnelConfig
            do {
                config = try self.loadActiveConfig()
            } catch {
                self.recordTelemetry(status: error.localizedDescription)
                completionHandler(error)
                return
            }

            self.activeConfig = config
            do {
                try self.createEngine(wgConfig: config.wgConfig)
            } catch {
                self.recordTelemetry(status: error.localizedDescription)
                completionHandler(error)
                return
            }

            let networkSettings = self.buildNetworkSettings(config: config)
            self.setTunnelNetworkSettings(networkSettings) { [weak self] settingsError in
                guard let self else {
                    completionHandler(settingsError)
                    return
                }
                self.engineQueue.async {
                    if let settingsError {
                        self.logger.error("Failed to apply network settings: \(settingsError.localizedDescription, privacy: .public)")
                        self.recordTelemetry(status: settingsError.localizedDescription)
                        self.teardownEngineAndSession()
                        completionHandler(settingsError)
                        return
                    }

                    self.startUDPSession(for: config.endpoint)
                    self.startWireTimer()
                    self.startMemoryGuardTimer()
                    self.startPacketFlowReadLoop()
                    self.recordTelemetry(status: "Подключено")
                    completionHandler(nil)
                }
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping tunnel with reason \(reason.rawValue)")
        engineQueue.async { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            self.isStopping = true
            self.reconnectScheduled = false
            self.teardownEngineAndSession()
            self.recordTelemetry(status: "Отключено", connectedSince: 0)
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        engineQueue.async { [weak self] in
            guard let self else {
                completionHandler?(nil)
                return
            }
            let payload: [String: Any] = [
                "rss_mb": blueguard_ios_rss_mb(),
                "memory_limit_mb": self.memoryLimitMB(),
                "tx_bytes": self.txBytes,
                "rx_bytes": self.rxBytes
            ]
            let response = try? JSONSerialization.data(withJSONObject: payload)
            completionHandler?(response)
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        engineQueue.async { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            if let timer = self.wireTimer, !self.wireTimerSuspended {
                timer.suspend()
                self.wireTimerSuspended = true
            }
            completionHandler()
        }
    }

    override func wake() {
        engineQueue.async { [weak self] in
            guard let self, !self.isStopping else { return }
            if let timer = self.wireTimer, self.wireTimerSuspended {
                timer.resume()
                self.wireTimerSuspended = false
            }
            self.tickWireTimers()
        }
    }

    // MARK: - Config & Network Settings

    private func loadActiveConfig() throws -> TunnelConfig {
        guard let rawConfig = defaults?.string(forKey: Constants.activeWgConfigKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !rawConfig.isEmpty else {
            throw TunnelError.missingConfig
        }

        let endpointRaw = Self.extractField(from: rawConfig, section: "peer", key: "endpoint")
            ?? defaults?.string(forKey: Constants.activeEndpointKey)
            ?? ""
        guard let endpoint = Self.parseEndpoint(endpointRaw) else {
            throw TunnelError.invalidEndpoint(endpointRaw)
        }

        let addressField = Self.extractField(from: rawConfig, section: "interface", key: "address") ?? ""
        let (tunnelIP, tunnelMask) = Self.parseInterfaceIPv4(addressField)

        let killSwitch = defaults?.object(forKey: Constants.killSwitchKey) as? Bool ?? true
        let dnsMode = defaults?.string(forKey: Constants.dnsModeKey) ?? "DoH"
        let dnsServerIP = defaults?.string(forKey: Constants.dnsServerIPKey) ?? "1.1.1.1"
        let splitEnabled = defaults?.bool(forKey: Constants.splitEnabledKey) ?? false
        let excludedCSV = defaults?.string(forKey: Constants.excludedRoutesCSVKey) ?? ""
        let instagramOpt = defaults?.object(forKey: Constants.instagramOptimizationKey) as? Bool ?? true
        let instagramDirect = defaults?.bool(forKey: Constants.instagramDirectBypassKey) ?? false

        return TunnelConfig(
            wgConfig: rawConfig,
            endpoint: endpoint,
            tunnelAddress: tunnelIP,
            tunnelSubnetMask: tunnelMask,
            killSwitch: killSwitch,
            dnsMode: dnsMode,
            dnsServerIP: dnsServerIP,
            splitEnabled: splitEnabled,
            excludedRoutesCSV: excludedCSV,
            instagramOptimization: instagramOpt,
            instagramDirectBypass: instagramDirect
        )
    }

    private func buildNetworkSettings(config: TunnelConfig) -> NEPacketTunnelNetworkSettings {
        // NOTE: `includeAllNetworks` (Kill Switch) and `excludeLocalNetworks` are configured on
        // `NETunnelProviderProtocol` in the host app (`VpnManager.swift`).
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: config.endpoint.host)
        settings.mtu = NSNumber(value: Constants.tunnelMTU)

        let ipv4Settings = NEIPv4Settings(
            addresses: [config.tunnelAddress],
            subnetMasks: [config.tunnelSubnetMask]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]

        var excludedRoutes: [NEIPv4Route] = []
        if config.splitEnabled || config.instagramDirectBypass {
            let baseCSV = config.splitEnabled ? config.excludedRoutesCSV : ""
            excludedRoutes.append(
                contentsOf: resolveExcludedRoutes(
                    csv: baseCSV,
                    includeInstagramDomains: config.instagramDirectBypass
                )
            )
        }
        if Self.isValidIPv4(config.endpoint.host) {
            excludedRoutes.append(NEIPv4Route(destinationAddress: config.endpoint.host, subnetMask: "255.255.255.255"))
        }
        if !excludedRoutes.isEmpty {
            ipv4Settings.excludedRoutes = Self.deduplicateRoutes(excludedRoutes)
        }
        settings.ipv4Settings = ipv4Settings

        let dnsIP = config.dnsServerIP == "9.9.9.9" ? "9.9.9.9" : "1.1.1.1"
        if config.dnsMode.uppercased() == "DOT" {
            let dot = NEDNSOverTLSSettings(servers: [dnsIP])
            dot.serverName = dnsIP == "9.9.9.9" ? "dns.quad9.net" : "cloudflare-dns.com"
            dot.matchDomains = [""]
            settings.dnsSettings = dot
        } else {
            let doh = NEDNSOverHTTPSSettings(servers: [dnsIP])
            let urlString = dnsIP == "9.9.9.9"
                ? "https://dns.quad9.net/dns-query"
                : "https://cloudflare-dns.com/dns-query"
            doh.serverURL = URL(string: urlString)
            doh.matchDomains = [""]
            settings.dnsSettings = doh
        }

        return settings
    }

    private func resolveExcludedRoutes(csv: String, includeInstagramDomains: Bool) -> [NEIPv4Route] {
        let trimmed = csv.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || includeInstagramDomains else { return [] }

        var routes: [NEIPv4Route] = []

        if !trimmed.isEmpty {
            // Ask Rust core to parse & normalize IP/CIDR excluded routes first.
            let jsonPtr: UnsafeMutablePointer<CChar>? = trimmed.withCString { cStr in
                blueguard_ios_excluded_routes_json(cStr)
            }
            if let jsonPtr {
                let jsonText = String(cString: jsonPtr)
                blueguard_ios_free_string(jsonPtr)
                routes.append(contentsOf: Self.parseRoutesJSON(jsonText))
            }
        }

        // Build a bounded, deduplicated list of plain domains to resolve to IPv4 /32 excluded routes.
        var domainCandidates: [String] = []
        var seenDomains = Set<String>()
        if includeInstagramDomains {
            for domain in Constants.instagramBypassDomains {
                if seenDomains.insert(domain.lowercased()).inserted {
                    domainCandidates.append(domain)
                }
            }
        }
        if !trimmed.isEmpty {
            let parsedDomains = trimmed
                .split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == ";" || $0 == " " })
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && !$0.contains("/") && !Self.isValidIPv4($0) && $0.contains(".") }
            for domain in parsedDomains where seenDomains.insert(domain.lowercased()).inserted {
                domainCandidates.append(domain)
            }
        }

        for domain in domainCandidates.prefix(Constants.maxDomainLookups) {
            let resolvedIPs = Self.resolveIPv4Addresses(for: domain)
            for ip in resolvedIPs {
                routes.append(NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255"))
            }
        }

        return Self.deduplicateRoutes(routes)
    }

    // MARK: - Rust Core Engine

    private func createEngine(wgConfig: String) throws {
        destroyEngineIfNeeded()
        var errorPtr: UnsafeMutablePointer<CChar>?
        let handle = wgConfig.withCString { confPtr in
            blueguard_ios_engine_create(confPtr, &errorPtr)
        }
        if let errorPtr {
            let message = String(cString: errorPtr)
            blueguard_ios_free_string(errorPtr)
            if handle > 0 {
                blueguard_ios_engine_destroy(handle)
            }
            throw TunnelError.coreInitFailed(message)
        }
        guard handle > 0 else {
            throw TunnelError.coreInitFailed("код ошибки \(handle)")
        }
        engineHandle = handle
    }

    private func destroyEngineIfNeeded() {
        if engineHandle > 0 {
            blueguard_ios_engine_destroy(engineHandle)
            engineHandle = -1
        }
    }

    // MARK: - UDP Session & Packet Forwarding

    private func startUDPSession(for endpoint: ParsedEndpoint) {
        sessionStateObservation?.invalidate()
        sessionStateObservation = nil
        udpSession?.cancel()

        let remote = NWHostEndpoint(hostname: endpoint.host, port: String(endpoint.port))
        let session = createUDPSession(to: remote, from: nil)
        udpSession = session

        sessionStateObservation = session.observe(\.state, options: [.new]) { [weak self] observed, _ in
            guard let self else { return }
            let state = observed.state
            self.engineQueue.async {
                guard !self.isStopping, observed === self.udpSession else { return }
                switch state {
                case .ready:
                    self.reconnectScheduled = false
                    self.recordTelemetry(status: "Защищено")
                    self.tickWireTimers()
                case .failed, .cancelled:
                    self.logger.warning("UDP session ended with state \(state.rawValue)")
                    self.scheduleReconnect()
                default:
                    break
                }
            }
        }

        session.setReadHandler({ [weak self] datagrams, error in
            guard let self else { return }
            self.engineQueue.async {
                if let error {
                    self.logger.error("UDP read error: \(error.localizedDescription, privacy: .public)")
                    if !self.isStopping {
                        self.scheduleReconnect()
                    }
                    return
                }
                guard let datagrams, !datagrams.isEmpty, self.engineHandle > 0 else { return }
                self.handleInboundDatagrams(datagrams)
            }
        }, maxDatagrams: Constants.maxUDPDgramBatch)
    }

    private func handleInboundDatagrams(_ datagrams: [Data]) {
        guard engineHandle > 0 else { return }

        var plainPackets: [Data] = []
        var protocols: [NSNumber] = []
        plainPackets.reserveCapacity(datagrams.count)
        protocols.reserveCapacity(datagrams.count)

        let cap = rxScratch.count
        for datagram in datagrams {
            guard !datagram.isEmpty else { continue }
            rxBytes &+= UInt64(datagram.count)
            var ipVersion: UInt8 = 4
            let written: Int32 = datagram.withUnsafeBytes { rawIn in
                guard let inPtr = rawIn.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return rxScratch.withUnsafeMutableBufferPointer { outBuf in
                    guard let outPtr = outBuf.baseAddress else { return 0 }
                    return blueguard_ios_decapsulate(
                        engineHandle,
                        inPtr,
                        rawIn.count,
                        outPtr,
                        cap,
                        &ipVersion
                    )
                }
            }

            if written > 0 {
                let count = min(Int(written), cap)
                plainPackets.append(Data(rxScratch[0..<count]))
                let protoFamily: Int32 = (ipVersion == 6) ? AF_INET6 : AF_INET
                protocols.append(NSNumber(value: protoFamily))
            } else if written < 0 {
                logger.debug("decapsulate returned \(written)")
            }

            drainPendingTX()
        }

        if !plainPackets.isEmpty {
            packetFlow.writePackets(plainPackets, withProtocols: protocols)
        }
    }

    private func startPacketFlowReadLoop() {
        guard !isReadingPackets, !isStopping else { return }
        isReadingPackets = true
        readNextPacketBatch()
    }

    private func readNextPacketBatch() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.engineQueue.async {
                guard !self.isStopping else {
                    self.isReadingPackets = false
                    return
                }
                if self.engineHandle > 0 {
                    let cap = self.txScratch.count
                    for packet in packets {
                        guard !packet.isEmpty else { continue }
                        let written: Int32 = packet.withUnsafeBytes { rawIn in
                            guard let inPtr = rawIn.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                            return self.txScratch.withUnsafeMutableBufferPointer { outBuf in
                                guard let outPtr = outBuf.baseAddress else { return 0 }
                                return blueguard_ios_encapsulate(
                                    self.engineHandle,
                                    inPtr,
                                    rawIn.count,
                                    outPtr,
                                    cap
                                )
                            }
                        }

                        if written > 0 {
                            let count = min(Int(written), cap)
                            self.sendEncryptedDatagram(Data(self.txScratch[0..<count]))
                        } else if written < 0 {
                            self.logger.debug("encapsulate returned \(written)")
                        }
                        self.drainPendingTX()
                    }
                }
                self.readNextPacketBatch()
            }
        }
    }

    private func drainPendingTX() {
        guard engineHandle > 0 else { return }
        let cap = txScratch.count
        var iterations = 0
        while iterations < 32 {
            let written = txScratch.withUnsafeMutableBufferPointer { outBuf -> Int32 in
                guard let outPtr = outBuf.baseAddress else { return 0 }
                return blueguard_ios_poll_tx(engineHandle, outPtr, cap)
            }
            if written <= 0 {
                break
            }
            let count = min(Int(written), cap)
            sendEncryptedDatagram(Data(txScratch[0..<count]))
            iterations += 1
        }
    }

    private func sendEncryptedDatagram(_ data: Data) {
        guard let session = udpSession else { return }
        txBytes &+= UInt64(data.count)
        session.writeDatagram(data) { [weak self] error in
            if let error {
                self?.logger.debug("UDP write error: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    // MARK: - Timers, Reconnect & 50 MB RAM Guard

    private func startWireTimer() {
        if let existing = wireTimer {
            if wireTimerSuspended {
                existing.resume()
                wireTimerSuspended = false
            }
            existing.cancel()
        }
        let timer = DispatchSource.makeTimerSource(queue: engineQueue)
        timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            self?.tickWireTimers()
        }
        wireTimer = timer
        wireTimerSuspended = false
        timer.resume()
    }

    private func tickWireTimers() {
        guard !isStopping, engineHandle > 0 else { return }
        let cap = txScratch.count
        let written = txScratch.withUnsafeMutableBufferPointer { outBuf -> Int32 in
            guard let outPtr = outBuf.baseAddress else { return 0 }
            return blueguard_ios_update_timers(engineHandle, outPtr, cap)
        }
        if written > 0 {
            let count = min(Int(written), cap)
            sendEncryptedDatagram(Data(txScratch[0..<count]))
        }
        drainPendingTX()
    }

    private func startMemoryGuardTimer() {
        memoryTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: engineQueue)
        timer.schedule(deadline: .now() + .seconds(2), repeating: .seconds(5))
        timer.setEventHandler { [weak self] in
            self?.checkMemoryAndPersistTelemetry()
        }
        memoryTimer = timer
        timer.resume()
    }

    private func checkMemoryAndPersistTelemetry() {
        guard !isStopping else { return }
        let rss = blueguard_ios_rss_mb()
        let limit = memoryLimitMB()

        if rss >= limit {
            logger.error("Memory limit reached: \(rss, privacy: .public) MB >= \(limit, privacy: .public) MB")
            recordTelemetry(status: "Перезапуск по лимиту памяти (\(Int(rss)) MB)")
            scheduleReconnect()
            return
        }

        if rss >= limit * 0.85 {
            logger.warning("High extension memory usage: \(rss, privacy: .public) MB / \(limit, privacy: .public) MB")
            recordTelemetry(status: "Высокое потребление памяти: \(Int(rss)) MB")
        } else {
            recordTelemetry(status: "Защищено")
        }
    }

    private func scheduleReconnect() {
        guard !isStopping, !reconnectScheduled else { return }
        reconnectScheduled = true
        let coreDelay = blueguard_ios_reconnect_delay_ms()
        let delayMs = coreDelay > 0 ? coreDelay : Constants.defaultReconnectDelayMs

        logger.info("Scheduling tunnel reconnect in \(delayMs) ms")
        recordTelemetry(status: "Переподключение через \(delayMs / 1000) с...")

        engineQueue.asyncAfter(deadline: .now() + .milliseconds(Int(min(delayMs, 60_000)))) { [weak self] in
            guard let self, !self.isStopping, let config = self.activeConfig else { return }
            self.reconnectScheduled = false
            do {
                try self.createEngine(wgConfig: config.wgConfig)
                self.startUDPSession(for: config.endpoint)
                self.tickWireTimers()
            } catch {
                self.logger.error("Reconnect failed: \(error.localizedDescription, privacy: .public)")
                self.recordTelemetry(status: error.localizedDescription)
                self.scheduleReconnect()
            }
        }
    }

    private func teardownEngineAndSession() {
        if let timer = wireTimer {
            if wireTimerSuspended {
                timer.resume()
                wireTimerSuspended = false
            }
            timer.cancel()
        }
        wireTimer = nil
        memoryTimer?.cancel()
        memoryTimer = nil
        sessionStateObservation?.invalidate()
        sessionStateObservation = nil
        udpSession?.cancel()
        udpSession = nil
        isReadingPackets = false
        destroyEngineIfNeeded()
    }

    private func memoryLimitMB() -> Float {
        let fromCore = blueguard_ios_memory_limit_mb()
        return fromCore > 0 ? fromCore : Constants.fallbackMemoryLimitMB
    }

    private func recordTelemetry(status: String, connectedSince: TimeInterval? = nil) {
        guard let defaults else { return }
        defaults.set(blueguard_ios_rss_mb(), forKey: Constants.telemetryRssMBKey)
        defaults.set(memoryLimitMB(), forKey: Constants.telemetryMemoryLimitMBKey)
        defaults.set(status, forKey: Constants.telemetryStatusMessageKey)
        defaults.set(Date().timeIntervalSince1970, forKey: Constants.telemetryLastUpdatedKey)
        defaults.set(NSNumber(value: txBytes), forKey: Constants.telemetryTxBytesKey)
        defaults.set(NSNumber(value: rxBytes), forKey: Constants.telemetryRxBytesKey)
        defaults.set(connectedSince ?? connectedSinceUnix, forKey: Constants.telemetryConnectedSinceKey)
        if let endpoint = activeConfig?.endpoint {
            defaults.set("\(endpoint.host):\(endpoint.port)", forKey: Constants.telemetryActiveEndpointKey)
        }
    }

    // MARK: - Parsing Helpers

    private static func extractField(from config: String, section targetSection: String, key targetKey: String) -> String? {
        var currentSection = ""
        for rawLine in config.split(whereSeparator: { $0.isNewline }) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                currentSection = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                continue
            }
            guard currentSection == targetSection, let eqIdx = line.firstIndex(of: "=") else { continue }
            let key = line[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
            if key == targetKey {
                return line[line.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    private static func parseEndpoint(_ raw: String) -> ParsedEndpoint? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }
        if value.hasPrefix("[") {
            guard let closeIdx = value.firstIndex(of: "]") else { return nil }
            let host = String(value[value.index(after: value.startIndex)..<closeIdx])
            let tail = value[value.index(after: closeIdx)...]
            guard tail.hasPrefix(":"), let port = Int(tail.dropFirst()), (1...65535).contains(port), !host.isEmpty else {
                return nil
            }
            return ParsedEndpoint(host: host, port: port)
        }
        guard let colonIdx = value.lastIndex(of: ":") else { return nil }
        let host = String(value[..<colonIdx]).trimmingCharacters(in: .whitespaces)
        let portStr = String(value[value.index(after: colonIdx)...]).trimmingCharacters(in: .whitespaces)
        guard let port = Int(portStr), (1...65535).contains(port), !host.isEmpty else { return nil }
        return ParsedEndpoint(host: host, port: port)
    }

    private static func parseInterfaceIPv4(_ addressField: String) -> (String, String) {
        let parts = addressField
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        for part in parts {
            let pieces = part.split(separator: "/")
            guard let ip = pieces.first.map(String.init), isValidIPv4(ip) else { continue }
            let prefix = pieces.count > 1 ? (Int(pieces[1]) ?? 32) : 32
            return (ip, subnetMask(forPrefixLength: prefix))
        }
        return (Constants.defaultTunnelIPv4, Constants.defaultTunnelSubnetMask)
    }

    private static func parseRoutesJSON(_ json: String) -> [NEIPv4Route] {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) else {
            return []
        }

        let items: [Any]
        if let array = object as? [Any] {
            items = array
        } else if let dict = object as? [String: Any], let nested = dict["routes"] as? [Any] {
            items = nested
        } else {
            return []
        }

        var routes: [NEIPv4Route] = []
        for item in items {
            if let cidr = item as? String, let route = routeFromCIDR(cidr) {
                routes.append(route)
            } else if let dict = item as? [String: Any] {
                let address = (dict["address"] as? String)
                    ?? (dict["destination"] as? String)
                    ?? (dict["ip"] as? String)
                    ?? (dict["network"] as? String)
                let mask = (dict["subnet_mask"] as? String)
                    ?? (dict["subnetMask"] as? String)
                    ?? (dict["mask"] as? String)
                if let address, let mask, isValidIPv4(address), isValidIPv4(mask) {
                    routes.append(NEIPv4Route(destinationAddress: address, subnetMask: mask))
                }
            }
        }
        return routes
    }

    private static func routeFromCIDR(_ raw: String) -> NEIPv4Route? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/")
        guard let ip = parts.first.map(String.init), isValidIPv4(ip) else { return nil }
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? 32) : 32
        guard (0...32).contains(prefix) else { return nil }
        return NEIPv4Route(destinationAddress: ip, subnetMask: subnetMask(forPrefixLength: prefix))
    }

    private static func subnetMask(forPrefixLength prefix: Int) -> String {
        let clamped = max(0, min(32, prefix))
        let mask: UInt32 = clamped == 0 ? 0 : (~UInt32(0) << (32 - clamped))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    private static func isValidIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return ip.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private static func resolveIPv4Addresses(for host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM

        var resultPtr: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { cHost in
            getaddrinfo(cHost, nil, &hints, &resultPtr)
        }
        guard status == 0, let first = resultPtr else { return [] }
        defer { freeaddrinfo(first) }

        var ips: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor, ips.count < 4 {
            if current.pointee.ai_family == AF_INET,
               let addrPtr = current.pointee.ai_addr {
                addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    var sinAddr = sinPtr.pointee.sin_addr
                    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if inet_ntop(AF_INET, &sinAddr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                        ips.append(String(cString: buffer))
                    }
                }
            }
            cursor = current.pointee.ai_next
        }
        return ips
    }

    private static func deduplicateRoutes(_ routes: [NEIPv4Route]) -> [NEIPv4Route] {
        var seen = Set<String>()
        var output: [NEIPv4Route] = []
        for route in routes {
            let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
            if seen.insert(key).inserted {
                output.append(route)
            }
        }
        return output
    }
}
