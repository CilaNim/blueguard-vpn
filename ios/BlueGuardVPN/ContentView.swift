import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject private var vpnManager: VpnManager
    @State private var selectedTab: AppTab = .dashboard

    enum AppTab: Hashable {
        case dashboard
        case servers
        case settings
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            DashboardView(onOpenServers: { selectedTab = .servers })
                .tabItem {
                    Label("Главная", systemImage: "shield.fill")
                }
                .tag(AppTab.dashboard)

            ServersView()
                .tabItem {
                    Label("Серверы", systemImage: "globe")
                }
                .tag(AppTab.servers)

            SettingsView()
                .tabItem {
                    Label("Настройки", systemImage: "gearshape.fill")
                }
                .tag(AppTab.settings)
        }
        .tint(BlueGuardTheme.primary)
        .background(BlueGuardTheme.surface.ignoresSafeArea())
        .alert("BlueGuardVPN", isPresented: Binding(
            get: { vpnManager.alertMessage != nil },
            set: { if !$0 { vpnManager.alertMessage = nil } }
        )) {
            Button("Понятно", role: .cancel) {
                vpnManager.alertMessage = nil
            }
        } message: {
            Text(vpnManager.alertMessage ?? "")
        }
    }
}

// MARK: - Dashboard

private struct DashboardView: View {
    @EnvironmentObject private var vpnManager: VpnManager
    let onOpenServers: () -> Void

    @State private var pulseActive = false
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    headerBar

                    if let update = vpnManager.availableUpdate {
                        updateBanner(update)
                    }

                    connectButtonSection

                    statusMetricsCard

                    selectedServerCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .background(BlueGuardTheme.surface.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(.hidden, for: .navigationBar)
            .onAppear {
                pulseActive = vpnManager.connectionState.isConnected
            }
            .onChange(of: vpnManager.connectionState) { newState in
                pulseActive = newState.isConnected
            }
        }
    }

    private var headerBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "shield.lefthalf.filled")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.primary)
                Text("BlueGuardVPN")
                    .font(.title3.weight(.bold))
                    .foregroundStyle(BlueGuardTheme.textPrimary)
            }

            Spacer()

            HStack(spacing: 6) {
                Circle()
                    .fill(vpnManager.telemetry.rssMB >= vpnManager.telemetry.memoryLimitMB * 0.85
                          ? BlueGuardTheme.borderStrong
                          : BlueGuardTheme.primary)
                    .frame(width: 7, height: 7)
                Text(String(format: "RAM: %.0f MB", max(0, vpnManager.telemetry.rssMB)))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.textAccent)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(BlueGuardTheme.softContainer)
            .clipShape(Capsule())
        }
    }

    private func updateBanner(_ manifest: VersionManifest) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle.fill")
                    .foregroundStyle(BlueGuardTheme.primary)
                Text("Доступно обновление v\(manifest.versionName)")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.textPrimary)
                Spacer()
                if let iosURL = manifest.ios?.validHTTPSURL {
                    Button("Открыть") {
                        openURL(iosURL)
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.onPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(BlueGuardTheme.primary)
                    .clipShape(Capsule())
                }
            }
            if !manifest.changelog.isEmpty {
                Text(manifest.changelog)
                    .font(.caption)
                    .foregroundStyle(BlueGuardTheme.textAccent)
                    .lineLimit(3)
            }
        }
        .padding(14)
        .blueGuardCard(highlighted: true)
    }

    private var connectButtonSection: some View {
        VStack(spacing: 18) {
            ZStack {
                if vpnManager.connectionState.isConnected {
                    Circle()
                        .stroke(BlueGuardTheme.secondary.opacity(pulseActive ? 0.10 : 0.35), lineWidth: 2)
                        .frame(width: pulseActive ? 236 : 194, height: pulseActive ? 236 : 194)
                        .animation(
                            .easeOut(duration: 1.8).repeatForever(autoreverses: false),
                            value: pulseActive
                        )

                    Circle()
                        .fill(BlueGuardTheme.softContainer.opacity(0.65))
                        .frame(width: 204, height: 204)
                } else {
                    Circle()
                        .fill(BlueGuardTheme.softContainer.opacity(0.45))
                        .frame(width: 204, height: 204)
                }

                Button {
                    Task {
                        await vpnManager.toggleConnection()
                    }
                } label: {
                    ZStack {
                        Circle()
                            .fill(buttonFill)
                            .frame(width: 168, height: 168)
                            .shadow(color: BlueGuardTheme.heroShadow, radius: 18, x: 0, y: 8)
                            .overlay(
                                Circle()
                                    .stroke(buttonBorder, lineWidth: 3)
                            )

                        VStack(spacing: 10) {
                            if vpnManager.connectionState.isBusy {
                                ProgressView()
                                    .tint(BlueGuardTheme.onPrimary)
                                    .scaleEffect(1.3)
                            } else {
                                Image(systemName: vpnManager.connectionState.isConnected
                                      ? "checkmark.shield.fill"
                                      : "power")
                                    .font(.system(size: 46, weight: .semibold))
                                    .foregroundStyle(buttonInk)
                            }

                            Text(buttonCaption)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(buttonInk)
                        }
                    }
                }
                .buttonStyle(.plain)
                .disabled(vpnManager.connectionState == .disconnecting)
                .accessibilityLabel(vpnManager.connectionState.title)
            }
            .frame(height: 244)

            VStack(spacing: 6) {
                Text(vpnManager.connectionState.title)
                    .font(.title2.weight(.bold))
                    .foregroundStyle(
                        vpnManager.connectionState.isConnected
                            ? BlueGuardTheme.primary
                            : BlueGuardTheme.textPrimary
                    )

                Text(vpnManager.connectionState.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(BlueGuardTheme.textAccent)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 12)
            }
        }
        .padding(.vertical, 6)
    }

    private var buttonFill: Color {
        switch vpnManager.connectionState {
        case .connected, .connecting, .reconnecting:
            return BlueGuardTheme.primary
        case .disconnecting:
            return BlueGuardTheme.primaryDark
        case .disconnected, .error:
            return BlueGuardTheme.background
        }
    }

    private var buttonBorder: Color {
        switch vpnManager.connectionState {
        case .connected:
            return BlueGuardTheme.secondary
        case .connecting, .reconnecting, .disconnecting:
            return BlueGuardTheme.primaryDark
        case .error:
            return BlueGuardTheme.borderStrong
        case .disconnected:
            return BlueGuardTheme.primary
        }
    }

    private var buttonInk: Color {
        switch vpnManager.connectionState {
        case .connected, .connecting, .reconnecting, .disconnecting:
            return BlueGuardTheme.onPrimary
        case .disconnected, .error:
            return BlueGuardTheme.primary
        }
    }

    private var buttonCaption: String {
        switch vpnManager.connectionState {
        case .connected: return "Отключить"
        case .connecting: return "Старт..."
        case .reconnecting: return "Повтор..."
        case .disconnecting: return "Стоп..."
        case .disconnected, .error: return "Подключить"
        }
    }

    private var statusMetricsCard: some View {
        HStack(spacing: 0) {
            metricTile(
                icon: "arrow.down",
                title: "Получено",
                value: formatBytes(vpnManager.telemetry.rxBytes)
            )
            Divider()
                .frame(height: 36)
                .overlay(BlueGuardTheme.borderSoft)
            metricTile(
                icon: "arrow.up",
                title: "Отправлено",
                value: formatBytes(vpnManager.telemetry.txBytes)
            )
            Divider()
                .frame(height: 36)
                .overlay(BlueGuardTheme.borderSoft)
            metricTile(
                icon: "lock.shield",
                title: "DNS",
                value: "\(vpnManager.settings.dnsMode.rawValue) \(vpnManager.settings.dnsPreset.rawValue)"
            )
        }
        .padding(.vertical, 14)
        .blueGuardCard()
    }

    private func metricTile(icon: String, title: String, value: String) -> some View {
        VStack(spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.secondary)
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(BlueGuardTheme.textAccent)
            }
            Text(value)
                .font(.caption.weight(.bold))
                .foregroundStyle(BlueGuardTheme.textPrimary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
    }

    private var selectedServerCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Активный сервер")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.textAccent)
                Spacer()
                Button("Выбрать") {
                    onOpenServers()
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(BlueGuardTheme.primary)
            }

            if let server = vpnManager.selectedServer {
                HStack(spacing: 12) {
                    Text(server.countryCode)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(BlueGuardTheme.primary)
                        .frame(width: 44, height: 44)
                        .background(BlueGuardTheme.softContainer)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(server.name)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(BlueGuardTheme.textPrimary)
                                .lineLimit(1)
                            Text(server.protocolKind.rawValue)
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(BlueGuardTheme.primary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(BlueGuardTheme.softContainer)
                                .clipShape(Capsule())
                        }
                        Text(server.endpointDisplay)
                            .font(.caption)
                            .foregroundStyle(BlueGuardTheme.textAccent)
                            .lineLimit(1)
                    }

                    Spacer()

                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.secondary)
                }

                if !server.protocolKind.isSupportedNatively {
                    Text("Нативный iOS-туннель работает только с WireGuard (.conf).")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(BlueGuardTheme.softContainer.opacity(0.6))
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            } else {
                Button {
                    onOpenServers()
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(BlueGuardTheme.primary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Нет добавленных серверов")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(BlueGuardTheme.textPrimary)
                            Text("Импортируйте файл WireGuard (.conf), чтобы подключиться")
                                .font(.caption)
                                .foregroundStyle(BlueGuardTheme.textAccent)
                        }
                        Spacer()
                    }
                    .padding(.vertical, 4)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(16)
        .blueGuardCard()
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 {
            return "\(bytes) Б"
        } else if bytes < 1_048_576 {
            return String(format: "%.1f КБ", Double(bytes) / 1024.0)
        } else if bytes < 1_073_741_824 {
            return String(format: "%.1f МБ", Double(bytes) / 1_048_576.0)
        }
        return String(format: "%.2f ГБ", Double(bytes) / 1_073_741_824.0)
    }
}

// MARK: - Servers

private struct ServersView: View {
    @EnvironmentObject private var vpnManager: VpnManager
    @State private var searchText = ""
    @State private var selectedFilter: ProtocolFilter = .all
    @State private var favoritesOnly = false
    @State private var showImportSheet = false

    private var filteredServers: [ServerProfile] {
        let filtered = vpnManager.servers.filter { server in
            if favoritesOnly && !server.isFavorite {
                return false
            }
            if let filterProto = selectedFilter.protocolKind, server.protocolKind != filterProto {
                return false
            }
            let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if query.isEmpty {
                return true
            }
            return server.name.lowercased().contains(query)
                || server.countryName.lowercased().contains(query)
                || server.city.lowercased().contains(query)
                || server.host.lowercased().contains(query)
        }
        return filtered.sorted { lhs, rhs in
            if lhs.isFavorite != rhs.isFavorite { return lhs.isFavorite }
            if lhs.mediaReady != rhs.mediaReady { return lhs.mediaReady }
            let lp = lhs.pingMs ?? Int.max
            let rp = rhs.pingMs ?? Int.max
            if lp != rp { return lp < rp }
            return lhs.countryCode < rhs.countryCode
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                searchBar
                filterChipsRow
                optimalWarpCard

                if filteredServers.isEmpty {
                    emptyState
                } else {
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            ForEach(filteredServers) { server in
                                serverRow(server)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.bottom, 24)
                    }
                }
            }
            .background(BlueGuardTheme.surface.ignoresSafeArea())
            .navigationTitle("Серверы")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showImportSheet = true
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .foregroundStyle(BlueGuardTheme.primary)
                    }
                    .accessibilityLabel("Импорт WireGuard")
                }
            }
            .sheet(isPresented: $showImportSheet) {
                WireGuardImportSheet()
                    .environmentObject(vpnManager)
            }
        }
    }

    private var searchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(BlueGuardTheme.secondary)
            TextField("Поиск по имени, стране или адресу", text: $searchText)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .foregroundStyle(BlueGuardTheme.textPrimary)
            if !searchText.isEmpty {
                Button {
                    searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(BlueGuardTheme.secondary)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .blueGuardCard()
        .padding(.horizontal, 16)
        .padding(.top, 8)
    }

    private var filterChipsRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(ProtocolFilter.allCases) { filter in
                    chipButton(
                        title: filter.rawValue,
                        isSelected: selectedFilter == filter
                    ) {
                        selectedFilter = filter
                    }
                }

                chipButton(
                    title: "Избранные",
                    systemImage: favoritesOnly ? "star.fill" : "star",
                    isSelected: favoritesOnly
                ) {
                    favoritesOnly.toggle()
                }
            }
            .padding(.horizontal, 16)
        }
    }

    private func chipButton(
        title: String,
        systemImage: String? = nil,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.caption2.weight(.semibold))
                }
                Text(title)
                    .font(.caption.weight(.semibold))
            }
            .foregroundStyle(isSelected ? BlueGuardTheme.onPrimary : BlueGuardTheme.textAccent)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(isSelected ? BlueGuardTheme.primary : BlueGuardTheme.background)
            .clipShape(Capsule())
            .overlay(
                Capsule()
                    .stroke(isSelected ? BlueGuardTheme.primary : BlueGuardTheme.borderSoft, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var optimalWarpCard: some View {
        let optimal = vpnManager.optimalMediaServer
        let isSelected = optimal != nil && vpnManager.selectedServer?.id == optimal?.id
        return Button {
            if vpnManager.selectOptimalMediaServer() == nil {
                vpnManager.alertMessage = "Импортируйте WireGuard (.conf) сервер, чтобы выбрать оптимальный узел."
            }
        } label: {
            HStack(spacing: 12) {
                Text("WM")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(BlueGuardTheme.onPrimary)
                    .frame(width: 44, height: 44)
                    .background(BlueGuardTheme.primary)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text("Оптимальный (WARP / Медиа)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(BlueGuardTheme.textPrimary)
                            .lineLimit(1)
                        mediaBadge
                    }
                    if let optimal {
                        Text("\(optimal.name) · \(optimal.endpointDisplay)")
                            .font(.caption)
                            .foregroundStyle(BlueGuardTheme.textAccent)
                            .lineLimit(1)
                    } else {
                        Text("Подбирает лучший WARP или медиа-сервер")
                            .font(.caption)
                            .foregroundStyle(BlueGuardTheme.textAccent)
                            .lineLimit(1)
                    }
                }

                Spacer()

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.primary)
            }
            .padding(12)
            .blueGuardCard(highlighted: isSelected || true)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 16)
    }

    private var mediaBadge: some View {
        Text("Медиа")
            .font(.caption2.weight(.bold))
            .foregroundStyle(BlueGuardTheme.primaryDark)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(BlueGuardTheme.softContainer)
            .clipShape(Capsule())
    }

    private func serverRow(_ server: ServerProfile) -> some View {
        let isSelected = vpnManager.selectedServer?.id == server.id
        return HStack(spacing: 12) {
            Text(server.countryCode)
                .font(.caption.weight(.bold))
                .foregroundStyle(isSelected ? BlueGuardTheme.onPrimary : BlueGuardTheme.primary)
                .frame(width: 44, height: 44)
                .background(isSelected ? BlueGuardTheme.primary : BlueGuardTheme.softContainer)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(server.name)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                        .lineLimit(1)
                    if server.mediaReady {
                        mediaBadge
                    }
                    Text(server.protocolKind.rawValue)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(BlueGuardTheme.primary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(BlueGuardTheme.softContainer)
                        .clipShape(Capsule())
                }

                Text(server.endpointDisplay)
                    .font(.caption)
                    .foregroundStyle(BlueGuardTheme.textAccent)
                    .lineLimit(1)
            }

            Spacer()

            if let pingMs = server.pingMs {
                Text("\(pingMs) мс")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.textAccent)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(BlueGuardTheme.surface)
                    .clipShape(Capsule())
            }

            Button {
                vpnManager.toggleFavorite(id: server.id)
            } label: {
                Image(systemName: server.isFavorite ? "star.fill" : "star")
                    .font(.body)
                    .foregroundStyle(server.isFavorite ? BlueGuardTheme.primary : BlueGuardTheme.secondary)
                    .frame(width: 32, height: 32)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Избранное")
        }
        .padding(12)
        .blueGuardCard(highlighted: isSelected)
        .contentShape(Rectangle())
        .onTapGesture {
            vpnManager.selectServer(id: server.id)
        }
        .contextMenu {
            Button {
                vpnManager.selectServer(id: server.id)
            } label: {
                Label("Выбрать", systemImage: "checkmark.circle")
            }
            Button {
                vpnManager.toggleFavorite(id: server.id)
            } label: {
                Label(
                    server.isFavorite ? "Убрать из избранного" : "В избранное",
                    systemImage: server.isFavorite ? "star.slash" : "star"
                )
            }
            Button {
                vpnManager.deleteServer(id: server.id)
            } label: {
                Label("Удалить", systemImage: "trash")
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "doc.badge.plus")
                .font(.system(size: 44, weight: .regular))
                .foregroundStyle(BlueGuardTheme.secondary)
            Text(vpnManager.servers.isEmpty ? "Список серверов пуст" : "Серверы не найдены")
                .font(.headline)
                .foregroundStyle(BlueGuardTheme.textPrimary)
            Text("Импортируйте конфигурацию WireGuard (.conf) или измените фильтры поиска.")
                .font(.subheadline)
                .foregroundStyle(BlueGuardTheme.textAccent)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)

            Button {
                showImportSheet = true
            } label: {
                Label("Импортировать .conf", systemImage: "square.and.arrow.down")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(BlueGuardTheme.onPrimary)
                    .padding(.horizontal, 18)
                    .padding(.vertical, 11)
                    .background(BlueGuardTheme.primary)
                    .clipShape(Capsule())
            }
            Spacer()
        }
    }
}

private struct WireGuardImportSheet: View {
    @EnvironmentObject private var vpnManager: VpnManager
    @Environment(\.dismiss) private var dismiss

    @State private var serverName = ""
    @State private var configText = ""
    @State private var errorMessage: String?
    @State private var showFilePicker = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Название сервера")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textAccent)

                    TextField("Например: Германия — основной", text: $serverName)
                        .padding(12)
                        .blueGuardCard()

                    HStack {
                        Text("Конфигурация WireGuard (.conf)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(BlueGuardTheme.textAccent)
                        Spacer()
                        Button {
                            showFilePicker = true
                        } label: {
                            Label("Открыть файл", systemImage: "folder")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(BlueGuardTheme.primary)
                        }
                    }

                    TextEditor(text: $configText)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 220)
                        .padding(10)
                        .blueGuardCard()

                    if let errorMessage {
                        Text(errorMessage)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(BlueGuardTheme.borderStrong)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(BlueGuardTheme.softContainer)
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }

                    Text("Поддерживаются стандартные секции [Interface] и [Peer] с PrivateKey, PublicKey и Endpoint.")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
                .padding(16)
            }
            .background(BlueGuardTheme.surface.ignoresSafeArea())
            .navigationTitle("Импорт WireGuard")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Отмена") {
                        dismiss()
                    }
                    .foregroundStyle(BlueGuardTheme.primary)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Сохранить") {
                        let result = vpnManager.importWireGuardConfig(configText, name: serverName)
                        switch result {
                        case .success:
                            dismiss()
                        case .failure(let error):
                            errorMessage = error.localizedDescription
                        }
                    }
                    .fontWeight(.semibold)
                    .foregroundStyle(BlueGuardTheme.primary)
                }
            }
            .fileImporter(
                isPresented: $showFilePicker,
                allowedContentTypes: [.plainText, .data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    let secured = url.startAccessingSecurityScopedResource()
                    defer {
                        if secured { url.stopAccessingSecurityScopedResource() }
                    }
                    if let content = try? String(contentsOf: url, encoding: .utf8) {
                        configText = content
                        if serverName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            serverName = url.deletingPathExtension().lastPathComponent
                        }
                        errorMessage = nil
                    } else {
                        errorMessage = "Не удалось прочитать выбранный файл."
                    }
                case .failure(let error):
                    errorMessage = error.localizedDescription
                }
            }
        }
    }
}

// MARK: - Settings

private struct SettingsView: View {
    @EnvironmentObject private var vpnManager: VpnManager

    private let quickCIDRs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    protectionCard
                    dnsCard
                    splitTunnelingCard
                    updatesCard
                    diagnosticsCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 28)
            }
            .background(BlueGuardTheme.surface.ignoresSafeArea())
            .navigationTitle("Настройки")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var protectionCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle("Защита", icon: "lock.shield.fill")

            Toggle(isOn: Binding(
                get: { vpnManager.settings.killSwitch },
                set: {
                    vpnManager.settings.killSwitch = $0
                    vpnManager.saveSettings()
                }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Kill Switch (includeAllNetworks)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                    Text("Блокировать весь трафик вне VPN при обрыве туннеля")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
            }
            .tint(BlueGuardTheme.primary)

            Divider()
                .overlay(BlueGuardTheme.borderSoft)

            Toggle(isOn: Binding(
                get: { vpnManager.settings.instagramOptimization },
                set: {
                    vpnManager.settings.instagramOptimization = $0
                    vpnManager.saveSettings()
                }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Оптимизация для Instagram и медиа")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                    Text("Ускоряет Reels, Stories и Meta CDN (MTU 1280)")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
            }
            .tint(BlueGuardTheme.primary)

            Divider()
                .overlay(BlueGuardTheme.borderSoft)

            Toggle(isOn: Binding(
                get: { vpnManager.settings.instagramDirectBypass },
                set: {
                    vpnManager.settings.instagramDirectBypass = $0
                    vpnManager.saveSettings()
                }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Прямой доступ для Instagram (Без VPN)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                    Text("Автоматически добавляет instagram.com, cdninstagram.com и fbcdn.net в excludedRoutes")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
            }
            .tint(BlueGuardTheme.primary)
        }
        .padding(16)
        .blueGuardCard()
    }

    private var dnsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionTitle("Защищённый DNS", icon: "network")

            Picker("Режим DNS", selection: Binding(
                get: { vpnManager.settings.dnsMode },
                set: {
                    vpnManager.settings.dnsMode = $0
                    vpnManager.saveSettings()
                }
            )) {
                ForEach(DnsMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            VStack(spacing: 8) {
                ForEach(DnsPreset.allCases) { preset in
                    let selected = vpnManager.settings.dnsPreset == preset
                    Button {
                        vpnManager.settings.dnsPreset = preset
                        vpnManager.saveSettings()
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(preset.label)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(BlueGuardTheme.textPrimary)
                                Text(vpnManager.settings.dnsMode == .doh ? preset.dohURL : preset.dotServerName)
                                    .font(.caption)
                                    .foregroundStyle(BlueGuardTheme.textAccent)
                            }
                            Spacer()
                            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(selected ? BlueGuardTheme.primary : BlueGuardTheme.secondary)
                        }
                        .padding(10)
                        .background(selected ? BlueGuardTheme.softContainer.opacity(0.65) : BlueGuardTheme.surface)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(16)
        .blueGuardCard()
    }

    private var splitTunnelingCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            sectionTitle("Раздельное туннелирование", icon: "arrow.triangle.branch")

            Toggle(isOn: Binding(
                get: { vpnManager.settings.splitTunnelingEnabled },
                set: {
                    vpnManager.settings.splitTunnelingEnabled = $0
                    vpnManager.saveSettings()
                }
            )) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Исключать маршруты IP / CIDR и домены")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                    Text("Применяется через excludedRoutes в NEIPv4Settings")
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
            }
            .tint(BlueGuardTheme.primary)

            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "info.circle.fill")
                    .foregroundStyle(BlueGuardTheme.primary)
                Text("Ограничение iOS: Apple запрещает исключать отдельные приложения из VPN без корпоративного MDM. В BlueGuardVPN на iOS раздельное туннелирование работает по исключённым IP/CIDR маршрутам и доменам.")
                    .font(.caption)
                    .foregroundStyle(BlueGuardTheme.textAccent)
            }
            .padding(10)
            .background(BlueGuardTheme.softContainer.opacity(0.75))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

            if vpnManager.settings.splitTunnelingEnabled {
                Text("Список маршрутов и доменов (через запятую или с новой строки):")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(BlueGuardTheme.textAccent)

                TextEditor(text: Binding(
                    get: { vpnManager.settings.excludedRoutesCSV },
                    set: {
                        vpnManager.settings.excludedRoutesCSV = $0
                        vpnManager.persistSettingsLocally()
                    }
                ))
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(BlueGuardTheme.textPrimary)
                .scrollContentBackground(.hidden)
                .frame(minHeight: 84)
                .padding(8)
                .background(BlueGuardTheme.surface)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .stroke(BlueGuardTheme.borderSoft, lineWidth: 1)
                )
                .onDisappear {
                    vpnManager.saveSettings()
                }

                HStack(spacing: 8) {
                    ForEach(quickCIDRs, id: \.self) { cidr in
                        Button("+ \(cidr)") {
                            vpnManager.appendExcludedRoute(cidr)
                        }
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.primary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(BlueGuardTheme.softContainer)
                        .clipShape(Capsule())
                    }
                }
            }
        }
        .padding(16)
        .blueGuardCard()
    }

    private var updatesCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            sectionTitle("Обновления", icon: "arrow.triangle.2.circlepath")

            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Версия \(vpnManager.currentVersionName) (\(vpnManager.currentVersionCode))")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(BlueGuardTheme.textPrimary)
                    Text(vpnManager.updateStatusText)
                        .font(.caption)
                        .foregroundStyle(BlueGuardTheme.textAccent)
                }
                Spacer()
                if vpnManager.isCheckingUpdates {
                    ProgressView()
                        .tint(BlueGuardTheme.primary)
                }
            }

            Button {
                Task {
                    await vpnManager.checkForUpdates(manual: true)
                }
            } label: {
                HStack {
                    Image(systemName: "arrow.clockwise")
                    Text("Проверить обновления")
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(BlueGuardTheme.onPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
                .background(BlueGuardTheme.primary)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .disabled(vpnManager.isCheckingUpdates)
        }
        .padding(16)
        .blueGuardCard()
    }

    private var diagnosticsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionTitle("Параметры туннеля", icon: "gauge.with.dots.needle.bottom.50percent")

            diagnosticRow(
                label: "Лимит памяти расширения",
                value: String(format: "%.0f MB", vpnManager.telemetry.memoryLimitMB)
            )
            diagnosticRow(
                label: "Задержка переподключения",
                value: "\(vpnManager.reconnectDelayMs) мс"
            )
            diagnosticRow(
                label: "App Group",
                value: AppGroupConstants.suiteName
            )
        }
        .padding(16)
        .blueGuardCard()
    }

    private func diagnosticRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(BlueGuardTheme.textAccent)
            Spacer()
            Text(value)
                .font(.caption.weight(.semibold))
                .foregroundStyle(BlueGuardTheme.textPrimary)
        }
    }

    private func sectionTitle(_ title: String, icon: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(BlueGuardTheme.primary)
            Text(title)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(BlueGuardTheme.textPrimary)
        }
    }
}
