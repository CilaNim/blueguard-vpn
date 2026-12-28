import SwiftUI

@main
struct BlueGuardVPNApp: App {
    @StateObject private var vpnManager = VpnManager()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vpnManager)
                .preferredColorScheme(.light)
                .tint(BlueGuardTheme.primary)
                .task {
                    await vpnManager.load()
                    await vpnManager.checkForUpdates(manual: false)
                }
        }
    }
}
