import SwiftUI
import SecurityIslandCore
import SecurityIslandUI

@main
struct SecurityIslandApp: App {
    @NSApplicationDelegateAdaptor private var delegate: AppDelegate
    @StateObject private var bus: DecisionBus
    @StateObject private var userService = SystemUserService()
    @StateObject private var daemonClient: DaemonControlClient

    init() {
        let isDemo = ProcessInfo.processInfo.environment["SECURITY_ISLAND_DEMO"] == "1"
        let bus = DecisionBus()
        if isDemo {
            DemoSeeder.seed(bus: bus)
        }
        _bus = StateObject(wrappedValue: bus)
        _daemonClient = StateObject(wrappedValue: DaemonControlClient(bus: bus, isDemo: isDemo))
    }

    var body: some Scene {
        WindowGroup("Security Island") {
            MainDashboardView()
                .environmentObject(bus)
                .environmentObject(userService)
                .environmentObject(daemonClient)
                .task { daemonClient.start() }
        }
        .commands {
            SidebarCommands()
        }
    }
}

/// 'swift run' starts a plain program, which macOS keeps in the background
/// with no Dock icon and no keyboard input unless it asks for more.
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}
