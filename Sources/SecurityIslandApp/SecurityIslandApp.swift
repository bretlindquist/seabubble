import SwiftUI
import AppKit
import ServiceManagement
import SecurityIslandCore
import SecurityIslandUI

@main
struct SecurityIslandApp: App {
    @StateObject private var bus: DecisionBus
    @StateObject private var userService = SystemUserService()
    @StateObject private var daemonClient: DaemonControlClient
    @State private var didStart = false

    private let demoMode: Bool

    init() {
        let busInstance = DecisionBus()
        let isDemo = ProcessInfo.processInfo.environment["SECURITY_ISLAND_DEMO"] == "1"
        let daemonClient = DaemonControlClient(bus: busInstance, isDemo: isDemo)
        _bus = StateObject(wrappedValue: busInstance)
        _daemonClient = StateObject(wrappedValue: daemonClient)
        self.demoMode = isDemo

        if #available(macOS 13.0, *) {
            do {
                let service = SMAppService.agent(plistName: "com.seabubble.daemon.plist")
                if service.status == .notRegistered {
                    try service.register()
                    print("Successfully registered SMAppService daemon.")
                } else {
                    print("SMAppService daemon already registered or requires approval. Status: \(service.status)")
                }
            } catch {
                print("Failed to register SMAppService daemon: \(error)")
            }
        }
    }

    var body: some Scene {
        WindowGroup("Security Island") {
            MainDashboardView()
            .environmentObject(bus)
            .environmentObject(userService)
            .environmentObject(daemonClient)
            .onAppear {
                guard !didStart else { return }
                didStart = true
                daemonClient.start()

                if demoMode {
                    DemoSeeder.seed(bus: bus)
                }
            }
        }
        .commands {
            SidebarCommands()
        }
    }
}
