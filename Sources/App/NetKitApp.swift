import SwiftUI

@main
struct NetKitApp: App {
    @StateObject private var store = AppStore()
    @StateObject private var sessions = SessionManager()
    @StateObject private var mqtt = MQTTMonitor()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .environmentObject(sessions)
                .environmentObject(mqtt)
                .preferredColorScheme(.dark)
                .tint(.teal)
        }
    }
}

enum AppTab: Hashable { case tools, hosts, sessions, mqtt, settings }

struct RootView: View {
    @EnvironmentObject var sessions: SessionManager
    @State private var tab: AppTab = .tools

    var body: some View {
        TabView(selection: $tab) {
            ToolsView(tab: $tab)
                .tabItem { Label("Tools", systemImage: "square.grid.2x2.fill") }
                .tag(AppTab.tools)
            HostsView()
                .tabItem { Label("Hosts", systemImage: "server.rack") }
                .tag(AppTab.hosts)
            SessionsView()
                .tabItem { Label("Terminal", systemImage: "apple.terminal") }
                .badge(sessions.sessions.count)
                .tag(AppTab.sessions)
            MQTTView()
                .tabItem { Label("MQTT", systemImage: "dot.radiowaves.left.and.right") }
                .tag(AppTab.mqtt)
            SettingsView()
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(AppTab.settings)
        }
        .fullScreenCover(item: $sessions.focused) { session in
            TerminalScreen(session: session)
        }
    }
}
