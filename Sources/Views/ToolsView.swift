import SwiftUI

enum ToolRoute: Hashable {
    case scan
    case ping(target: String?, mode: PingModel.Mode?, count: Int?)
    case sshCommand(hostID: UUID?)
    case device(ScannedDevice)
}

struct ToolsView: View {
    @Binding var tab: AppTab
    @EnvironmentObject var store: AppStore
    @State private var path = NavigationPath()
    @State private var newHost: SSHHost?

    private let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]

    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    NetworkBadge()

                    LazyVGrid(columns: columns, spacing: 12) {
                        ToolButton(title: "Scan Network", subtitle: "Find devices", icon: "wifi", color: .teal) {
                            path.append(ToolRoute.scan)
                        }
                        ToolButton(title: "Ping", subtitle: "ICMP & TCP", icon: "waveform.path.ecg", color: .green) {
                            path.append(ToolRoute.ping(target: nil, mode: nil, count: nil))
                        }
                        ToolButton(title: "Terminal", subtitle: "SSH shell", icon: "apple.terminal.fill", color: .indigo) {
                            tab = .hosts
                        }
                        ToolButton(title: "SSH Command", subtitle: "Run & show output", icon: "chevron.left.forwardslash.chevron.right", color: .orange) {
                            path.append(ToolRoute.sshCommand(hostID: nil))
                        }
                        ToolButton(title: "MQTT Monitor", subtitle: "Live topics", icon: "dot.radiowaves.left.and.right", color: .pink) {
                            tab = .mqtt
                        }
                        ToolButton(title: "New Host", subtitle: "Save SSH login", icon: "plus.rectangle.on.rectangle", color: .blue) {
                            newHost = SSHHost()
                        }
                    }

                    Text("Quick ping tests").font(.headline).padding(.top, 4)
                    LazyVGrid(columns: columns, spacing: 12) {
                        QuickPing(title: "Router", detail: gatewayString ?? "—") {
                            if let g = gatewayString { path.append(ToolRoute.ping(target: g, mode: .icmp, count: 10)) }
                        }
                        QuickPing(title: "Cloudflare", detail: "1.1.1.1") {
                            path.append(ToolRoute.ping(target: "1.1.1.1", mode: .icmp, count: 10))
                        }
                        QuickPing(title: "Google DNS", detail: "8.8.8.8") {
                            path.append(ToolRoute.ping(target: "8.8.8.8", mode: .icmp, count: 10))
                        }
                        QuickPing(title: "Internet (TCP 443)", detail: "google.com") {
                            path.append(ToolRoute.ping(target: "google.com", mode: .tcp(443), count: 10))
                        }
                    }
                }
                .padding()
            }
            .navigationTitle("NetKit")
            .navigationDestination(for: ToolRoute.self) { route in
                switch route {
                case .scan:
                    ScanView(path: $path)
                case let .ping(target, mode, count):
                    PingView(initialTarget: target, autoMode: mode, autoCount: count)
                case .sshCommand(let id):
                    SSHCommandView(initialHostID: id)
                case .device(let d):
                    DeviceDetailView(device: d, path: $path)
                }
            }
            .sheet(item: $newHost) { h in
                HostEditor(host: h, isNew: true)
            }
        }
    }

    private var gatewayString: String? {
        NetInfo.primaryIPv4().map { IPv4.string($0.likelyGateway) }
    }
}

struct NetworkBadge: View {
    @State private var info: InterfaceInfo?

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: info == nil ? "wifi.slash" : "wifi")
                .font(.title2)
                .foregroundStyle(info == nil ? .red : .teal)
            VStack(alignment: .leading, spacing: 2) {
                if let info {
                    Text(IPv4.string(info.address)).font(.system(.headline, design: .monospaced))
                    Text("\(info.name) · \(info.cidr)").font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("No IPv4 network").font(.headline)
                    Text("Join Wi-Fi to scan your LAN").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button { info = NetInfo.primaryIPv4() } label: { Image(systemName: "arrow.clockwise") }
        }
        .padding()
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14))
        .onAppear { info = NetInfo.primaryIPv4() }
    }
}

struct ToolButton: View {
    let title: String
    let subtitle: String
    let icon: String
    let color: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                Image(systemName: icon)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(color)
                    .frame(width: 44, height: 44)
                    .background(color.opacity(0.15), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.headline).foregroundStyle(.primary)
                    Text(subtitle).font(.caption).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 110, alignment: .leading)
            .padding(14)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 16))
        }
        .buttonStyle(.plain)
    }
}

struct QuickPing: View {
    let title: String
    let detail: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack {
                Image(systemName: "bolt.horizontal.circle.fill").foregroundStyle(.green)
                VStack(alignment: .leading) {
                    Text(title).font(.subheadline.weight(.semibold))
                    Text(detail).font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .frame(maxWidth: .infinity)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
    }
}
