import SwiftUI

struct ScanView: View {
    @Binding var path: NavigationPath
    @StateObject private var scanner = NetworkScanner()
    @State private var filter = ""
    @State private var onlySSH = false

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        VStack(alignment: .leading) {
                            Text(scanner.iface?.cidr ?? "Local network")
                                .font(.system(.headline, design: .monospaced))
                            Text(scanner.phase.isEmpty ? "Ping sweep + TCP probes + Bonjour" : scanner.phase)
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            scanner.running ? scanner.stop() : scanner.start()
                        } label: {
                            Label(scanner.running ? "Stop" : "Scan", systemImage: scanner.running ? "stop.fill" : "dot.radiowaves.right")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(scanner.running ? .red : .teal)
                    }
                    if scanner.running { ProgressView(value: scanner.progress) }
                    if let e = scanner.error { Text(e).font(.caption).foregroundStyle(.red) }
                }
                Toggle("Only SSH hosts", isOn: $onlySSH)
            } footer: {
                Text("iOS does not expose the ARP table, so MAC addresses are unavailable. If nothing is found, allow Local Network access in Settings › Privacy & Security › Local Network.")
            }

            Section("\(shown.count) devices") {
                ForEach(shown) { d in
                    Button { path.append(ToolRoute.device(d)) } label: { DeviceRow(device: d) }
                        .buttonStyle(.plain)
                }
            }
        }
        .searchable(text: $filter, prompt: "Filter by IP or name")
        .navigationTitle("Network Scan")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { if scanner.devices.isEmpty && !scanner.running { scanner.start() } }
        .onDisappear { scanner.stop() }
    }

    private var shown: [ScannedDevice] {
        scanner.devices.filter { d in
            (!onlySSH || d.hasSSH) &&
            (filter.isEmpty || d.ipString.contains(filter) || d.title.localizedCaseInsensitiveContains(filter))
        }
    }
}

struct DeviceRow: View {
    let device: ScannedDevice

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .frame(width: 32, height: 32)
                .background(Color.teal.opacity(0.15), in: RoundedRectangle(cornerRadius: 8))
                .foregroundStyle(.teal)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(device.title).font(.subheadline.weight(.semibold)).lineLimit(1)
                    if device.isSelf { Pill("you") }
                    if device.isGateway { Pill("router") }
                }
                Text(device.ipString).font(.caption.monospaced()).foregroundStyle(.secondary)
                if !device.openPorts.isEmpty {
                    Text(device.openPorts.map { TCPProbe.serviceName($0) }.joined(separator: " · "))
                        .font(.caption2).foregroundStyle(.teal)
                }
            }
            Spacer()
            if let ms = device.pingMs {
                Text(String(format: "%.0f ms", ms)).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
        }
        .contentShape(Rectangle())
    }

    private var icon: String {
        if device.isSelf { return "iphone" }
        if device.isGateway { return "wifi.router" }
        if device.openPorts.contains(62078) { return "iphone" }
        if device.services.contains("_airplay._tcp") || device.services.contains("_googlecast._tcp") { return "tv" }
        if device.openPorts.contains(9100) || device.services.contains("_ipp._tcp") { return "printer" }
        if device.hasSSH { return "terminal" }
        if device.openPorts.contains(554) { return "video" }
        return "desktopcomputer"
    }
}

struct Pill: View {
    let text: String
    init(_ t: String) { text = t }
    var body: some View {
        Text(text).font(.caption2.weight(.bold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(Color.teal.opacity(0.2), in: Capsule())
    }
}

struct DeviceDetailView: View {
    let device: ScannedDevice
    @Binding var path: NavigationPath
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var sessions: SessionManager
    @State private var editing: SSHHost?
    @State private var afterSave: AfterSave = .terminal
    private enum AfterSave { case terminal, command }
    @State private var portResults: [UInt16: TCPProbe.Outcome] = [:]
    @State private var probing = false

    var body: some View {
        List {
            Section {
                LabeledContent("IP", value: device.ipString)
                if let h = device.hostname { LabeledContent("Hostname", value: h) }
                ForEach(device.bonjourNames, id: \.self) { LabeledContent("Bonjour", value: $0) }
                if let ms = device.pingMs { LabeledContent("Ping", value: String(format: "%.1f ms", ms)) }
            }

            Section("Actions") {
                Button { path.append(ToolRoute.ping(target: device.ipString, mode: .icmp, count: 10)) } label: {
                    Label("Ping ×10", systemImage: "waveform.path.ecg")
                }
                Button { path.append(ToolRoute.ping(target: device.ipString, mode: nil, count: nil)) } label: {
                    Label("Ping tests…", systemImage: "slider.horizontal.3")
                }
                if device.hasSSH {
                    Button { openTerminal() } label: { Label("Open SSH terminal", systemImage: "apple.terminal") }
                    Button {
                        if let h = savedHost {
                            path.append(ToolRoute.sshCommand(hostID: h.id))
                        } else {
                            afterSave = .command
                            editing = prefilledHost
                        }
                    } label: { Label("Run SSH command", systemImage: "chevron.left.forwardslash.chevron.right") }
                }
                if device.hasMQTT {
                    Button {
                        store.mqtt.host = device.ipString
                        store.mqtt.port = 1883
                    } label: { Label("Use as MQTT broker", systemImage: "dot.radiowaves.left.and.right") }
                }
                Button { Task { await probeCommonPorts() } } label: {
                    Label(probing ? "Probing…" : "Probe 30 common ports", systemImage: "network")
                }
                .disabled(probing)
            }

            Section("Open ports") {
                if openPorts.isEmpty { Text("None found").foregroundStyle(.secondary) }
                ForEach(openPorts, id: \.self) { p in
                    HStack {
                        Text("\(p)").font(.body.monospaced())
                        Spacer()
                        Text(TCPProbe.serviceName(p)).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .navigationTitle(device.title)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editing) { h in
            HostEditor(host: h, isNew: true) { saved in
                switch afterSave {
                case .terminal: sessions.open(saved)
                case .command: path.append(ToolRoute.sshCommand(hostID: saved.id))
                }
            }
        }
    }

    private var openPorts: [UInt16] {
        guard !portResults.isEmpty else { return device.openPorts }
        var out: [UInt16] = []
        for (port, outcome) in portResults {
            if case .open = outcome { out.append(port) }
        }
        return out.sorted()
    }

    private var savedHost: SSHHost? { store.hosts.first { $0.hostname == device.ipString } }

    private var prefilledHost: SSHHost {
        var h = SSHHost()
        h.hostname = device.ipString
        h.label = device.bonjourNames.first ?? device.hostname ?? ""
        return h
    }

    private func openTerminal() {
        if let h = savedHost {
            sessions.open(h)
        } else {
            afterSave = .terminal
            editing = prefilledHost
        }
    }

    private func probeCommonPorts() async {
        probing = true
        let ports: [UInt16] = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 993, 1883, 3000, 3306, 3389,
                               5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8883, 9000, 9090, 9100, 62078]
        let targets = ports.map { TCPProbe.Target(ip: device.ip, port: $0) }
        let res = await IO.run { TCPProbe.probe(targets, timeout: 1.5) }
        var out: [UInt16: TCPProbe.Outcome] = [:]
        for (t, o) in res { out[t.port] = o }
        portResults = out
        probing = false
    }
}
