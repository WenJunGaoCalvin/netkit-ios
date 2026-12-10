import SwiftUI

struct PingView: View {
    var initialTarget: String?
    var autoMode: PingModel.Mode?
    var autoCount: Int?

    @EnvironmentObject var store: AppStore
    @StateObject private var model = PingModel()
    @State private var target = ""
    @State private var customPort = "8080"
    @FocusState private var focused: Bool

    private let cols = [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())]

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                TextField("Host or IP", text: $target)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .focused($focused)
                    .font(.system(.body, design: .monospaced))
                    .padding(10)
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
                if model.running {
                    Button(role: .destructive) { model.stop() } label: {
                        Label("Stop", systemImage: "stop.fill").labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderedProminent).tint(.red)
                }
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack {
                    ForEach(quickTargets, id: \.self) { t in
                        Button(t) { target = t }
                            .buttonStyle(.bordered)
                            .font(.caption.monospaced())
                    }
                }
            }

            LazyVGrid(columns: cols, spacing: 8) {
                PingButton(title: "Ping ×4", icon: "4.circle") { go(.icmp, 4) }
                PingButton(title: "Ping ×20", icon: "20.circle") { go(.icmp, 20) }
                PingButton(title: "Continuous", icon: "infinity") { go(.icmp, nil) }
                PingButton(title: "TCP 22", icon: "lock.shield") { go(.tcp(22), 4) }
                PingButton(title: "TCP 80", icon: "globe") { go(.tcp(80), 4) }
                PingButton(title: "TCP 443", icon: "lock") { go(.tcp(443), 4) }
                PingButton(title: "TCP 1883", icon: "dot.radiowaves.left.and.right") { go(.tcp(1883), 4) }
                HStack(spacing: 4) {
                    TextField("port", text: $customPort)
                        .keyboardType(.numberPad)
                        .font(.caption.monospaced())
                        .frame(width: 52)
                        .textFieldStyle(.roundedBorder)
                    Button("TCP") {
                        if let p = UInt16(customPort) { go(.tcp(p), 4) }
                    }
                    .buttonStyle(.bordered)
                    .font(.caption)
                }
                PingButton(title: "Router", icon: "wifi.router") {
                    if let g = NetInfo.primaryIPv4() { target = IPv4.string(g.likelyGateway); go(.icmp, 10) }
                }
            }
            .disabled(model.running)

            StatsCard(model: model)

            ScrollViewReader { proxy in
                List(model.lines) { line in
                    Text(line.text)
                        .font(.system(.footnote, design: .monospaced))
                        .foregroundStyle(line.ok ? Color.primary : Color.red)
                        .id(line.id)
                }
                .listStyle(.plain)
                .onChange(of: model.lines.count) { _, _ in
                    if let last = model.lines.last { withAnimation { proxy.scrollTo(last.id, anchor: .bottom) } }
                }
            }
        }
        .padding(.horizontal)
        .navigationTitle("Ping")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if target.isEmpty { target = initialTarget ?? store.recentPingTargets.first ?? "" }
            if let m = autoMode, model.lines.isEmpty, !target.isEmpty { go(m, autoCount) }
        }
        .onDisappear { model.stop() }
    }

    private var quickTargets: [String] {
        var list: [String] = []
        if let g = NetInfo.primaryIPv4() { list.append(IPv4.string(g.likelyGateway)) }
        list += ["1.1.1.1", "8.8.8.8", "google.com"]
        list += store.recentPingTargets
        var seen = Set<String>()
        return list.filter { seen.insert($0).inserted }
    }

    private func go(_ mode: PingModel.Mode, _ count: Int?) {
        focused = false
        let t = target.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return }
        store.rememberPingTarget(t)
        model.start(t, mode: mode, count: count)
    }
}

private struct PingButton: View {
    let title: String
    let icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 4) {
                Image(systemName: icon).font(.title3)
                Text(title).font(.caption2.weight(.semibold)).lineLimit(1)
            }
            .frame(maxWidth: .infinity, minHeight: 52)
        }
        .buttonStyle(.bordered)
    }
}

private struct StatsCard: View {
    @ObservedObject var model: PingModel

    var body: some View {
        HStack {
            stat("sent", "\(model.sent)")
            stat("loss", String(format: "%.0f%%", model.lossPercent), warn: model.lossPercent > 0)
            stat("min", fmt(model.minMs))
            stat("avg", fmt(model.avgMs))
            stat("max", fmt(model.maxMs))
            stat("jitter", fmt(model.jitterMs))
        }
        .padding(.vertical, 8)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
    }

    private func fmt(_ v: Double?) -> String { v.map { String(format: "%.1f", $0) } ?? "–" }

    private func stat(_ k: String, _ v: String, warn: Bool = false) -> some View {
        VStack(spacing: 2) {
            Text(v).font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .foregroundStyle(warn ? .orange : .primary)
            Text(k).font(.caption2).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
    }
}
