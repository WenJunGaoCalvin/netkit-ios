import SwiftUI

struct MQTTView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var mqtt: MQTTMonitor
    @State private var mode = 0
    @State private var filter = ""
    @State private var showConfig = false
    @State private var showPublish = false
    @State private var newTopic = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 10) {
                statusCard
                HStack {
                    TextField("Add subscription, e.g. sensors/#", text: $newTopic)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .font(.system(.callout, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addTopic)
                    Button("Sub", action: addTopic).buttonStyle(.bordered).disabled(!mqtt.connected)
                }
                if !mqtt.subscribed.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack {
                            ForEach(mqtt.subscribed, id: \.self) { t in
                                HStack(spacing: 4) {
                                    Text(t).font(.caption.monospaced())
                                    Button { mqtt.unsubscribe(t); store.mqtt.topics.removeAll { $0 == t } } label: {
                                        Image(systemName: "xmark.circle.fill").font(.caption)
                                    }
                                }
                                .padding(.horizontal, 8).padding(.vertical, 4)
                                .background(Color.pink.opacity(0.18), in: Capsule())
                            }
                        }
                    }
                }
                Picker("", selection: $mode) {
                    Text("Latest (\(mqtt.latest.count))").tag(0)
                    Text("Live feed").tag(1)
                }
                .pickerStyle(.segmented)

                List {
                    if mode == 0 {
                        ForEach(latest) { MessageRow(m: $0, showTime: true) }
                    } else {
                        ForEach(feed) { MessageRow(m: $0, showTime: true) }
                    }
                }
                .listStyle(.plain)
                .overlay {
                    if mqtt.received == 0 {
                        ContentUnavailableView(mqtt.connected ? "Waiting for messages" : "Not connected",
                                               systemImage: "dot.radiowaves.left.and.right")
                    }
                }
            }
            .padding(.horizontal)
            .searchable(text: $filter, prompt: "Filter topic or payload")
            .navigationTitle("MQTT")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { mqtt.paused.toggle() } label: {
                        Image(systemName: mqtt.paused ? "play.fill" : "pause.fill")
                    }
                    Button { showPublish = true } label: { Image(systemName: "paperplane") }
                        .disabled(!mqtt.connected)
                    Menu {
                        Button("Broker settings") { showConfig = true }
                        Button("Clear messages", role: .destructive) { mqtt.clear() }
                    } label: { Image(systemName: "ellipsis.circle") }
                }
            }
            .sheet(isPresented: $showConfig) { MQTTConfigView() }
            .sheet(isPresented: $showPublish) { PublishView() }
        }
    }

    private var statusCard: some View {
        HStack {
            Circle().fill(mqtt.connected ? Color.green : Color.secondary).frame(width: 10, height: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(mqtt.status).font(.subheadline).lineLimit(2)
                Text("\(mqtt.received) msgs · \(store.mqtt.host):\(store.mqtt.port)" + (mqtt.paused ? " · paused" : ""))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(mqtt.connected ? "Disconnect" : "Connect") {
                mqtt.connected ? mqtt.disconnect() : mqtt.connect(store.mqtt)
            }
            .buttonStyle(.borderedProminent)
            .tint(mqtt.connected ? .red : .pink)
        }
        .padding()
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14))
    }

    private func matches(_ m: MQTTMonitor.Message) -> Bool {
        filter.isEmpty || m.topic.localizedCaseInsensitiveContains(filter) || m.payload.localizedCaseInsensitiveContains(filter)
    }
    private var latest: [MQTTMonitor.Message] { mqtt.latestSorted.filter(matches) }
    private var feed: [MQTTMonitor.Message] { mqtt.feed.filter(matches) }

    private func addTopic() {
        let t = newTopic.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { return }
        mqtt.subscribe(t)
        if !store.mqtt.topics.contains(t) { store.mqtt.topics.append(t) }
        newTopic = ""
    }
}

private struct MessageRow: View {
    let m: MQTTMonitor.Message
    var showTime = false

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(m.topic).font(.caption.monospaced().weight(.semibold)).foregroundStyle(.pink).lineLimit(1)
                if m.retained { Text("R").font(.caption2.bold()).foregroundStyle(.orange) }
                Spacer()
                if showTime { Text(m.date, style: .time).font(.caption2).foregroundStyle(.secondary) }
            }
            Text(m.payload).font(.system(.callout, design: .monospaced)).lineLimit(6).textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }
}

struct MQTTConfigView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var mqtt: MQTTMonitor
    @Environment(\.dismiss) private var dismiss
    @State private var p = MQTTProfile()
    @State private var password = ""
    @State private var portText = "1883"
    @State private var topicsText = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Broker") {
                    TextField("Host", text: $p.host).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    TextField("Port", text: $portText).keyboardType(.numberPad)
                    Toggle("TLS", isOn: $p.tls)
                    if p.tls { Toggle("Allow self-signed certificate", isOn: $p.allowUntrustedCert) }
                }
                Section("Auth (optional)") {
                    TextField("Username", text: $p.username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("Password", text: $password)
                }
                Section {
                    TextField("One topic per line", text: $topicsText, axis: .vertical)
                        .font(.system(.body, design: .monospaced))
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .lineLimit(3...8)
                } header: { Text("Subscribe on connect") } footer: { Text("Use + and # wildcards, e.g. home/+/temp or sensors/#") }
            }
            .navigationTitle("MQTT Broker")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save & Connect") {
                        p.port = Int(portText) ?? 1883
                        p.topics = topicsText.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                        store.mqtt = p
                        Keychain.set(password, for: MQTTProfile.passwordKey)
                        mqtt.connect(p)
                        dismiss()
                    }
                }
            }
            .onAppear {
                p = store.mqtt
                portText = String(p.port)
                topicsText = p.topics.joined(separator: "\n")
                password = Keychain.get(MQTTProfile.passwordKey) ?? ""
            }
        }
    }
}

struct PublishView: View {
    @EnvironmentObject var mqtt: MQTTMonitor
    @Environment(\.dismiss) private var dismiss
    @AppStorage("mqtt.lastPublishTopic") private var topic = ""
    @State private var payload = ""
    @State private var retain = false

    var body: some View {
        NavigationStack {
            Form {
                TextField("Topic", text: $topic).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
                TextField("Payload", text: $payload, axis: .vertical).lineLimit(2...10)
                    .font(.system(.body, design: .monospaced))
                Toggle("Retain", isOn: $retain)
            }
            .navigationTitle("Publish")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Send") { mqtt.publish(topic: topic, payload: payload, retain: retain); dismiss() }
                        .disabled(topic.isEmpty)
                }
            }
        }
        .presentationDetents([.medium])
    }
}
