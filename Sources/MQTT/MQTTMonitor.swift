import Foundation
import CocoaMQTT

@MainActor
final class MQTTMonitor: ObservableObject {
    struct Message: Identifiable, Hashable {
        let id = UUID()
        let topic: String
        let payload: String
        let bytes: Int
        let retained: Bool
        let date: Date
    }

    @Published private(set) var connected = false
    @Published private(set) var status = "Disconnected"
    @Published private(set) var feed: [Message] = []
    @Published private(set) var latest: [String: Message] = [:]
    @Published private(set) var received = 0
    @Published private(set) var subscribed: [String] = []
    @Published var paused = false

    private var client: CocoaMQTT?
    private let maxFeed = 1000

    var latestSorted: [Message] { latest.values.sorted { $0.topic < $1.topic } }

    func connect(_ profile: MQTTProfile) {
        disconnect()
        let id = "netkit-" + String(UUID().uuidString.prefix(8))
        let c = CocoaMQTT(clientID: id, host: profile.host, port: UInt16(clamping: profile.port))
        c.username = profile.username.isEmpty ? nil : profile.username
        c.password = Keychain.get(MQTTProfile.passwordKey)
        c.keepAlive = 30
        c.cleanSession = true
        c.autoReconnect = true
        c.enableSSL = profile.tls
        c.allowUntrustCACertificate = profile.allowUntrustedCert

        let topics = profile.topics.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        c.didConnectAck = { [weak self] mqtt, ack in
            guard let self else { return }
            if ack == .accept {
                self.connected = true
                self.status = "Connected to \(profile.host):\(profile.port)"
                for t in topics { mqtt.subscribe(t, qos: .qos0) }
                self.subscribed = topics
            } else {
                self.connected = false
                self.status = "Broker rejected connection: \(ack)"
            }
        }
        c.didReceiveMessage = { [weak self] _, msg, _ in
            self?.ingest(msg)
        }
        c.didDisconnect = { [weak self] _, err in
            guard let self else { return }
            self.connected = false
            self.status = err.map { "Disconnected: \($0.localizedDescription)" } ?? "Disconnected"
        }

        client = c
        status = "Connecting to \(profile.host):\(profile.port)…"
        if !c.connect() { status = "Could not open socket" }
    }

    func disconnect() {
        client?.autoReconnect = false
        client?.disconnect()
        client = nil
        connected = false
        subscribed = []
        status = "Disconnected"
    }

    func subscribe(_ topic: String) {
        let t = topic.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty, let client, connected else { return }
        client.subscribe(t, qos: .qos0)
        if !subscribed.contains(t) { subscribed.append(t) }
    }

    func unsubscribe(_ topic: String) {
        client?.unsubscribe(topic)
        subscribed.removeAll { $0 == topic }
    }

    func publish(topic: String, payload: String, retain: Bool) {
        client?.publish(topic, withString: payload, qos: .qos0, retained: retain)
    }

    func clear() {
        feed = []
        latest = [:]
        received = 0
    }

    private func ingest(_ msg: CocoaMQTTMessage) {
        received += 1
        let text = msg.string ?? msg.payload.prefix(64).map { String(format: "%02x", $0) }.joined(separator: " ")
        let m = Message(topic: msg.topic, payload: text, bytes: msg.payload.count, retained: msg.retained, date: Date())
        latest[msg.topic] = m
        guard !paused else { return }
        feed.insert(m, at: 0)
        if feed.count > maxFeed { feed.removeLast(feed.count - maxFeed) }
    }
}
