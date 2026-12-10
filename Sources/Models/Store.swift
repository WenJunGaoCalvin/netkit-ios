import Foundation
import SwiftUI

struct SSHHost: Identifiable, Codable, Hashable {
    enum AuthKind: String, Codable, CaseIterable, Identifiable {
        case password, key
        var id: String { rawValue }
        var title: String { self == .password ? "Password" : "Private key" }
    }

    var id = UUID()
    var label: String = ""
    var hostname: String = ""
    var port: Int = 22
    var username: String = ""
    var auth: AuthKind = .password
    var group: String = ""

    var display: String { label.isEmpty ? hostname : label }
    var subtitle: String { "\(username)@\(hostname)" + (port == 22 ? "" : ":\(port)") }
    var knownHostID: String { "\(hostname):\(port)" }

    // Secrets live in the Keychain, never in the JSON file.
    var passwordKey: String { "host.\(id.uuidString).password" }
    var privateKeyKey: String { "host.\(id.uuidString).key" }
    var passphraseKey: String { "host.\(id.uuidString).passphrase" }
}

struct Snippet: Identifiable, Codable, Hashable {
    var id = UUID()
    var name: String
    var command: String
}

struct MQTTProfile: Codable, Equatable {
    var host: String = "192.168.1.10"
    var port: Int = 1883
    var username: String = ""
    var tls: Bool = false
    var allowUntrustedCert: Bool = false
    var topics: [String] = ["#"]

    static let passwordKey = "mqtt.password"
}

private struct Persisted: Codable {
    var hosts: [SSHHost] = []
    var snippets: [Snippet] = [
        Snippet(name: "Uptime", command: "uptime"),
        Snippet(name: "Disk", command: "df -h"),
        Snippet(name: "Memory", command: "free -h"),
        Snippet(name: "Top (1 shot)", command: "top -b -n 1 | head -20"),
        Snippet(name: "Failed services", command: "systemctl --failed"),
        Snippet(name: "GPU", command: "nvidia-smi"),
    ]
    var mqtt = MQTTProfile()
    var recentPingTargets: [String] = []
}

@MainActor
final class AppStore: ObservableObject {
    @Published var hosts: [SSHHost] = [] { didSet { save() } }
    @Published var snippets: [Snippet] = [] { didSet { save() } }
    @Published var mqtt = MQTTProfile() { didSet { save() } }
    @Published var recentPingTargets: [String] = [] { didSet { save() } }

    // Terminal appearance lives in UserDefaults ("terminal.fontSize", "terminal.theme")
    // and is read with @AppStorage in the views.

    private var loading = true
    private let url: URL = {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("netkit.json")
    }()

    init() {
        let p = (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Persisted.self, from: $0) } ?? Persisted()
        hosts = p.hosts
        snippets = p.snippets
        mqtt = p.mqtt
        recentPingTargets = p.recentPingTargets
        loading = false
    }

    private func save() {
        guard !loading else { return }
        let p = Persisted(hosts: hosts, snippets: snippets, mqtt: mqtt, recentPingTargets: recentPingTargets)
        if let data = try? JSONEncoder().encode(p) {
            try? data.write(to: url, options: [.atomic, .completeFileProtection])
        }
    }

    func upsert(_ host: SSHHost) {
        if let i = hosts.firstIndex(where: { $0.id == host.id }) { hosts[i] = host } else { hosts.append(host) }
    }

    func delete(_ host: SSHHost) {
        hosts.removeAll { $0.id == host.id }
        Keychain.set(nil, for: host.passwordKey)
        Keychain.set(nil, for: host.privateKeyKey)
        Keychain.set(nil, for: host.passphraseKey)
    }

    func rememberPingTarget(_ t: String) {
        var list = recentPingTargets.filter { $0 != t }
        list.insert(t, at: 0)
        recentPingTargets = Array(list.prefix(8))
    }
}
