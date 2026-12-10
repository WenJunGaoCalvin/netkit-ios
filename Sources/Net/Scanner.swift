import Foundation

struct ScannedDevice: Identifiable, Hashable {
    var id: UInt32 { ip }
    let ip: UInt32
    var hostname: String?
    var bonjourNames: [String] = []
    var services: Set<String> = []
    var openPorts: [UInt16] = []
    var pingMs: Double?
    var isSelf = false
    var isGateway = false

    var ipString: String { IPv4.string(ip) }
    var title: String { bonjourNames.first ?? hostname ?? ipString }
    var hasSSH: Bool { openPorts.contains(22) || services.contains("_ssh._tcp") }
    var hasMQTT: Bool { openPorts.contains(1883) || services.contains("_mqtt._tcp") }
}

@MainActor
final class NetworkScanner: ObservableObject {
    @Published private(set) var devices: [ScannedDevice] = []
    @Published private(set) var running = false
    @Published private(set) var phase = ""
    @Published private(set) var progress: Double = 0
    @Published private(set) var iface: InterfaceInfo?
    @Published var error: String?

    static let defaultPorts: [UInt16] = [22, 80, 443, 445, 554, 1883, 3389, 5000, 5900, 8080, 8443, 8883, 9100, 62078]

    private var task: Task<Void, Never>?
    private let bonjour = BonjourBrowser()
    private var byIP: [UInt32: ScannedDevice] = [:]

    init() {
        bonjour.onFound = { [weak self] ip, name, type in
            guard let self else { return }
            var d = self.byIP[ip] ?? ScannedDevice(ip: ip)
            if !d.bonjourNames.contains(name) { d.bonjourNames.append(name) }
            d.services.insert(type)
            self.byIP[ip] = d
            if self.isInSubnet(ip) { self.publish() }
        }
    }

    func start(ports: [UInt16] = NetworkScanner.defaultPorts) {
        stop()
        error = nil
        guard let info = NetInfo.primaryIPv4() else {
            error = "No IPv4 network. Connect to Wi-Fi and try again."
            return
        }
        iface = info
        byIP = [:]
        devices = []
        running = true
        progress = 0
        bonjour.start()

        let targets = info.scanTargets
        task = Task { [weak self] in
            guard let self else { return }

            self.phase = "Pinging \(targets.count) addresses…"
            let pings = await IO.run { ICMPSocket.sweep(targets, timeout: 1.5) }
            if Task.isCancelled { return }
            for (ip, ms) in pings { self.mark(ip) { $0.pingMs = ms } }
            self.progress = 0.25

            // Probe ports in chunks so results stream into the list.
            let chunk = 32
            var done = 0
            for start in stride(from: 0, to: targets.count, by: chunk) {
                if Task.isCancelled { return }
                let hosts = Array(targets[start..<min(start + chunk, targets.count)])
                self.phase = "Probing \(IPv4.string(hosts.first!))…"
                let probeList = hosts.flatMap { ip in ports.map { TCPProbe.Target(ip: ip, port: $0) } }
                let res = await IO.run { TCPProbe.probe(probeList, timeout: 0.7) }
                for (t, outcome) in res where outcome.hostAlive {
                    self.mark(t.ip) { d in
                        if case .open = outcome, !d.openPorts.contains(t.port) {
                            d.openPorts.append(t.port)
                            d.openPorts.sort()
                        }
                    }
                }
                done += hosts.count
                self.progress = 0.25 + 0.6 * Double(done) / Double(max(1, targets.count))
            }

            self.mark(info.address) { $0.isSelf = true; $0.hostname = "This iPhone" }
            if self.byIP[info.likelyGateway] != nil { self.mark(info.likelyGateway) { $0.isGateway = true } }

            self.phase = "Looking up names…"
            let alive = Array(self.byIP.keys.filter { self.isInSubnet($0) })
            await withTaskGroup(of: (UInt32, String?).self) { group in
                for ip in alive where self.byIP[ip]?.hostname == nil {
                    group.addTask { (ip, await IO.run { IPv4.reverseName(ip) }) }
                }
                for await (ip, name) in group {
                    if let name { self.mark(ip) { $0.hostname = name } }
                }
            }
            self.progress = 1
            self.phase = "\(self.devices.count) devices on \(info.cidr)"
            self.running = false
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        if running { phase = "Stopped" }
        running = false
        // Leave Bonjour running briefly after a scan so late names still arrive.
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
            if self?.running == false { self?.bonjour.stop() }
        }
    }

    private func isInSubnet(_ ip: UInt32) -> Bool {
        guard let iface else { return false }
        let mask: UInt32 = iface.prefix < 24 ? 0xFFFF_FF00 : iface.mask
        return ip & mask == iface.address & mask
    }

    private func mark(_ ip: UInt32, _ update: (inout ScannedDevice) -> Void) {
        var d = byIP[ip] ?? ScannedDevice(ip: ip)
        update(&d)
        byIP[ip] = d
        publish()
    }

    private func publish() {
        // Bonjour-only entries count once the sweep has also seen them or they resolved in-subnet.
        devices = byIP.values.filter { isInSubnet($0.ip) }.sorted { $0.ip < $1.ip }
    }
}
