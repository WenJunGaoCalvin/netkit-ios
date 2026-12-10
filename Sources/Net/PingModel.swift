import Foundation

struct PingLine: Identifiable {
    let id = UUID()
    let text: String
    let ok: Bool
}

@MainActor
final class PingModel: ObservableObject {
    enum Mode: Hashable {
        case icmp
        case tcp(UInt16)

        var label: String {
            switch self {
            case .icmp: return "ICMP"
            case .tcp(let p): return "TCP \(p)"
            }
        }
    }

    @Published private(set) var lines: [PingLine] = []
    @Published private(set) var running = false
    @Published private(set) var sent = 0
    @Published private(set) var received = 0
    @Published private(set) var minMs: Double?
    @Published private(set) var maxMs: Double?
    @Published private(set) var avgMs: Double?
    @Published private(set) var jitterMs: Double?
    @Published private(set) var target = ""
    @Published private(set) var mode: Mode = .icmp

    private var task: Task<Void, Never>?
    private var samples: [Double] = []

    var lossPercent: Double { sent == 0 ? 0 : Double(sent - received) / Double(sent) * 100 }

    /// `count == nil` pings until stopped.
    func start(_ host: String, mode: Mode, count: Int?, interval: TimeInterval = 1.0) {
        stop()
        let host = host.trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty else { return }
        target = host
        self.mode = mode
        lines = []
        samples = []
        sent = 0; received = 0
        minMs = nil; maxMs = nil; avgMs = nil; jitterMs = nil
        running = true

        task = Task { [weak self] in
            guard let self else { return }
            guard let ip = await IO.run({ IPv4.resolve(host) }) else {
                self.append("Cannot resolve \(host)", ok: false)
                self.running = false
                return
            }
            let ipStr = IPv4.string(ip)
            self.append("\(mode.label) \(host)" + (ipStr == host ? "" : " (\(ipStr))"), ok: true)

            var socket: ICMPSocket?
            if mode == .icmp {
                socket = await IO.run { try? ICMPSocket() }
                if socket == nil {
                    self.append("Could not open ICMP socket", ok: false)
                    self.running = false
                    return
                }
            }

            var seq: UInt16 = 0
            while !Task.isCancelled {
                let began = Date()
                self.sent += 1
                switch mode {
                case .icmp:
                    let s = socket!
                    let currentSeq = seq
                    let reply: ICMPSocket.Reply? = await IO.run {
                        guard s.send(to: ip, seq: currentSeq) else { return nil }
                        return s.receive(until: Date.timeIntervalSinceReferenceDate + 1.0, stopAfter: 1).first
                    }
                    if let r = reply {
                        self.record(r.rttMs)
                        self.append(String(format: "seq=%d ttl=%@ time=%.1f ms", Int(currentSeq), r.ttl.map { "\($0)" } ?? "?", r.rttMs), ok: true)
                    } else {
                        self.append("seq=\(currentSeq) timeout", ok: false)
                    }
                case .tcp(let port):
                    let t = TCPProbe.Target(ip: ip, port: port)
                    let outcome = await IO.run { TCPProbe.probe([t], timeout: 2.0)[t] ?? .timeout }
                    switch outcome {
                    case .open(let ms):
                        self.record(ms)
                        self.append(String(format: "port %d open  time=%.1f ms", Int(port), ms), ok: true)
                    case .refused(let ms):
                        self.record(ms)
                        self.append(String(format: "port %d closed (RST)  time=%.1f ms", Int(port), ms), ok: true)
                    case .timeout:
                        self.append("port \(port) timeout", ok: false)
                    case .unreachable(let why):
                        self.append("port \(port) \(why)", ok: false)
                    }
                }
                seq &+= 1
                if let count, self.sent >= count { break }
                let wait = interval - Date().timeIntervalSince(began)
                if wait > 0 { try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000)) }
            }
            self.append(String(format: "%d sent, %d received, %.0f%% loss", self.sent, self.received, self.lossPercent), ok: self.received > 0)
            self.running = false
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        running = false
    }

    private func record(_ ms: Double) {
        received += 1
        if let last = samples.last {
            let d = abs(ms - last)
            jitterMs = jitterMs.map { $0 + (d - $0) / 16 } ?? d   // RFC 3550 style smoothing
        }
        samples.append(ms)
        minMs = min(minMs ?? ms, ms)
        maxMs = max(maxMs ?? ms, ms)
        avgMs = samples.reduce(0, +) / Double(samples.count)
    }

    private func append(_ s: String, ok: Bool) {
        lines.append(PingLine(text: s, ok: ok))
        if lines.count > 500 { lines.removeFirst(lines.count - 500) }
    }
}
