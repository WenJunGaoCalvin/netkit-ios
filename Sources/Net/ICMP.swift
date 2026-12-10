import Foundation
import Darwin

/// Unprivileged ICMP echo using a SOCK_DGRAM/IPPROTO_ICMP socket (the same
/// mechanism as Apple's SimplePing sample). Not thread-safe: use one instance
/// per task. All calls block, so run them via `IO.run`.
final class ICMPSocket {
    private let fd: Int32
    private let token: UInt32 = .random(in: 1...UInt32.max) // tells our replies apart
    private let ident: UInt16 = .random(in: 1...UInt16.max)
    private var sentAt: [UInt32: [UInt16: TimeInterval]] = [:]
    private static let magic: [UInt8] = Array("NETKITPG".utf8)

    struct Reply {
        let from: UInt32
        let seq: UInt16
        let rttMs: Double
        let ttl: Int?
    }

    init() throws {
        fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        if fd < 0 { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    }

    deinit { close(fd) }

    @discardableResult
    func send(to ip: UInt32, seq: UInt16, payloadSize: Int = 56) -> Bool {
        var pkt = [UInt8](repeating: 0, count: 8 + max(payloadSize, 12))
        pkt[0] = 8 // echo request
        pkt[1] = 0
        pkt[4] = UInt8(ident >> 8); pkt[5] = UInt8(ident & 0xFF)
        pkt[6] = UInt8(seq >> 8); pkt[7] = UInt8(seq & 0xFF)
        for (i, b) in Self.magic.enumerated() where 8 + i < pkt.count { pkt[8 + i] = b }
        withUnsafeBytes(of: token.bigEndian) { for (i, b) in $0.enumerated() { pkt[16 + i] = b } }
        let sum = Self.checksum(pkt)
        pkt[2] = UInt8(sum >> 8); pkt[3] = UInt8(sum & 0xFF)

        var addr = IPv4.sockaddr(ip)
        let now = Date.timeIntervalSinceReferenceDate
        let n = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, pkt, pkt.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard n == pkt.count else { return false }
        sentAt[ip, default: [:]][seq] = now
        return true
    }

    /// Collects matching echo replies until `deadline` (or until `stopAfter` replies).
    func receive(until deadline: TimeInterval, stopAfter: Int = .max) -> [Reply] {
        var replies: [Reply] = []
        var buf = [UInt8](repeating: 0, count: 2048)
        while replies.count < stopAfter {
            let remaining = deadline - Date.timeIntervalSinceReferenceDate
            if remaining <= 0 { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, Int32(max(1, remaining * 1000)))
            if pr <= 0 { if pr < 0 && errno == EINTR { continue }; break }

            while true {
                var from = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, &buf, buf.count, 0, $0, &len)
                    }
                }
                if n <= 0 { break }
                let now = Date.timeIntervalSinceReferenceDate
                let src = UInt32(bigEndian: from.sin_addr.s_addr)
                if let r = parse(Array(buf[0..<n]), from: src, now: now) { replies.append(r) }
                if replies.count >= stopAfter { break }
            }
        }
        return replies
    }

    private func parse(_ data: [UInt8], from src: UInt32, now: TimeInterval) -> Reply? {
        var off = 0
        var ttl: Int?
        // Darwin delivers the IPv4 header on these sockets; skip it if present.
        if data.count >= 20, data[0] >> 4 == 4 {
            off = Int(data[0] & 0x0F) * 4
            ttl = Int(data[8])
        }
        guard data.count >= off + 20, data[off] == 0 /* echo reply */ else { return nil }
        let seq = UInt16(data[off + 6]) << 8 | UInt16(data[off + 7])
        let payload = Array(data[(off + 8)...])
        guard payload.count >= 12, Array(payload[0..<8]) == Self.magic else { return nil }
        let tok = payload[8..<12].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard tok == token, let t0 = sentAt[src]?[seq] else { return nil }
        sentAt[src]?[seq] = nil
        return Reply(from: src, seq: seq, rttMs: (now - t0) * 1000, ttl: ttl)
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum & 0xFFFF)
    }

    /// One-shot sweep: echo every address once, gather replies for `timeout`.
    static func sweep(_ targets: [UInt32], timeout: TimeInterval = 1.2) -> [UInt32: Double] {
        guard let s = try? ICMPSocket() else { return [:] }
        for (i, ip) in targets.enumerated() {
            s.send(to: ip, seq: UInt16(truncatingIfNeeded: i))
            if i % 32 == 31 { usleep(2000) } // don't burst the Wi-Fi queue
        }
        var out: [UInt32: Double] = [:]
        for r in s.receive(until: Date.timeIntervalSinceReferenceDate + timeout) where out[r.from] == nil {
            out[r.from] = r.rttMs
        }
        return out
    }
}
