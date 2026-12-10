import Foundation
import Darwin

/// Non-blocking TCP connect probes multiplexed with poll(), so a whole subnet
/// can be checked from a single thread.
enum TCPProbe {
    enum Outcome: Equatable {
        case open(ms: Double)
        case refused(ms: Double)   // RST: port closed but the host is alive
        case timeout
        case unreachable(String)

        var hostAlive: Bool {
            switch self { case .open, .refused: return true; default: return false }
        }
    }

    struct Target: Hashable {
        let ip: UInt32
        let port: UInt16
    }

    /// Blocking. Call through `IO.run`.
    static func probe(_ targets: [Target], timeout: TimeInterval = 0.6, batch: Int? = nil) -> [Target: Outcome] {
        IO.raiseFileLimit()
        let batchSize = batch ?? max(32, IO.currentFileLimit() - 64)
        var results: [Target: Outcome] = [:]
        var index = 0
        while index < targets.count {
            let slice = Array(targets[index..<min(index + batchSize, targets.count)])
            index += slice.count
            for (t, o) in probeBatch(slice, timeout: timeout) { results[t] = o }
        }
        return results
    }

    private static func probeBatch(_ targets: [Target], timeout: TimeInterval) -> [Target: Outcome] {
        var results: [Target: Outcome] = [:]
        var fds: [Int32] = []
        var owners: [Target] = []
        let start = Date.timeIntervalSinceReferenceDate

        for t in targets {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else { results[t] = .unreachable("socket: \(errno)"); continue }
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)
            var addr = IPv4.sockaddr(t.ip, port: t.port)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            let ms = (Date.timeIntervalSinceReferenceDate - start) * 1000
            if rc == 0 {
                results[t] = .open(ms: ms); close(fd)
            } else if errno == EINPROGRESS {
                fds.append(fd); owners.append(t)
            } else if errno == ECONNREFUSED {
                results[t] = .refused(ms: ms); close(fd)
            } else {
                results[t] = .unreachable(String(cString: strerror(errno))); close(fd)
            }
        }

        var pending = Array(0..<fds.count)
        let deadline = start + timeout
        while !pending.isEmpty {
            let remaining = deadline - Date.timeIntervalSinceReferenceDate
            if remaining <= 0 { break }
            var pfds = pending.map { pollfd(fd: fds[$0], events: Int16(POLLOUT), revents: 0) }
            let n = poll(&pfds, nfds_t(pfds.count), Int32(max(1, remaining * 1000)))
            if n < 0 { if errno == EINTR { continue }; break }
            if n == 0 { break }
            let now = Date.timeIntervalSinceReferenceDate
            var still: [Int] = []
            for (k, i) in pending.enumerated() {
                guard pfds[k].revents != 0 else { still.append(i); continue }
                var err: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &len)
                let ms = (now - start) * 1000
                switch err {
                case 0: results[owners[i]] = .open(ms: ms)
                case ECONNREFUSED: results[owners[i]] = .refused(ms: ms)
                default: results[owners[i]] = .unreachable(String(cString: strerror(err)))
                }
            }
            pending = still
        }
        for i in pending { results[owners[i]] = .timeout }
        fds.forEach { close($0) }
        return results
    }

    static func serviceName(_ port: UInt16) -> String {
        switch port {
        case 21: return "ftp"
        case 22: return "ssh"
        case 23: return "telnet"
        case 53: return "dns"
        case 80: return "http"
        case 443: return "https"
        case 445: return "smb"
        case 554: return "rtsp"
        case 1883: return "mqtt"
        case 3389: return "rdp"
        case 5000: return "upnp/dev"
        case 5900: return "vnc"
        case 8080: return "http-alt"
        case 8443: return "https-alt"
        case 8883: return "mqtts"
        case 9100: return "printer"
        case 62078: return "iphone-sync"
        default: return "\(port)"
        }
    }
}
