import Foundation
import Darwin

/// IPv4 helpers. Addresses are kept as host-order UInt32.
enum IPv4 {
    static func string(_ v: UInt32) -> String {
        "\(v >> 24 & 255).\(v >> 16 & 255).\(v >> 8 & 255).\(v & 255)"
    }

    static func parse(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b < 256 else { return nil }
            v = v << 8 | b
        }
        return v
    }

    /// Resolves a hostname or dotted quad to an IPv4 address (blocking).
    static func resolve(_ host: String) -> UInt32? {
        let h = host.trimmingCharacters(in: .whitespaces)
        if let v = parse(h) { return v }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(h, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        guard let sa = first.pointee.ai_addr else { return nil }
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
        }
    }

    static func sockaddr(_ ip: UInt32, port: UInt16 = 0) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr = in_addr(s_addr: ip.bigEndian)
        return a
    }

    /// Reverse DNS (PTR / mDNS where the system resolver supports it). Blocking.
    static func reverseName(_ ip: UInt32) -> String? {
        var sa = sockaddr(ip)
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let rc = withUnsafePointer(to: &sa) {
            $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard rc == 0 else { return nil }
        let name = String(cString: host)
        return name.isEmpty ? nil : name
    }
}

struct InterfaceInfo: Equatable {
    let name: String
    let address: UInt32
    let mask: UInt32

    var prefix: Int { mask.nonzeroBitCount }
    var network: UInt32 { address & mask }
    var cidr: String { "\(IPv4.string(network))/\(prefix)" }
    /// Most home routers sit at .1; iOS gives apps no routing table to confirm it.
    var likelyGateway: UInt32 { network | 1 }

    /// Hosts to sweep. Large subnets are clamped to the /24 around our own address.
    var scanTargets: [UInt32] {
        let effMask: UInt32 = prefix < 24 ? 0xFFFF_FF00 : mask
        let net = address & effMask
        let size = ~effMask
        guard size >= 2 else { return [] }
        return (1..<size).map { net | $0 }.filter { $0 != address }
    }
}

enum NetInfo {
    /// The Wi-Fi (en0) IPv4 interface, or the first other active non-loopback one.
    static func primaryIPv4() -> InterfaceInfo? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        var found: [InterfaceInfo] = []
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = ptr.pointee
            guard let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let nm = ifa.ifa_netmask else { continue }
            let flags = Int32(bitPattern: ifa.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0 else { continue }
            let addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let mask = nm.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            found.append(InterfaceInfo(name: String(cString: ifa.ifa_name), address: addr, mask: mask))
        }
        return found.first { $0.name == "en0" }
            ?? found.first { $0.name.hasPrefix("en") }
            ?? found.first { !$0.name.hasPrefix("utun") && !$0.name.hasPrefix("pdp_ip") }
            ?? found.first
    }
}

/// Runs blocking socket work off the Swift cooperative pool.
enum IO {
    static let queue = DispatchQueue(label: "netkit.io", qos: .userInitiated, attributes: .concurrent)

    static func run<T>(_ work: @escaping () -> T) async -> T {
        await withCheckedContinuation { cont in
            queue.async { cont.resume(returning: work()) }
        }
    }

    /// iOS defaults to 256 descriptors; the batch prober wants more.
    static func raiseFileLimit(to want: rlim_t = 2048) {
        var rl = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &rl) == 0 else { return }
        let target = min(want, rl.rlim_max)
        if rl.rlim_cur < target {
            rl.rlim_cur = target
            setrlimit(RLIMIT_NOFILE, &rl)
        }
    }

    static func currentFileLimit() -> Int {
        var rl = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &rl) == 0 else { return 256 }
        return Int(min(rl.rlim_cur, 4096))
    }
}
