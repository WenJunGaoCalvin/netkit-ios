import Foundation
import Network

/// Browses common Bonjour service types and resolves each service to an IPv4
/// address, so the scanner can show friendly names (e.g. "Calvin's MacBook").
/// Types must also be listed under NSBonjourServices in Info.plist.
@MainActor
final class BonjourBrowser {
    static let types = [
        "_ssh._tcp", "_sftp-ssh._tcp", "_http._tcp", "_https._tcp", "_mqtt._tcp", "_smb._tcp",
        "_workstation._tcp", "_device-info._tcp", "_ipp._tcp", "_printer._tcp", "_airplay._tcp",
        "_raop._tcp", "_googlecast._tcp", "_hap._tcp", "_companion-link._tcp", "_rfb._tcp",
    ]

    var onFound: ((_ ip: UInt32, _ name: String, _ type: String) -> Void)?
    private var browsers: [NWBrowser] = []
    private var connections: [NWConnection] = []
    private var seen = Set<String>()

    func start() {
        stop()
        for t in Self.types {
            let b = NWBrowser(for: .bonjour(type: t, domain: nil), using: .tcp)
            b.browseResultsChangedHandler = { [weak self] results, _ in
                Task { @MainActor in
                    for r in results {
                        if case let .service(name, type, _, _) = r.endpoint {
                            self?.resolve(r.endpoint, name: name, type: type)
                        }
                    }
                }
            }
            b.start(queue: .main)
            browsers.append(b)
        }
    }

    func stop() {
        browsers.forEach { $0.cancel() }
        connections.forEach { $0.cancel() }
        browsers = []
        connections = []
        seen = []
    }

    private func resolve(_ endpoint: NWEndpoint, name: String, type: String) {
        let key = name + "|" + type
        guard !seen.contains(key) else { return }
        seen.insert(key)

        let params = NWParameters.tcp
        if let ip = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            ip.version = .v4
        }
        let c = NWConnection(to: endpoint, using: params)
        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let c else { return }
            switch state {
            case .ready:
                if case let .hostPort(host, _)? = c.currentPath?.remoteEndpoint,
                   case let .ipv4(addr) = host {
                    let v = addr.rawValue.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
                    Task { @MainActor in self?.onFound?(v, name, type) }
                }
                c.cancel()
            case .failed, .waiting:
                c.cancel()
            default:
                break
            }
        }
        c.start(queue: .main)
        connections.append(c)
        DispatchQueue.main.asyncAfter(deadline: .now() + 4) { c.cancel() }
    }
}
