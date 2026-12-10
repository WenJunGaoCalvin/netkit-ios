import Foundation
import CryptoKit
import Citadel
import NIOCore
import NIOSSH

enum SSHError: LocalizedError {
    case missingCredential(String)
    case unsupportedKey
    case hostKeyChanged(host: String, expected: String, got: String)

    var errorDescription: String? {
        switch self {
        case .missingCredential(let what):
            return "No \(what) saved for this host. Edit the host to add it."
        case .unsupportedKey:
            return "Key not recognised. Paste an OpenSSH ed25519 or RSA private key (-----BEGIN OPENSSH PRIVATE KEY-----)."
        case let .hostKeyChanged(host, expected, got):
            return """
            HOST KEY CHANGED for \(host)!
            Expected \(expected)
            Got      \(got)
            This could be a man-in-the-middle attack, or the server was reinstalled. \
            If you trust it, remove the old key under Settings → Known hosts.
            """
        }
    }
}

/// Trust-on-first-use host key store, like ~/.ssh/known_hosts.
enum KnownHosts {
    private static let defaultsKey = "ssh.knownHosts"

    static func all() -> [String: String] {
        UserDefaults.standard.dictionary(forKey: defaultsKey) as? [String: String] ?? [:]
    }

    static func get(_ id: String) -> String? { all()[id] }

    static func set(_ key: String?, for id: String) {
        var d = all()
        d[id] = key
        UserDefaults.standard.set(d, forKey: defaultsKey)
    }

    /// "SHA256:…" fingerprint of an OpenSSH public key line ("ssh-ed25519 AAAA…").
    static func fingerprint(_ openSSHLine: String) -> String {
        let parts = openSSHLine.split(separator: " ")
        guard parts.count >= 2, let blob = Data(base64Encoded: String(parts[1])) else { return openSSHLine }
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "\(parts[0]) SHA256:\(digest)"
    }
}

final class TOFUHostKeyValidator: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    let id: String
    let onFirstUse: (String) -> Void

    init(id: String, onFirstUse: @escaping (String) -> Void = { _ in }) {
        self.id = id
        self.onFirstUse = onFirstUse
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        let presented = String(openSSHPublicKey: hostKey)
        if let known = KnownHosts.get(id) {
            if known == presented {
                validationCompletePromise.succeed(())
            } else {
                validationCompletePromise.fail(SSHError.hostKeyChanged(
                    host: id, expected: KnownHosts.fingerprint(known), got: KnownHosts.fingerprint(presented)))
            }
        } else {
            KnownHosts.set(presented, for: id)
            onFirstUse(KnownHosts.fingerprint(presented))
            validationCompletePromise.succeed(())
        }
    }
}

enum SSHService {
    static func authMethod(for host: SSHHost) throws -> SSHAuthenticationMethod {
        switch host.auth {
        case .password:
            guard let pw = Keychain.get(host.passwordKey) else { throw SSHError.missingCredential("password") }
            return .passwordBased(username: host.username, password: pw)
        case .key:
            guard let pem = Keychain.get(host.privateKeyKey) else { throw SSHError.missingCredential("private key") }
            let passphrase = Keychain.get(host.passphraseKey).flatMap { $0.isEmpty ? nil : $0.data(using: .utf8) }
            if let k = try? Curve25519.Signing.PrivateKey(sshEd25519: pem, decryptionKey: passphrase) {
                return .ed25519(username: host.username, privateKey: k)
            }
            if let k = try? Insecure.RSA.PrivateKey(sshRsa: pem, decryptionKey: passphrase) {
                return .rsa(username: host.username, privateKey: k)
            }
            throw SSHError.unsupportedKey
        }
    }

    static func connect(_ host: SSHHost, onFirstUse: @escaping (String) -> Void = { _ in }) async throws -> SSHClient {
        try await SSHClient.connect(
            host: host.hostname,
            port: host.port,
            authenticationMethod: authMethod(for: host),
            hostKeyValidator: .custom(TOFUHostKeyValidator(id: host.knownHostID, onFirstUse: onFirstUse)),
            reconnect: .never,
            connectTimeout: .seconds(10)
        )
    }

    struct CommandResult {
        let output: String
        let exitCode: Int
        let elapsed: TimeInterval
    }

    /// Runs one command (no PTY) and returns merged stdout/stderr plus the exit code.
    static func run(_ command: String, on host: SSHHost, maxBytes: Int = 512 * 1024) async throws -> CommandResult {
        let t0 = Date()
        let client = try await connect(host)
        var out = ByteBuffer()
        var exit = 0
        do {
            let stream = try await client.executeCommandStream(command)
            for try await chunk in stream {
                switch chunk {
                case .stdout(let b), .stderr(let b):
                    if out.readableBytes < maxBytes { out.writeImmutableBuffer(b) }
                }
            }
        } catch let failed as SSHClient.CommandFailed {
            exit = failed.exitCode
        } catch {
            try? await client.close()
            throw error
        }
        try? await client.close()
        return CommandResult(output: String(buffer: out), exitCode: exit, elapsed: Date().timeIntervalSince(t0))
    }
}
