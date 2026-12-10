import Foundation
import UIKit
import SwiftTerm
import Citadel
import NIOCore
import NIOSSH

/// One interactive SSH shell: an SSH connection, a PTY channel and the
/// SwiftTerm view that renders it. The view is kept alive with the session so
/// scrollback survives switching between sessions.
@MainActor
final class TerminalSession: ObservableObject, Identifiable {
    enum State: Equatable {
        case connecting, connected, closed(String?)

        var label: String {
            switch self {
            case .connecting: return "Connecting…"
            case .connected: return "Connected"
            case .closed(let why): return why.map { "Closed: \($0)" } ?? "Closed"
            }
        }
    }

    let id = UUID()
    let host: SSHHost
    let startedAt = Date()
    @Published private(set) var state: State = .connecting
    @Published private(set) var title: String

    let terminalView: TerminalView
    private let bridge: TerminalBridge
    private var client: SSHClient?
    private var writer: TTYStdinWriter?
    private var task: Task<Void, Never>?
    private var size = (cols: 80, rows: 24)

    init(host: SSHHost, fontSize: CGFloat, theme: TerminalTheme) {
        self.host = host
        self.title = host.display
        let view = TerminalView(frame: CGRect(x: 0, y: 0, width: 390, height: 600))
        self.terminalView = view
        self.bridge = TerminalBridge()
        bridge.session = self
        view.terminalDelegate = bridge
        apply(fontSize: fontSize, theme: theme)
        connect()
    }

    func apply(fontSize: CGFloat, theme: TerminalTheme) {
        terminalView.font = UIFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
        theme.apply(to: terminalView)
    }

    func connect() {
        task?.cancel()
        state = .connecting
        terminalView.feed(text: "\u{1b}[2mConnecting to \(host.subtitle)…\u{1b}[0m\r\n")
        let host = self.host

        task = Task { [weak self] in
            do {
                let client = try await SSHService.connect(host) { fp in
                    Task { @MainActor in
                        self?.terminalView.feed(text: "\u{1b}[33mNew host key saved: \(fp)\u{1b}[0m\r\n")
                    }
                }
                guard let self else { try? await client.close(); return }
                self.client = client
                client.onDisconnect { [weak self] in
                    Task { @MainActor in self?.finish(nil) }
                }

                let dims = self.terminalView.terminalDimensions
                let pty = SSHChannelRequestEvent.PseudoTerminalRequest(
                    wantReply: true,
                    term: "xterm-256color",
                    terminalCharacterWidth: max(dims.cols, 20),
                    terminalRowHeight: max(dims.rows, 5),
                    terminalPixelWidth: 0,
                    terminalPixelHeight: 0,
                    terminalModes: SSHTerminalModes([:])
                )
                self.state = .connected

                try await client.withPTY(pty) { [weak self] inbound, outbound in
                    await MainActor.run { self?.writer = outbound }
                    // Apply the real size once the view has laid out.
                    await self?.pushSize()
                    for try await chunk in inbound {
                        switch chunk {
                        case .stdout(var buf), .stderr(var buf):
                            if let bytes = buf.readBytes(length: buf.readableBytes), !bytes.isEmpty {
                                await MainActor.run { self?.terminalView.feed(byteArray: bytes[...]) }
                            }
                        }
                    }
                }
                self.finish(nil)
            } catch is CancellationError {
                self?.finish(nil)
            } catch {
                self?.finish(error.localizedDescription)
            }
        }
    }

    private func finish(_ reason: String?) {
        if case .closed = state { return }
        writer = nil
        state = .closed(reason)
        let msg = reason.map { "\r\n\u{1b}[31m[\($0)]\u{1b}[0m\r\n" } ?? "\r\n\u{1b}[2m[session closed]\u{1b}[0m\r\n"
        terminalView.feed(text: msg)
        if let c = client {
            client = nil
            Task { try? await c.close() }
        }
    }

    func disconnect() {
        task?.cancel()
        if let c = client {
            client = nil
            Task { try? await c.close() }
        }
        writer = nil
        if case .closed = state { return }
        state = .closed(nil)
    }

    // MARK: input / resize

    func send(_ bytes: [UInt8]) {
        guard let writer else { return }
        Task {
            try? await writer.write(ByteBuffer(bytes: bytes))
        }
    }

    func send(text: String) { send(Array(text.utf8)) }

    func resized(cols: Int, rows: Int) {
        guard cols > 0, rows > 0 else { return }
        size = (cols, rows)
        Task { await pushSize() }
    }

    private func pushSize() async {
        guard let writer else { return }
        let dims = terminalView.terminalDimensions
        let cols = dims.cols > 0 ? dims.cols : size.cols
        let rows = dims.rows > 0 ? dims.rows : size.rows
        try? await writer.changeSize(cols: cols, rows: rows, pixelWidth: 0, pixelHeight: 0)
    }

    fileprivate func titleChanged(_ t: String) {
        title = t.isEmpty ? host.display : t
    }
}

/// SwiftTerm delegate. Kept separate so the session isn't an NSObject.
@MainActor
final class TerminalBridge: NSObject, TerminalViewDelegate {
    weak var session: TerminalSession?

    func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
        session?.resized(cols: newCols, rows: newRows)
    }
    func setTerminalTitle(source: TerminalView, title: String) { session?.titleChanged(title) }
    func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    func send(source: TerminalView, data: ArraySlice<UInt8>) { session?.send(Array(data)) }
    func scrolled(source: TerminalView, position: Double) {}
    func requestOpenLink(source: TerminalView, request: TerminalLinkRequest) {
        guard let url = URL(string: request.link), let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else { return }
        UIApplication.shared.open(url)
    }
    func bell(source: TerminalView) {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }
    func clipboardCopy(source: TerminalView, content: Data) {
        if let s = String(data: content, encoding: .utf8) { UIPasteboard.general.string = s }
    }
    func clipboardRead(source: TerminalView) -> Data? { UIPasteboard.general.string?.data(using: .utf8) }
    func iTermContent(source: TerminalView, content: ArraySlice<UInt8>) {}
    func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
}

@MainActor
final class SessionManager: ObservableObject {
    @Published private(set) var sessions: [TerminalSession] = []
    /// The session shown full screen; nil = terminal minimised.
    @Published var focused: TerminalSession?

    func open(_ host: SSHHost) {
        let defaults = UserDefaults.standard
        let size = defaults.object(forKey: "terminal.fontSize") as? Double ?? 13
        let theme = TerminalTheme.named(defaults.string(forKey: "terminal.theme") ?? TerminalTheme.defaultName)
        let s = TerminalSession(host: host, fontSize: CGFloat(size), theme: theme)
        sessions.append(s)
        focused = s
    }

    func duplicate(_ s: TerminalSession) { open(s.host) }

    func close(_ s: TerminalSession) {
        s.disconnect()
        sessions.removeAll { $0.id == s.id }
        if focused?.id == s.id { focused = nil }
    }

    func closeAll() { sessions.forEach { close($0) } }

    func applyAppearance(fontSize: Double, theme: TerminalTheme) {
        sessions.forEach { $0.apply(fontSize: CGFloat(fontSize), theme: theme) }
    }
}
