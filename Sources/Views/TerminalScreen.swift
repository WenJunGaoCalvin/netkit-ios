import SwiftUI
import SwiftTerm

/// Hosts a session's persistent SwiftTerm view inside a container, so the same
/// terminal (with its scrollback) can be re-shown after switching sessions.
struct TerminalHost: UIViewRepresentable {
    let session: TerminalSession

    func makeUIView(context: Context) -> UIView {
        let container = UIView()
        container.backgroundColor = session.terminalView.backgroundColor
        attach(to: container)
        return container
    }

    func updateUIView(_ container: UIView, context: Context) {
        if session.terminalView.superview !== container { attach(to: container) }
    }

    private func attach(to container: UIView) {
        let tv = session.terminalView
        tv.removeFromSuperview()
        tv.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(tv)
        NSLayoutConstraint.activate([
            tv.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            tv.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            tv.topAnchor.constraint(equalTo: container.topAnchor),
            tv.bottomAnchor.constraint(equalTo: container.keyboardLayoutGuide.topAnchor),
        ])
        DispatchQueue.main.async { _ = tv.becomeFirstResponder() }
    }
}

struct TerminalScreen: View {
    @ObservedObject var session: TerminalSession
    @EnvironmentObject var sessions: SessionManager
    @EnvironmentObject var store: AppStore
    @AppStorage("terminal.fontSize") private var fontSize: Double = 13
    @AppStorage("terminal.theme") private var themeName: String = TerminalTheme.defaultName
    @State private var showSnippets = false

    var body: some View {
        VStack(spacing: 0) {
            topBar
            TerminalHost(session: session)
                .id(session.id)
                .ignoresSafeArea(.keyboard)
        }
        .background(SwiftUI.Color(TerminalTheme.ui(TerminalTheme.named(themeName).background)))
        .sheet(isPresented: $showSnippets) { snippetSheet }
        .onChange(of: fontSize) { _, v in sessions.applyAppearance(fontSize: v, theme: .named(themeName)) }
        .onChange(of: themeName) { _, v in sessions.applyAppearance(fontSize: fontSize, theme: .named(v)) }
    }

    private var topBar: some View {
        HStack(spacing: 14) {
            Button { sessions.focused = nil } label: {
                Image(systemName: "chevron.down").font(.headline)
            }

            Menu {
                ForEach(sessions.sessions) { s in
                    Button { sessions.focused = s } label: {
                        Label(s.title, systemImage: s.id == session.id ? "checkmark" : "apple.terminal")
                    }
                }
                Divider()
                Button { sessions.duplicate(session) } label: { Label("Duplicate session", systemImage: "plus.square.on.square") }
            } label: {
                HStack(spacing: 6) {
                    Circle().fill(stateColor).frame(width: 8, height: 8)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(session.title).font(.subheadline.weight(.semibold)).lineLimit(1)
                        Text(session.state == .connected ? session.host.subtitle : session.state.label)
                            .font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                    }
                    if sessions.sessions.count > 1 {
                        Text("\(sessions.sessions.count)").font(.caption2.bold())
                            .padding(.horizontal, 5).background(SwiftUI.Color.secondary.opacity(0.3), in: Capsule())
                    }
                }
            }
            .foregroundStyle(.primary)

            Spacer()

            Button { showSnippets = true } label: { Image(systemName: "text.badge.plus") }
            Button {
                if let s = UIPasteboard.general.string { session.send(text: s) }
            } label: { Image(systemName: "doc.on.clipboard") }

            Menu {
                Button { fontSize = min(fontSize + 1, 28) } label: { Label("Larger text", systemImage: "plus.magnifyingglass") }
                Button { fontSize = max(fontSize - 1, 8) } label: { Label("Smaller text", systemImage: "minus.magnifyingglass") }
                Picker("Theme", selection: $themeName) {
                    ForEach(TerminalTheme.all) { Text($0.name).tag($0.name) }
                }
                Divider()
                if case .closed = session.state {
                    Button { session.connect() } label: { Label("Reconnect", systemImage: "arrow.clockwise") }
                }
                Button(role: .destructive) { sessions.close(session) } label: {
                    Label("Disconnect & close", systemImage: "xmark.circle")
                }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
        }
        .font(.title3)
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(.ultraThinMaterial)
    }

    private var stateColor: SwiftUI.Color {
        switch session.state {
        case .connecting: return .yellow
        case .connected: return .green
        case .closed: return .red
        }
    }

    private var snippetSheet: some View {
        NavigationStack {
            List(store.snippets) { s in
                Button {
                    session.send(text: s.command + "\r")
                    showSnippets = false
                } label: {
                    VStack(alignment: .leading) {
                        Text(s.name).font(.body.weight(.semibold))
                        Text(s.command).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                    }
                }
            }
            .navigationTitle("Snippets")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { showSnippets = false } } }
        }
        .presentationDetents([.medium, .large])
    }
}

struct SessionsView: View {
    @EnvironmentObject var sessions: SessionManager

    var body: some View {
        NavigationStack {
            List {
                if sessions.sessions.isEmpty {
                    ContentUnavailableView("No open sessions", systemImage: "apple.terminal",
                                           description: Text("Tap a host in the Hosts tab to open a terminal."))
                }
                ForEach(sessions.sessions) { s in
                    SessionRow(session: s)
                        .contentShape(Rectangle())
                        .onTapGesture { sessions.focused = s }
                        .swipeActions {
                            Button(role: .destructive) { sessions.close(s) } label: { Label("Close", systemImage: "xmark") }
                        }
                }
            }
            .navigationTitle("Terminal")
            .toolbar {
                if !sessions.sessions.isEmpty {
                    Button("Close all", role: .destructive) { sessions.closeAll() }
                }
            }
        }
    }
}

private struct SessionRow: View {
    @ObservedObject var session: TerminalSession

    var body: some View {
        HStack {
            Image(systemName: "apple.terminal.fill").foregroundStyle(.indigo)
            VStack(alignment: .leading) {
                Text(session.title).font(.body.weight(.semibold))
                Text("\(session.host.subtitle) · \(session.state.label)").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Text(session.startedAt, style: .relative).font(.caption2).foregroundStyle(.secondary)
        }
    }
}
