import SwiftUI

struct HostsView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var sessions: SessionManager
    @State private var editing: SSHHost?
    @State private var isNew = false
    @State private var search = ""

    var body: some View {
        NavigationStack {
            List {
                if store.hosts.isEmpty {
                    ContentUnavailableView {
                        Label("No hosts yet", systemImage: "server.rack")
                    } description: {
                        Text("Add an SSH host, or scan your network and tap a device with SSH.")
                    } actions: {
                        Button("Add host") { add() }.buttonStyle(.borderedProminent)
                    }
                }
                ForEach(groups, id: \.self) { group in
                    Section(group.isEmpty ? "Hosts" : group) {
                        ForEach(filtered.filter { $0.group == group }) { host in
                            HostRow(host: host, liveCount: sessions.sessions.filter { $0.host.id == host.id }.count)
                                .contentShape(Rectangle())
                                .onTapGesture { sessions.open(host) }
                                .swipeActions(edge: .trailing) {
                                    Button(role: .destructive) { store.delete(host) } label: { Label("Delete", systemImage: "trash") }
                                    Button { edit(host) } label: { Label("Edit", systemImage: "pencil") }.tint(.blue)
                                }
                                .contextMenu {
                                    Button { sessions.open(host) } label: { Label("Connect", systemImage: "apple.terminal") }
                                    Button { edit(host) } label: { Label("Edit", systemImage: "pencil") }
                                    Button {
                                        var copy = host
                                        copy.id = UUID()
                                        copy.label = host.display + " copy"
                                        Keychain.set(Keychain.get(host.passwordKey), for: copy.passwordKey)
                                        Keychain.set(Keychain.get(host.privateKeyKey), for: copy.privateKeyKey)
                                        Keychain.set(Keychain.get(host.passphraseKey), for: copy.passphraseKey)
                                        store.upsert(copy)
                                    } label: { Label("Duplicate", systemImage: "plus.square.on.square") }
                                    Button(role: .destructive) { store.delete(host) } label: { Label("Delete", systemImage: "trash") }
                                }
                        }
                    }
                }
            }
            .searchable(text: $search, prompt: "Search hosts")
            .navigationTitle("Hosts")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { add() } label: { Image(systemName: "plus") }
                }
            }
            .sheet(item: $editing) { h in HostEditor(host: h, isNew: isNew) }
        }
    }

    private var filtered: [SSHHost] {
        let list = store.hosts.sorted { $0.display.localizedCaseInsensitiveCompare($1.display) == .orderedAscending }
        guard !search.isEmpty else { return list }
        return list.filter {
            $0.display.localizedCaseInsensitiveContains(search) || $0.hostname.contains(search) || $0.group.localizedCaseInsensitiveContains(search)
        }
    }

    private var groups: [String] { Array(Set(filtered.map(\.group))).sorted() }

    private func add() { isNew = true; editing = SSHHost() }
    private func edit(_ h: SSHHost) { isNew = false; editing = h }
}

struct HostRow: View {
    let host: SSHHost
    var liveCount = 0

    var body: some View {
        HStack(spacing: 12) {
            Text(String(host.display.prefix(1)).uppercased())
                .font(.headline)
                .frame(width: 38, height: 38)
                .background(Color.indigo.opacity(0.3), in: RoundedRectangle(cornerRadius: 9))
            VStack(alignment: .leading, spacing: 2) {
                Text(host.display).font(.body.weight(.semibold))
                Text(host.subtitle).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            Spacer()
            if liveCount > 0 {
                Text("\(liveCount) open").font(.caption2.weight(.bold)).foregroundStyle(.green)
            }
            Image(systemName: host.auth == .key ? "key.fill" : "lock.fill").font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct HostEditor: View {
    @State var host: SSHHost
    var isNew: Bool
    var onSave: ((SSHHost) -> Void)? = nil

    @EnvironmentObject var store: AppStore
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var privateKey = ""
    @State private var passphrase = ""
    @State private var portText = "22"
    @State private var knownKey: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Host") {
                    TextField("Label (optional)", text: $host.label)
                    TextField("Hostname or IP", text: $host.hostname)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    TextField("Port", text: $portText).keyboardType(.numberPad)
                    TextField("Group (optional)", text: $host.group)
                }
                Section("Login") {
                    TextField("Username", text: $host.username)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Picker("Auth", selection: $host.auth) {
                        ForEach(SSHHost.AuthKind.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    if host.auth == .password {
                        SecureField("Password", text: $password)
                    } else {
                        TextEditor(text: $privateKey)
                            .font(.system(.caption, design: .monospaced))
                            .frame(minHeight: 120)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .overlay(alignment: .topLeading) {
                                if privateKey.isEmpty {
                                    Text("Paste OpenSSH private key (ed25519 or RSA)")
                                        .font(.caption).foregroundStyle(.tertiary).padding(6).allowsHitTesting(false)
                                }
                            }
                        Button("Paste from clipboard") { privateKey = UIPasteboard.general.string ?? privateKey }
                        SecureField("Key passphrase (if any)", text: $passphrase)
                    }
                }
                if let k = knownKey {
                    Section("Known host key") {
                        Text(KnownHosts.fingerprint(k)).font(.caption.monospaced()).textSelection(.enabled)
                        Button("Forget host key", role: .destructive) {
                            KnownHosts.set(nil, for: host.knownHostID)
                            knownKey = nil
                        }
                    }
                }
                Section {
                    Text("Passwords and keys are stored in the iOS Keychain on this device only.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .navigationTitle(isNew ? "New Host" : "Edit Host")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(host.hostname.trimmingCharacters(in: .whitespaces).isEmpty || host.username.isEmpty)
                }
            }
            .onAppear {
                portText = String(host.port)
                password = Keychain.get(host.passwordKey) ?? ""
                privateKey = Keychain.get(host.privateKeyKey) ?? ""
                passphrase = Keychain.get(host.passphraseKey) ?? ""
                knownKey = KnownHosts.get(host.knownHostID)
            }
        }
    }

    private func save() {
        host.hostname = host.hostname.trimmingCharacters(in: .whitespaces)
        host.port = Int(portText) ?? 22
        switch host.auth {
        case .password:
            Keychain.set(password, for: host.passwordKey)
        case .key:
            Keychain.set(privateKey.trimmingCharacters(in: .whitespacesAndNewlines) + "\n", for: host.privateKeyKey)
            Keychain.set(passphrase, for: host.passphraseKey)
        }
        store.upsert(host)
        dismiss()
        onSave?(host)
    }
}
