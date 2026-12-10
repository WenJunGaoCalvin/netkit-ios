import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var store: AppStore
    @EnvironmentObject var sessions: SessionManager
    @AppStorage("terminal.fontSize") private var fontSize: Double = 13
    @AppStorage("terminal.theme") private var themeName: String = TerminalTheme.defaultName
    @State private var known: [KnownEntry] = []
    @State private var editingSnippet: Snippet?

    var body: some View {
        NavigationStack {
            Form {
                Section("Terminal") {
                    Stepper("Font size: \(Int(fontSize))", value: $fontSize, in: 8...28)
                    Picker("Theme", selection: $themeName) {
                        ForEach(TerminalTheme.all) { t in
                            HStack {
                                RoundedRectangle(cornerRadius: 4).fill(Color(TerminalTheme.ui(t.background)))
                                    .overlay(Text("A").font(.caption.bold()).foregroundStyle(Color(TerminalTheme.ui(t.foreground))))
                                    .frame(width: 24, height: 18)
                                Text(t.name)
                            }
                            .tag(t.name)
                        }
                    }
                }

                Section {
                    ForEach(store.snippets) { s in
                        Button { editingSnippet = s } label: {
                            VStack(alignment: .leading) {
                                Text(s.name).foregroundStyle(.primary)
                                Text(s.command).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                    }
                    .onDelete { store.snippets.remove(atOffsets: $0) }
                    .onMove { store.snippets.move(fromOffsets: $0, toOffset: $1) }
                    Button { editingSnippet = Snippet(name: "", command: "") } label: { Label("Add snippet", systemImage: "plus") }
                } header: { Text("Snippets") } footer: { Text("Snippets appear in the terminal toolbar and on the SSH Command screen.") }

                Section("Known hosts") {
                    if known.isEmpty { Text("None yet").foregroundStyle(.secondary) }
                    ForEach(known) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.id).font(.subheadline.monospaced())
                            Text(KnownHosts.fingerprint(entry.key)).font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                    .onDelete { idx in
                        idx.forEach { KnownHosts.set(nil, for: known[$0].id) }
                        reloadKnown()
                    }
                }

                Section("About") {
                    LabeledContent("Terminal", value: "SwiftTerm")
                    LabeledContent("SSH", value: "Citadel / SwiftNIO SSH")
                    LabeledContent("MQTT", value: "CocoaMQTT")
                }
            }
            .navigationTitle("Settings")
            .toolbar { EditButton() }
            .onAppear(perform: reloadKnown)
            .onChange(of: fontSize) { _, v in sessions.applyAppearance(fontSize: v, theme: .named(themeName)) }
            .onChange(of: themeName) { _, v in sessions.applyAppearance(fontSize: fontSize, theme: .named(v)) }
            .sheet(item: $editingSnippet) { s in SnippetEditor(snippet: s) }
        }
    }

    private func reloadKnown() {
        known = KnownHosts.all().sorted { $0.key < $1.key }.map { KnownEntry(id: $0.key, key: $0.value) }
    }
}

struct KnownEntry: Identifiable {
    let id: String   // host:port
    let key: String  // OpenSSH public key line
}

struct SnippetEditor: View {
    @State var snippet: Snippet
    @EnvironmentObject var store: AppStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                TextField("Name", text: $snippet.name)
                TextField("Command", text: $snippet.command, axis: .vertical)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .lineLimit(2...8)
            }
            .navigationTitle("Snippet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        if let i = store.snippets.firstIndex(where: { $0.id == snippet.id }) {
                            store.snippets[i] = snippet
                        } else {
                            store.snippets.append(snippet)
                        }
                        dismiss()
                    }
                    .disabled(snippet.name.isEmpty || snippet.command.isEmpty)
                }
            }
        }
        .presentationDetents([.medium])
    }
}
