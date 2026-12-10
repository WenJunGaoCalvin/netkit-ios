import SwiftUI

struct SSHCommandView: View {
    var initialHostID: UUID?

    @EnvironmentObject var store: AppStore
    @State private var hostID: UUID?
    @State private var command = ""
    @State private var output = ""
    @State private var status = ""
    @State private var running = false
    @State private var task: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 12) {
            if store.hosts.isEmpty {
                ContentUnavailableView("No saved hosts", systemImage: "server.rack",
                                       description: Text("Add a host in the Hosts tab first."))
            } else {
                Picker("Host", selection: $hostID) {
                    ForEach(store.hosts) { Text($0.display).tag(Optional($0.id)) }
                }
                .pickerStyle(.menu)
                .frame(maxWidth: .infinity, alignment: .leading)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack {
                        ForEach(store.snippets) { s in
                            Button(s.name) { command = s.command; run() }
                                .buttonStyle(.bordered)
                                .disabled(running)
                        }
                    }
                }

                HStack {
                    TextField("Command", text: $command)
                        .font(.system(.body, design: .monospaced))
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .onSubmit { run() }
                        .padding(10)
                        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
                    Button {
                        running ? cancel() : run()
                    } label: {
                        Image(systemName: running ? "stop.fill" : "play.fill").frame(width: 28, height: 28)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(running ? .red : .orange)
                }

                HStack {
                    if running { ProgressView().controlSize(.small) }
                    Text(status).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    if !output.isEmpty {
                        Button { UIPasteboard.general.string = output } label: { Image(systemName: "doc.on.doc") }
                    }
                }

                ScrollView([.vertical, .horizontal]) {
                    Text(output.isEmpty ? " " : output)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .topLeading)
                        .padding(10)
                }
                .background(Color.black, in: RoundedRectangle(cornerRadius: 10))
            }
        }
        .padding()
        .navigationTitle("SSH Command")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if hostID == nil { hostID = initialHostID ?? store.hosts.first?.id }
        }
        .onDisappear { cancel() }
    }

    @MainActor private func run() {
        guard !running, let host = store.hosts.first(where: { $0.id == hostID }) else { return }
        let cmd = command.trimmingCharacters(in: .whitespaces)
        guard !cmd.isEmpty else { return }
        running = true
        status = "Running on \(host.subtitle)…"
        output = ""
        task = Task {
            do {
                let r = try await SSHService.run(cmd, on: host)
                output = r.output
                status = String(format: "exit %d · %.2f s", r.exitCode, r.elapsed)
            } catch is CancellationError {
                status = "Cancelled"
            } catch {
                output = error.localizedDescription
                status = "Failed"
            }
            running = false
        }
    }

    @MainActor private func cancel() {
        task?.cancel()
        task = nil
        if running { status = "Cancelled" }
        running = false
    }
}
