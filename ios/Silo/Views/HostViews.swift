import SiloCore
import SwiftUI

/// Names the server with this host key, or adds the key to a server that
/// already has a name.
struct NameHostSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let fingerprint: String
    let current: String
    @State private var name: String
    @State private var problem: String?
    @FocusState private var focused: Bool

    init(fingerprint: String, current: String) {
        self.fingerprint = fingerprint
        self.current = current
        _name = State(initialValue: current)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name", text: $name)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .submitLabel(.done)
                        .focused($focused)
                        .onSubmit(save)
                        .accessibilityIdentifier("server-name")
                    if let problem { Text(problem).font(.footnote).foregroundStyle(.red) }
                } footer: {
                    Text("Only shown on this iPhone.")
                }
                Section {
                    Text(fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                } header: {
                    Text("Host key")
                } footer: {
                    Text("Check that it belongs to your server. This lists the server's keys: `for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done`")
                }
                let others = model.hosts.named.filter { $0.name != current }
                if !others.isEmpty {
                    Section {
                        ForEach(others) { h in Button(h.name) { name = h.name; save() } }
                    } header: {
                        Text("Another key of a named server")
                    }
                }
            }
            .navigationTitle("Name Server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(current.isEmpty && name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .onAppear { focused = true }
        }
        .presentationDetents([.medium, .large])
    }

    private func save() {
        problem = model.nameHost(fingerprint: fingerprint, name)
        if problem == nil { dismiss() }
    }
}

/// Settings: every named server.
struct NamedHostsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        List {
            ForEach(model.hosts.named) { h in
                NavigationLink { NamedHostView(host: h) } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(h.name)
                        Text("^[\(h.fingerprints.count) host key](inflect: true)").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .onDelete { i in for h in i.map({ model.hosts.named[$0] }) { model.removeHost(h) } }
        }
        .overlay {
            if model.hosts.named.isEmpty {
                ContentUnavailableView("No named servers", systemImage: "tag",
                                       description: Text("When you log in to a server Silo doesn't know, tap Name This Server on the approval screen."))
            }
        }
        .navigationTitle("Named servers")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// One named server: rename it, remove keys, or forget it.
private struct NamedHostView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let host: NamedHost
    @State private var name: String
    @State private var problem: String?

    init(host: NamedHost) {
        self.host = host
        _name = State(initialValue: host.name)
    }

    var body: some View {
        let keys = model.hosts.named.first { $0.id == host.id }?.fingerprints ?? []
        Form {
            Section("Name") {
                TextField("Name", text: $name)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .submitLabel(.done)
                    .onSubmit {
                        problem = model.renameHost(host, to: name)
                        if problem == nil { name = model.hosts.named.first { $0.id == host.id }?.name ?? name }
                    }
                if let problem { Text(problem).font(.footnote).foregroundStyle(.red) }
            }
            Section {
                ForEach(keys, id: \.self) { Text($0).font(.caption.monospaced()).textSelection(.enabled) }
                    .onDelete { i in
                        for k in i.map({ keys[$0] }) { model.removeHostKey(k) }
                        if !model.hosts.named.contains(where: { $0.id == host.id }) { dismiss() }
                    }
            } header: {
                Text("Host keys")
            } footer: {
                Text("To add a key, choose this server's name when a login shows the new key.")
            }
            Section {
                Button("Remove Name", role: .destructive) { model.removeHost(host); dismiss() }
            }
        }
        .navigationTitle(host.name)
        .navigationBarTitleDisplayMode(.inline)
    }
}
