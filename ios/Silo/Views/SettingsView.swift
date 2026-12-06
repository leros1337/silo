import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmReset = false

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                Section {
                    Picker("Reuse Face ID", selection: $model.reuseMinutes) {
                        Text("Off").tag(0)
                        Text("1 minute").tag(1)
                        Text("5 minutes").tag(5)
                        Text("15 minutes").tag(15)
                    }
                } header: {
                    Text("Approval")
                } footer: {
                    Text("For Face ID keys: after one successful Face ID, approve further requests without scanning again for this long, while the app stays running.")
                }

                Section("This iPhone") {
                    TextField("Name shown on desktops", text: $model.phoneName)
                    LabeledContent("Fingerprint") { Text(model.phoneFingerprint).font(.callout.monospaced()).textSelection(.enabled) }
                    if model.pendingUnpairs > 0 {
                        LabeledContent("Unpair pending delivery", value: "\(model.pendingUnpairs)")
                    }
                    LabeledContent("Device ID") { Text(model.deviceID).font(.caption.monospaced()).textSelection(.enabled) }
                    LabeledContent("Push", value: model.apnsToken.isEmpty ? String(localized: "Not registered") : String(localized: "Registered"))
                    LabeledContent("Keys", value: model.usesSoftwareKeys ? String(localized: "Software (simulator)") : String(localized: "Secure Enclave"))
                }

                Section {
                    Button("Reset Silo", role: .destructive) { confirmReset = true }
                        .disabled(model.busy)
                } footer: {
                    Text("Unregisters this iPhone from every relay, forgets all paired desktops and creates a new device identity. SSH keys are kept.")
                }

                Section("About") {
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "-")
                    NavigationLink("Licenses") { LicensesView() }
                }
            }
            .navigationTitle("Settings")
            .confirmationDialog("Reset Silo?", isPresented: $confirmReset, titleVisibility: .visible) {
                Button("Reset Silo", role: .destructive) { Task { await model.resetSilo() } }
            } message: {
                Text("All desktops must be paired again. Relays stop sending notifications to this iPhone. SSH keys stay on the phone.")
            }
        }
    }
}

struct LicensesView: View {
    /// A text file bundled with the app (see ios/project.yml resources).
    private static func bundled(_ name: String, _ ext: String?) -> String {
        Bundle.main.url(forResource: name, withExtension: ext)
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Silo").font(.headline)
                Text("Silo is open source under the MIT License.").font(.subheadline).foregroundStyle(.secondary)
                Text(Self.bundled("LICENSE", nil)).font(.caption.monospaced()).textSelection(.enabled)
                Divider()
                Text("Third-party software").font(.headline)
                Text(Self.bundled("THIRD_PARTY_NOTICES", "md")).font(.caption.monospaced()).textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
        .navigationTitle("Licenses")
    }
}
