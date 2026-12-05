import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model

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

                Section {
                    TextField("https://silo-relay.example.workers.dev", text: $model.relayOverride)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    if !model.relayOverride.isEmpty, model.relayOverrideURL == nil {
                        Text("Must be an https:// URL.").font(.footnote).foregroundStyle(.red)
                    }
                } header: {
                    Text("Relay URL override")
                } footer: {
                    Text("Leave empty to use the relay each desktop announced when pairing.")
                }

                Section("This iPhone") {
                    TextField("Name shown on desktops", text: $model.phoneName)
                    LabeledContent("Device ID") { Text(model.deviceID).font(.caption.monospaced()).textSelection(.enabled) }
                    LabeledContent("Push", value: model.apnsToken.isEmpty ? String(localized: "Not registered") : String(localized: "Registered"))
                    LabeledContent("Keys", value: model.usesSoftwareKeys ? String(localized: "Software (simulator)") : String(localized: "Secure Enclave"))
                }

                Section("About") {
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "-")
                    NavigationLink("Licenses") { LicensesView() }
                }
            }
            .navigationTitle("Settings")
        }
    }
}

struct LicensesView: View {
    private var text: String {
        Bundle.main.url(forResource: "THIRD_PARTY_NOTICES", withExtension: "md")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
    }

    var body: some View {
        ScrollView {
            Text(text).font(.caption.monospaced()).padding().textSelection(.enabled)
        }
        .navigationTitle("Licenses")
    }
}
