import SiloCore
import SiloKeys
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmReset = false
    @State private var relayToForget: KnownRelay?

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                Section {
                    Picker("Reuse \(BiometryKind.current.name)", selection: $model.reuseMinutes) {
                        Text("Off").tag(0)
                        Text("1 minute").tag(1)
                        Text("5 minutes").tag(5)
                        Text("15 minutes").tag(15)
                    }
                } header: {
                    InfoHeader("Approval", info: Text("For \(BiometryKind.current.name) keys: after one successful \(BiometryKind.current.name), approve further requests without scanning again for this long, while the app stays running."))
                }

                Section {
                    Picker("Approve for", selection: $model.timedDefaultSeconds) {
                        ForEach([0] + model.timedChoices, id: \.self) { Text(Strings.timedDuration($0)).tag(Int($0)) }
                    }
                    .accessibilityIdentifier("timed-default")
                    NavigationLink { TimedChoicesView() } label: {
                        LabeledContent("Times to choose from", value: "\(model.timedChoices.count)")
                    }
                    .accessibilityIdentifier("timed-choices")
                } header: {
                    InfoHeader("Timed keys", info: Text(Strings.timedDefaultFooter))
                }

                Section {
                    NavigationLink { NamedHostsView() } label: {
                        LabeledContent("Named servers", value: "\(model.hosts.named.count)")
                    }
                    .accessibilityIdentifier("named-servers")
                }

                Section {
                    Toggle("Connect over Tailscale", isOn: $model.usesTailscale)
                        .accessibilityIdentifier("uses-tailscale")
                } header: {
                    InfoHeader("Connection", info: Text("When on, Silo tries your computer's Tailscale address first and uses the relay if it doesn't answer quickly. Turn it off if this iPhone doesn't use Tailscale. Pairing, and desktops without a relay, always try the direct address."))
                }

                Section {
                    let relays = model.knownRelays
                    ForEach(relays) { relay in
                        RelayRow(relay: relay) {
                            if relay.usedBy.isEmpty {
                                Task { await model.forgetRelay(relay) }
                            } else {
                                relayToForget = relay
                            }
                        }
                        .disabled(model.busy)
                    }
                    if relays.isEmpty { Text("No relays").foregroundStyle(.secondary) }
                } header: {
                    InfoHeader("Relays", info: Text("Silo unregisters from relays no desktop uses. To move a desktop to another relay, run `silo-agent relay set <url>` on it."))
                }

                Section("This iPhone") {
                    TextField("Name shown on desktops", text: $model.phoneName)
                    LabeledContent("Fingerprint") { Text(model.phoneFingerprint).font(.callout.monospaced()).textSelection(.enabled) }
                    if model.pendingUnpairs > 0 {
                        LabeledContent("Unpair pending delivery", value: "\(model.pendingUnpairs)")
                    }
                    LabeledContent("Device ID") { Text(model.deviceID).font(.caption.monospaced()).textSelection(.enabled) }
                    LabeledContent("Push", value: model.apnsToken.isEmpty ? String(localized: "Not registered") : String(localized: "Registered"))
                    LabeledContent("Keys", value: model.showsSoftwareKeyNotices ? String(localized: "Software (simulator)") : String(localized: "Secure Enclave"))
                }

                Section {
                    Button("Reset Silo", role: .destructive) { confirmReset = true }
                        .disabled(model.busy)
                } footer: {
                    Text("Deletes this iPhone's registration and push token from every relay, forgets all paired desktops and creates a new device identity. SSH keys are kept.")
                }

                Section("About") {
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "-")
                    Link("Privacy Policy", destination: AppLinks.privacyPolicy)
                    Link("Support", destination: AppLinks.support)
                    NavigationLink("Licenses") { LicensesView() }
                }
            }
            .navigationTitle("Settings")
            .confirmationDialog("Reset Silo?", isPresented: $confirmReset, titleVisibility: .visible) {
                Button("Reset Silo", role: .destructive) { Task { await model.resetSilo() } }
            } message: {
                Text("All desktops must be paired again. Relays stop sending notifications to this iPhone. SSH keys stay on the phone.")
            }
            .alert("Couldn't reach relay", isPresented: resetFailedShown) {
                Button("Try Again") { Task { await model.resetSilo() } }
                Button("Reset Anyway", role: .destructive) { Task { await model.resetSilo(force: true) } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Silo couldn't delete this iPhone's registration from \(model.resetUnreachableRelays.compactMap { URL(string: $0)?.host() }.formatted(.list(type: .and))). Nothing was reset. If you reset anyway, that relay deletes the registration on its own after 180 days.")
            }
            .confirmationDialog("Forget \(relayToForget?.host ?? "")?", isPresented: forgetDialogShown,
                                titleVisibility: .visible, presenting: relayToForget) { relay in
                Button("Forget and unpair", role: .destructive) { Task { await model.forgetRelay(relay) } }
            } message: { relay in
                Text("Forgetting this relay unpairs: \(relay.usedBy.map(\.displayName).formatted(.list(type: .and)))")
            }
        }
    }

    private var resetFailedShown: Binding<Bool> {
        Binding(get: { !model.resetUnreachableRelays.isEmpty }, set: { if !$0 { model.resetUnreachableRelays = [] } })
    }

    private var forgetDialogShown: Binding<Bool> {
        Binding(get: { relayToForget != nil }, set: { if !$0 { relayToForget = nil } })
    }
}

/// Which times the approval sheet offers for timed keys.
private struct TimedChoicesView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                ForEach(TimedApproval.durations, id: \.self) { s in
                    let shown = model.timedChoices.contains(s)
                    Toggle(Strings.timedDuration(s), isOn: Binding(get: { shown }, set: { model.setTimedChoice(s, shown: $0) }))
                        .disabled(shown && model.timedChoices.count == 1)
                }
            } footer: {
                Text(Strings.timedChoicesFooter)
            }
        }
        .navigationTitle("Times")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// One relay in Settings: host, which desktops use it, registration, Forget.
private struct RelayRow: View {
    let relay: KnownRelay
    let forget: () -> Void

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(relay.host)
                Group {
                    if relay.usedBy.isEmpty {
                        Text("Not used")
                    } else {
                        Text("Used by: \(relay.usedBy.map(\.displayName).formatted(.list(type: .and)))")
                    }
                }
                .font(.footnote).foregroundStyle(.secondary)
                Text(relay.registered ? "Registered" : "Not registered")
                    .font(.caption).foregroundStyle(relay.registered ? .green : .secondary)
            }
            Spacer()
            Button("Forget", role: .destructive, action: forget)
                .buttonStyle(.borderless)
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
