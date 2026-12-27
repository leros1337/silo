import SiloCore
import SiloKeys
import SiloProtocol
import SwiftUI

struct RequestsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let now = Int64(ctx.date.timeIntervalSince1970)
                let grants = model.timedGrants.filter { $0.isActive(.system) }
                List {
                    ForEach(model.pending.filter { !$0.isExpired(now: now) }) { p in
                        let s = model.summary(for: p)
                        Button { model.presentedRequest = p } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    RequestHeading(title: s.title, kind: s.kind)
                                    Text(s.detail).font(.subheadline).foregroundStyle(.secondary).lineLimit(2)
                                    HStack(spacing: 4) {
                                        Text("\(s.desktopName) · key \(s.keyName ?? String(localized: "unknown"))")
                                        if s.desktopIsNew { NewBadge() }
                                    }
                                    .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                ExpiryText(expires: p.request.expires, now: now)
                            }
                        }
                        .tint(.primary)
                    }
                    if !grants.isEmpty { TimedGrantsSection(grants: grants, now: now) }
                    if !model.autoSignatures.isEmpty { AutoSignaturesSection(signatures: model.autoSignatures) }
                }
                .overlay {
                    if model.pending.allSatisfy({ $0.isExpired(now: now) }), grants.isEmpty, model.autoSignatures.isEmpty {
                        ContentUnavailableView("No pending requests", systemImage: "checkmark.seal",
                                               description: Text("Signature requests from your desktops appear here."))
                    }
                }
            }
            .navigationTitle("Requests")
            .connectionIndicator()
            .refreshable {
                model.refresh()
                await model.refreshConnection()
            }
        }
    }
}

/// Timed approvals in force: what each covers, time left, Revoke (§4.4.1).
struct TimedGrantsSection: View {
    @Environment(AppModel.self) private var model
    let grants: [TimedGrant]
    let now: Int64

    var body: some View {
        Section {
            ForEach(grants) { g in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        RequestHeading(title: g.scope.title, kind: g.scope.kind)
                        Spacer()
                        ExpiryText(expires: g.expiresAt, now: now)
                    }
                    Text(g.scope.detail(model.hosts)).font(.subheadline).foregroundStyle(.secondary)
                    HStack {
                        Text("\(g.desktopName) · key \(g.keyName)").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Revoke", role: .destructive) { model.revokeTimedApproval(id: g.id) }
                            .buttonStyle(.borderless)
                    }
                }
            }
            if grants.count > 1 {
                Button("Revoke all", role: .destructive) { model.revokeAllTimedApprovals() }
            }
        } header: {
            Text("Timed approvals")
        } footer: {
            Text("Matching requests are signed without asking while this iPhone is unlocked.")
        }
    }
}

struct AutoSignaturesSection: View {
    @Environment(AppModel.self) private var model
    let signatures: [AutoSignature]

    var body: some View {
        Section {
            ForEach(signatures.prefix(10)) { s in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        RequestHeading(title: s.title, kind: s.kind, font: .subheadline, badgeFont: .caption)
                        Spacer()
                        Text(Date(timeIntervalSince1970: TimeInterval(s.at)), format: .dateTime.day().month().hour().minute())
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Text(s.detail).font(.caption).foregroundStyle(.secondary)
                    Text("\(s.desktopName) · key \(s.keyName)").font(.caption).foregroundStyle(.secondary)
                }
            }
            Button("Clear history") { model.clearAutoSignatures() }
        } header: {
            Text("Signed automatically")
        }
    }
}

struct ExpiryText: View {
    let expires: Int64
    let now: Int64
    var body: some View {
        let left = max(0, expires - now)
        Text(Duration.seconds(left).formatted(.time(pattern: .minuteSecond)))
            .font(.callout.monospacedDigit())
            .foregroundStyle(left <= 10 ? .red : .secondary)
            .accessibilityLabel("Expires in \(left) seconds")
    }
}

/// Approval sheet. Primary information is the phone's own classification of
/// `data`; the desktop's context is shown separately as "reported by desktop".
struct ApprovalSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let request: PendingRequest
    @State private var working = false
    /// The user's choice here: 0 = once, else seconds; nil = the default from Settings.
    @State private var timedChoice: Int64?
    @State private var naming = false

    var body: some View {
        let s = model.summary(for: request)
        let timed = timedChoice ?? TimedApproval.preselected(
            default: Int64(model.timedDefaultSeconds), choices: model.timedChoices, policy: s.keyPolicy, request: request.request)
        let scope = s.keyPolicy == .timed && !s.keyInvalidated ? TimedApproval.scope(of: request.request) : nil
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let now = Int64(ctx.date.timeIntervalSince1970)
                let expired = request.isExpired(now: now)
                List {
                    if let a = s.action { ActionSection(action: a, title: s.title) }
                    if let a = s.server {
                        ServerApprovalSection(approval: a, kind: s.kind, warning: s.warning)
                    } else {
                        Section {
                            VStack(alignment: .leading, spacing: 6) {
                                if s.action == nil {
                                    RequestHeading(title: s.title, kind: s.kind, font: .title2.bold(), badgeFont: .title3)
                                } else {
                                    Text("SSH login").font(.headline)
                                }
                                Text(s.detail).font(.body)
                                if let fp = s.hostFingerprint, s.hostName == nil || !s.hostIsBuiltIn {
                                    Text(fp).font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                            }
                            if s.hostFingerprint != nil, !s.hostIsBuiltIn {
                                Button(s.hostName == nil ? "Name This Server" : "Change Name", systemImage: "tag") { naming = true }
                                    .accessibilityIdentifier("name-server")
                            }
                            if let w = s.warning {
                                Label(w, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                            }
                        } header: { Text("What will be signed") }
                    }

                    if case let .success(covered)? = scope, timed > 0 { TimedCoverSection(scope: covered) }

                    Section("Key") {
                        if let name = s.keyName {
                            LabeledContent("Key", value: name)
                            if let storage = s.keyStorage { LabeledContent("Storage") { StorageBadge(storage: storage) } }
                            if s.keyInvalidated {
                                Label(RequestSummary.invalidatedMessage(storage: s.keyStorage ?? .secureEnclave),
                                      systemImage: "exclamationmark.octagon.fill")
                                    .foregroundStyle(.red)
                            }
                            if let a = s.keyAlgorithm { LabeledContent("Algorithm", value: a.displayName) }
                            if let p = s.keyPolicy { PolicyLabel(policy: p) }
                        } else {
                            Label("This key is not on this phone.", systemImage: "key.slash").foregroundStyle(.red)
                        }
                    }

                    if case let .failure(reason)? = scope {
                        Section("Approval") { Text(reason.message).font(.footnote).foregroundStyle(.secondary) }
                    }

                    Section("Desktop") {
                        // §4.1: the user's name or the one stored at pairing, + fingerprint; ctx.desktop is never the label.
                        HStack {
                            Text(s.desktopName).font(.headline)
                            if s.desktopIsNew { NewBadge() }
                        }
                        if let original = s.desktopOriginalName { Text("Paired as “\(original)”").font(.subheadline).foregroundStyle(.secondary) }
                        if let fp = s.desktopFingerprint { Text(fp).font(.caption.monospaced()).foregroundStyle(.secondary) }
                        if let reported = s.reportedNameMismatch {
                            Label(RequestSummary.reportsItselfAs(reported), systemImage: "exclamationmark.triangle")
                                .font(.footnote).foregroundStyle(.orange)
                        }
                    }

                    Section("Reported by desktop") {
                        if let caller = s.action?.caller { LabeledContent("Started by", value: caller) }
                        if let proc = s.reportedProcess { LabeledContent("Process", value: proc) }
                        if let path = s.reportedProcessPath { LabeledContent("Path") { Text(path).font(.caption.monospaced()) } }
                        if s.forwarded { Label("Forwarded agent connection", systemImage: "arrow.triangle.branch").foregroundStyle(.orange) }
                    }

                    Section {
                        HStack {
                            Text(expired ? "Expired" : "Expires in")
                            Spacer()
                            ExpiryText(expires: request.request.expires, now: now)
                        }
                    }
                }
                .safeAreaInset(edge: .bottom) {
                    VStack(spacing: 10) {
                        if case .success? = scope {
                            TimedPicker(choices: model.timedChoices, seconds: Binding(get: { timed }, set: { timedChoice = $0 }))
                        }
                        HStack(spacing: 12) {
                            Button(role: .destructive) { act { await model.deny(request) } } label: {
                                Text("Deny").lineLimit(1).frame(maxWidth: timed > 0 ? nil : .infinity)
                            }
                            .buttonStyle(.bordered)
                            // Short, one-line labels keep the bar compact; the key's policy is
                            // shown in the Key section above and as the accessibility hint.
                            Button { act { await model.approve(request, timed: timed > 0 ? timed : nil) } } label: {
                                Group {
                                    if s.keyInvalidated {
                                        // Sends the "key invalidated" error so the desktop fails fast.
                                        Label("Tell desktop", systemImage: "exclamationmark.bubble")
                                    } else {
                                        switch s.keyPolicy {
                                        case .timed where timed > 0:
                                            Label("Approve for \(Strings.timedDurationShort(timed))", systemImage: BiometryKind.current.symbol)
                                        case .userPresence, .biometry, .timed: Label("Approve", systemImage: BiometryKind.current.symbol)
                                        default: Label("Approve", systemImage: "checkmark")
                                        }
                                    }
                                }
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                                .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(s.keyName == nil)
                            .accessibilityHint(s.keyPolicy.map { Text(Strings.policyName($0)) } ?? Text(""))
                        }
                        .controlSize(.large)
                    }
                    .disabled(expired || working)
                    .padding()
                    .background(.bar)
                }
                .onChange(of: expired) { _, isExpired in if isExpired { model.refresh(); dismiss() } }
            }
            .navigationTitle("Signature request")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Later") { dismiss() } } }
        }
        .interactiveDismissDisabled(working)
        .sheet(isPresented: $naming) {
            if let fp = s.hostFingerprint { NameHostSheet(fingerprint: fp, current: s.hostName ?? "") }
        }
    }

    private func act(_ work: @escaping @MainActor () async -> Void) {
        working = true
        Task {
            await work()
            working = false
        }
    }
}

/// Timed keys: approve once or for a while. Next to the buttons, so the time is
/// always in view when approving.
struct TimedPicker: View {
    let choices: [Int64]
    @Binding var seconds: Int64

    var body: some View {
        HStack {
            Text("Approve")
            Spacer()
            Picker("Approve", selection: $seconds) {
                ForEach([0] + choices, id: \.self) { Text(Strings.timedDuration($0)).tag($0) }
            }
            .labelsHidden()
            .accessibilityIdentifier("timed-picker")
        }
    }
}

/// Exactly what a timed approval would cover.
struct TimedCoverSection: View {
    @Environment(AppModel.self) private var model
    let scope: TimedScope

    var body: some View {
        Section("Approval") {
            LabeledContent("Covers") {
                VStack(alignment: .trailing) {
                    Text(scope.title)
                    Text(scope.detail(model.hosts)).font(.caption)
                }
            }
            Label(Strings.timedScopeNote, systemImage: "exclamationmark.shield")
                .font(.footnote).foregroundStyle(.orange)
        }
    }
}

/// "New" badge for desktops paired in the last 7 days (§4.1).
struct NewBadge: View {
    var body: some View {
        Text("New")
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 1)
            .background(.blue.opacity(0.15), in: .capsule)
            .foregroundStyle(.blue)
            .accessibilityIdentifier("new-badge")
    }
}

/// §4.1.1: the command an approved login runs, already checked against the
/// login (user and host key) by `RequestDescriber`.
struct ActionSection: View {
    let action: ActionSummary
    let title: String

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 8) {
                RequestHeading(title: title, kind: .command, font: .title2.bold())
                Text(action.command)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(.quaternary, in: .rect(cornerRadius: 8))
                    .accessibilityLabel(Text("Command: \(action.command)"))
            }
            if action.via == "git", let dir = action.dir {
                LabeledContent("Repository") { Text(dir).font(.caption.monospaced()) }
                LabeledContent("Remote", value: "\(action.user)@\(action.host)")
            } else {
                LabeledContent("Server", value: action.host)
                LabeledContent("User", value: action.user)
            }
        } header: {
            Text("What will run")
        } footer: {
            Text("Silo checked that this login goes to this server as this user. The command is what silo-agent on your desktop runs with it.")
        }
    }
}

/// §7: sudo or another PAM service on a server, as that server describes it.
struct ServerApprovalSection: View {
    let approval: ServerApproval
    let kind: RequestKind
    let warning: String?

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 8) {
                RequestHeading(title: approval.service, kind: kind, font: .title2.bold())
                // Above the command, which can be long.
                Text("on \(approval.host) by \(approval.requestedBy)")
                if let warning {
                    Label(warning, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                Text(approval.command ?? String(localized: "command not reported"))
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(.quaternary, in: .rect(cornerRadius: 8))
                    .accessibilityLabel(Text("Command: \(approval.command ?? String(localized: "command not reported"))"))
            }
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
            if let account = approval.account { LabeledContent("Account", value: account) }
            if let dir = approval.directory { LabeledContent("Folder") { Text(dir).font(.caption.monospaced()) } }
            if let via = approval.via { LabeledContent("Connected through") { Text(via).font(.caption) } }
        } header: {
            Text("What the server will allow")
        } footer: {
            Text("The server wrote these details, including its own name. Your approval is only good for this one request.")
        }
    }
}
