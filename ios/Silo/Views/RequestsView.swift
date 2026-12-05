import SiloCore
import SiloProtocol
import SwiftUI

struct RequestsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let now = Int64(ctx.date.timeIntervalSince1970)
                List(model.pending.filter { !$0.isExpired(now: now) }) { p in
                    let s = model.summary(for: p)
                    Button { model.presentedRequest = p } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.title).font(.headline)
                                Text(s.detail).font(.subheadline).foregroundStyle(.secondary).lineLimit(2)
                                Text("\(p.desktopName) · key \(s.keyName ?? String(localized: "unknown"))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            ExpiryText(expires: p.request.expires, now: now)
                        }
                    }
                    .tint(.primary)
                }
                .overlay {
                    if model.pending.allSatisfy({ $0.isExpired(now: now) }) {
                        ContentUnavailableView("No pending requests", systemImage: "checkmark.seal",
                                               description: Text("Signature requests from your desktops appear here."))
                    }
                }
            }
            .navigationTitle("Requests")
            .refreshable { model.refresh() }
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

    var body: some View {
        let s = model.summary(for: request)
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let now = Int64(ctx.date.timeIntervalSince1970)
                let expired = request.isExpired(now: now)
                List {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(s.title).font(.title2.bold())
                            Text(s.detail).font(.body)
                            if let fp = s.hostFingerprint, s.hostName == nil {
                                Text(fp).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }
                        if let w = s.warning {
                            Label(w, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        }
                    } header: { Text("What will be signed") }

                    Section("Key") {
                        if let name = s.keyName {
                            LabeledContent("Key", value: name)
                            if let a = s.keyAlgorithm { LabeledContent("Algorithm", value: a.displayName) }
                            if let p = s.keyPolicy { PolicyLabel(policy: p) }
                        } else {
                            Label("This key is not on this phone.", systemImage: "key.slash").foregroundStyle(.red)
                        }
                    }

                    Section("Reported by desktop") {
                        LabeledContent("Desktop", value: s.reportedDesktop ?? s.desktopName)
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
                    HStack(spacing: 12) {
                        Button(role: .destructive) { act { await model.deny(request) } } label: {
                            Text("Deny").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        Button { act { await model.approve(request) } } label: {
                            Label(s.keyPolicy == .biometry ? "Approve with Face ID" : "Approve",
                                  systemImage: s.keyPolicy == .biometry ? "faceid" : "checkmark")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(s.keyName == nil)
                    }
                    .controlSize(.large)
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
    }

    private func act(_ work: @escaping @MainActor () async -> Void) {
        working = true
        Task {
            await work()
            working = false
        }
    }
}
