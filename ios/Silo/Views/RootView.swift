import SiloCore
import SiloProtocol
import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var phase

    var body: some View {
        @Bindable var model = model
        // Banners sit *above* the TabView: a safeAreaInset on the TabView is not
        // honoured by the tabs' navigation bars on iOS 26+, so it covered toolbar buttons.
        VStack(spacing: 0) {
            if model.showsSoftwareKeyNotices { SimulatorBanner() }
            if let error = model.setupError { BannerText(text: error, color: .red) }
            TabView {
                Tab("Requests", systemImage: "signature") { RequestsView() }
                    .badge(model.pending.count)
                Tab("Keys", systemImage: "key") { KeysView() }
                Tab("Desktops", systemImage: "desktopcomputer") { DesktopsView() }
                Tab("Settings", systemImage: "gear") { SettingsView() }
            }
        }
        .overlay(alignment: .bottom) {
            if let text = model.banner {
                BannerText(text: text, color: .accentColor)
                    .clipShape(.capsule)
                    .padding(.bottom, 60)
                    .task(id: text) {
                        try? await Task.sleep(for: .seconds(3))
                        if model.banner == text { model.banner = nil }
                    }
            }
        }
        .alert("Notifications", isPresented: Binding(get: { model.notice != nil }, set: { if !$0 { model.notice = nil } })) {
            Button("OK", role: .cancel) { model.notice = nil }
        } message: {
            Text(model.notice ?? "")
        }
        // Connection checks run only while Silo is in the foreground: on
        // activation and every 30 s (the task ends when the app leaves).
        .task(id: phase) {
            guard phase == .active else { return }
            while !Task.isCancelled {
                await model.refreshConnection()
                try? await Task.sleep(for: .seconds(30))
            }
        }
        .sheet(item: $model.presentedRequest) { ApprovalSheet(request: $0) }
        .sheet(item: $model.pairingInvite) { PairConfirmView(invite: $0) }
    }
}

struct SimulatorBanner: View {
    var body: some View {
        BannerText(text: String(localized: "Simulator: software keys (no Secure Enclave)"), color: .orange)
            .accessibilityIdentifier("simulator-banner")
    }
}

struct BannerText: View {
    let text: String
    let color: Color
    var body: some View {
        Text(text)
            .font(.footnote.weight(.semibold))
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .padding(.horizontal)
            .background(color)
    }
}

extension PairingInvite: @retroactive Identifiable {}
