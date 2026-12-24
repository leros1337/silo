import OSLog
import SiloCore
import SiloProtocol
import SwiftUI
import UIKit
import UserNotifications

@main
struct SiloApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(delegate.model)
                .onOpenURL { url in
                    // silo://p/<payload> from the camera app or another app (§5 pairing link).
                    if let invite = try? PairingInvite.parse(url: url, now: delegate.model.now) {
                        delegate.model.pairingInvite = invite
                    } else {
                        delegate.model.banner = String(localized: "That pairing link is invalid or expired.")
                    }
                }
        }
        .onChange(of: phase) { _, new in
            if new == .active {
                delegate.model.refresh()
                delegate.model.checkKeyInvalidation()
                Task {
                    await delegate.model.fetchStoredNotices()
                    await delegate.model.relaySync()
                }
            }
        }
    }
}

private let log = Logger(subsystem: "silo", category: "push")

final class AppDelegate: NSObject, UIApplicationDelegate {
    let model = AppModel()

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.setNotificationCategories(SiloNotification.categories)
        Task {
            _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge])
            application.registerForRemoteNotifications()
        }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        model.updateAPNsToken(deviceToken)
    }

    /// §6.5 token reclaim: the relay's background push (`content-available`)
    /// carries `silo_claim.nonce`; hand it to the waiting reclaim.
    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                     fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
        if let nonce = ClaimNonceInbox.nonce(from: userInfo) {
            model.receivedClaimNonce(nonce)
            completionHandler(.newData)
        } else {
            completionHandler(.noData)
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: any Error) {
        log.error("APNs registration failed")
    }
}

/// Sendable bits pulled out of a notification before hopping to the main actor.
private struct PushInfo: Sendable {
    var requestID: String?
    var envelope: Envelope?
    var notice: FetchNotice?
    var claimNonce: String?
    /// Already signed by the extension under this timed approval (§4.4.1).
    var timedGrant: String?

    init(_ userInfo: [AnyHashable: Any]) {
        claimNonce = ClaimNonceInbox.nonce(from: userInfo)
        timedGrant = userInfo[SiloNotification.timedGrantKey] as? String
        requestID = userInfo[SiloNotification.requestIDKey] as? String
        envelope = try? IncomingRequestProcessor.envelope(from: userInfo)
        notice = IncomingRequestProcessor.fetchNotice(from: userInfo)
    }
}

extension AppDelegate: UNUserNotificationCenterDelegate {
    // Completion-handler forms on purpose. The `async` forms of these two
    // delegate methods, when nonisolated, let Swift call the hidden completion
    // handler on a background thread; UIKit then asserts in
    // -[UIApplication _performBlockAfterCATransactionCommitSynchronizes:] and
    // aborts the app (TestFlight build 3 crashed exactly there on a tap).
    // Here the work runs on the main actor and the handler is called on main.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            willPresent notification: UNNotification,
                                            withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        let info = PushInfo(notification.request.content.userInfo)
        nonisolated(unsafe) let complete = completionHandler
        Task { @MainActor in
            if let nonce = info.claimNonce {
                self.model.receivedClaimNonce(nonce)
                complete([])
                return
            }
            if info.timedGrant != nil {
                self.model.refresh()
                complete([.list])
                return
            }
            await self.presentIfIdle(info)
            complete([.banner, .list, .sound])
        }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                            didReceive response: UNNotificationResponse,
                                            withCompletionHandler completionHandler: @escaping () -> Void) {
        let info = PushInfo(response.notification.request.content.userInfo)
        let action = response.actionIdentifier
        nonisolated(unsafe) let complete = completionHandler
        Task { @MainActor in
            await self.handle(action: action, info: info)
            complete()
        }
    }

    @MainActor
    private func presentIfIdle(_ info: PushInfo) async {
        if let p = await model.ingest(requestID: info.requestID, envelope: info.envelope, notice: info.notice),
           model.presentedRequest == nil {
            model.presentedRequest = p
        }
    }

    @MainActor
    private func handle(action: String, info: PushInfo) async {
        if let grant = info.timedGrant {
            if action == SiloNotification.revokeAction { model.revokeTimedApproval(id: grant) }
            model.refresh()
            return
        }
        guard let p = await model.ingest(requestID: info.requestID, envelope: info.envelope, notice: info.notice) else { return }
        switch action {
        case SiloNotification.approveAction where policy(p) == .timed:
            // The sheet shows how long the approval lasts and what it covers.
            model.presentedRequest = p
        case SiloNotification.approveAction where !canApproveInBackground(p) && UIApplication.shared.applicationState != .active:
            // Only "Tap to approve" keys sign without the app UI (§4.4).
            model.presentedRequest = p
        case SiloNotification.approveAction:
            // presence keys: signed right here, possibly in the background (the
            // action is .authenticationRequired, so the phone was unlocked).
            // biometry keys: the action is .foreground; approve() asks for Face ID.
            await model.approve(p)
        case SiloNotification.denyAction:
            await model.deny(p)
        default:
            model.presentedRequest = p
        }
    }
}

extension AppDelegate {
    @MainActor
    fileprivate func canApproveInBackground(_ p: PendingRequest) -> Bool {
        policy(p)?.allowsBackgroundApproval ?? false
    }

    @MainActor
    fileprivate func policy(_ p: PendingRequest) -> KeyPolicy? {
        model.keys.first { $0.blob == p.request.key.data }?.policy
    }
}
