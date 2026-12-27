import Foundation
import OSLog
import SiloCore
import SiloKeys
import SiloProtocol
import UserNotifications

private let log = Logger(subsystem: "silo", category: "nse")

/// Decrypts the `silo` envelope in a push — or, for large requests, fetches it
/// first from the desktop / relay stash named by `silo_fetch` (§6.3) — verifies
/// sender / clock / replay, stores the request in the app-group container and
/// rewrites the notification text from the phone's own classification of the
/// data. On any failure (or when the time budget runs out) the generic text is
/// shown; unfetched notices are left for the app to fetch when it opens.
/// Never logs payload contents.
///
/// `@unchecked Sendable`: mutable state is only touched under `lock`, and the
/// content handler is called exactly once.
final class NotificationService: UNNotificationServiceExtension, @unchecked Sendable {
    private let lock = NSLock()
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var content: UNMutableNotificationContent?
    /// Shown if time runs out while a timed approval is being used.
    private var described: Described?

    override func didReceive(_ request: UNNotificationRequest,
                             withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        content.title = NotificationText.genericTitle
        content.body = NotificationText.genericBody
        content.threadIdentifier = SiloNotification.threadID
        content.interruptionLevel = .timeSensitive
        lock.withLock {
            self.contentHandler = contentHandler
            self.content = content
        }

        let group = Bundle.main.object(forInfoDictionaryKey: "SiloAppGroup") as? String
        let container = AppGroupContainer.shared(groupID: group)
        let identity: any TransportIdentity
        do {
            identity = try Self.identity()
        } catch {
            log.notice("request not shown: identity unavailable")
            finish(nil)
            return
        }

        let processor = IncomingRequestProcessor(identity: identity, container: container)
        let userInfo = request.content.userInfo
        if let notice = IncomingRequestProcessor.fetchNotice(from: userInfo) {
            let now = Int64(Date().timeIntervalSince1970)
            // Left for the app in case the fetch does not finish in time.
            try? container.savePendingNotice(notice, now: now)
            Task {
                do {
                    let client = Self.deliveryClient()
                    // Relay URL from the paired-desktop record (incl. a user override), never from the notice.
                    let pending = try await processor.process(notice: notice) { n, t in
                        try await client.fetch(n, from: t)
                    }
                    container.removePendingNotice(id: notice.id)
                    await self.signOrAsk(pending, identity: identity, container: container)
                } catch {
                    if case IncomingError.fetchFailed = error {} else { container.removePendingNotice(id: notice.id) }
                    log.notice("fetched request not shown: \(String(describing: error), privacy: .public)")
                    self.finish(nil)
                }
            }
            return
        }

        do {
            switch try processor.handle(userInfo: userInfo) {
            case let .request(pending):
                Task { await self.signOrAsk(pending, identity: identity, container: container) }
            case let .pairing(d, status):
                // §5 step 6: the computer's decision (already applied to the stored desktop).
                finishPairing(name: d.displayName, paired: status == .paired)
            case let .revoked(d):
                // §4.5: removed; the relay grant revocation is queued for the app.
                finishText(UnpairText.unpairedByDesktop(d.displayName))
            case let .relayChanged(d, _):
                // §4.6: record updated; registration, grant and phone_update need the app.
                finishText(RelayChangeText.notificationBody(d.displayName), title: RelayChangeText.notificationTitle(d.displayName))
            case let .relayUpdateHeld(d):
                // §6.8: kept until the pairing is confirmed; then the app does the relay work.
                finishText(RelayChangeText.heldNotificationBody(d.displayName))
            }
        } catch {
            log.notice("request not shown: \(String(describing: error), privacy: .public)")
            finish(nil)
        }
    }

    override func serviceExtensionTimeWillExpire() {
        finish(lock.withLock { described })
    }

    /// §4.4.1: signs right here while a timed approval covers the request (and the
    /// phone is unlocked); otherwise shows the usual notification.
    private func signOrAsk(_ p: PendingRequest, identity: any TransportIdentity, container: AppGroupContainer) async {
        let ask = Self.describe(p, container: container)
        lock.withLock { described = ask }
        let signer = TimedSigner(identity: identity, keyStore: Self.timedKeyStore, container: container)
        let client = Self.deliveryClient()
        guard let grant = await signer.sign(p, deliver: { try await client.deliver($0, to: $1) }) else {
            finish(ask)
            return
        }
        finishAutoSigned(grant, hosts: container.hostNames())
    }

    private static func deliveryClient() -> DeliveryClient {
        let group = Bundle.main.object(forInfoDictionaryKey: "SiloAppGroup") as? String
        let defaults = group.flatMap(UserDefaults.init(suiteName:)) ?? .standard
        return DeliveryClient(usesEndpoints: TailscaleSetting.isOn(defaults))
    }

    /// Only `timed` keys: the others aren't in a group this extension can read.
    private static var timedKeyStore: KeychainSSHKeyStore {
        let group = Bundle.main.object(forInfoDictionaryKey: "SiloKeychainGroup") as? String
        #if targetEnvironment(simulator)
        let backend = SoftwareSigningBackend()
        #else
        let backend = SecureEnclaveSigningBackend()
        #endif
        return KeychainSSHKeyStore(storage: KeychainStorage(service: KeychainStorage.timedKeysService, accessGroup: group), backend: backend)
    }

    private struct Described: Sendable {
        var summary: RequestSummary
        var requestID: String
    }

    private static func describe(_ p: PendingRequest, container: AppGroupContainer) -> Described {
        let desktop = container.desktops.load().first { $0.id == p.desktopID }
        return Described(summary: RequestDescriber.describe(p, keys: container.keyIndex.load(), desktop: desktop,
                                                           hosts: container.hostNames()), requestID: p.id)
    }

    private func finishPairing(name: String, paired: Bool) {
        finishText(paired ? String(localized: "Paired with \(name).") : (PairingOutcome.declined.message ?? ""))
    }

    /// A quiet record of the signature, with "Revoke".
    private func finishAutoSigned(_ g: TimedGrant, hosts: HostNames) {
        let (handler, content): (((UNNotificationContent) -> Void)?, UNMutableNotificationContent?) = lock.withLock {
            defer { contentHandler = nil; self.content = nil }
            return (contentHandler, self.content)
        }
        guard let handler, let content else { return }
        content.title = NotificationText.autoTitle(g)
        content.body = NotificationText.autoBody(g, hosts: hosts)
        content.sound = nil
        content.interruptionLevel = .passive
        content.categoryIdentifier = SiloNotification.categoryAutoSigned
        content.userInfo[SiloNotification.timedGrantKey] = g.id
        handler(content)
    }

    private func finishText(_ body: String, title: String = NotificationText.genericTitle) {
        let (handler, content): (((UNNotificationContent) -> Void)?, UNMutableNotificationContent?) = lock.withLock {
            defer { contentHandler = nil; self.content = nil }
            return (contentHandler, self.content)
        }
        guard let handler, let content else { return }
        content.title = title
        content.body = body
        content.interruptionLevel = .active
        handler(content)
    }

    /// Delivers the content once; nil = generic text.
    private func finish(_ described: Described?) {
        let (handler, content): (((UNNotificationContent) -> Void)?, UNMutableNotificationContent?) = lock.withLock {
            defer { contentHandler = nil; self.content = nil }
            return (contentHandler, self.content)
        }
        guard let handler, let content else { return }
        if let d = described {
            content.title = NotificationText.title(d.summary)
            content.body = NotificationText.body(d.summary)
            content.categoryIdentifier = SiloNotification.category(for: d.summary)
            content.userInfo[SiloNotification.requestIDKey] = d.requestID
            content.relevanceScore = 1
        }
        handler(content)
    }

    private static func identity() throws -> any TransportIdentity {
        let keychainGroup = Bundle.main.object(forInfoDictionaryKey: "SiloKeychainGroup") as? String
        let storage = KeychainStorage(service: "silo.transport", accessGroup: keychainGroup)
        // Load only: the app creates the identity; the NSE must never mint a new one.
        guard let identity = try TransportIdentityStore(storage: storage).load() else { throw IncomingError.unknownDesktop }
        return identity
    }
}
