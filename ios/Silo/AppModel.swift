import Foundation
import LocalAuthentication
import Observation
import OSLog
import SiloCore
import SiloKeys
import SiloProtocol
import SiloSSH
import UIKit

private let log = Logger(subsystem: "silo", category: "app")

/// App state and actions. Never logs keys, request data or tokens.
@Observable
@MainActor
final class AppModel {
    // MARK: state
    private(set) var keys: [SSHKey] = []
    private(set) var desktops: [DesktopRecord] = []
    private(set) var pending: [PendingRequest] = []
    private(set) var deviceID = ""
    private(set) var setupError: String?
    var presentedRequest: PendingRequest?
    var pairingInvite: PairingInvite?
    var banner: String?
    var busy = false

    // Settings (app-group defaults).
    var reuseMinutes: Int { didSet { defaults.set(reuseMinutes, forKey: "reuseMinutes"); authCache.reuseWindow = TimeInterval(reuseMinutes * 60) } }
    var relayOverride: String { didSet { defaults.set(relayOverride, forKey: "relayOverride") } }
    var phoneName: String { didSet { defaults.set(phoneName, forKey: "phoneName") } }
    private(set) var apnsToken: String

    let usesSoftwareKeys: Bool

    // MARK: services
    @ObservationIgnored let container = AppConfig.container
    @ObservationIgnored let keyStore: any SSHKeyStore
    @ObservationIgnored private var identity: (any TransportIdentity)?
    @ObservationIgnored let delivery = DeliveryClient()
    @ObservationIgnored let authCache: AuthenticationContextCache
    @ObservationIgnored private let defaults: UserDefaults

    init() {
        defaults = AppConfig.appGroup.flatMap(UserDefaults.init(suiteName:)) ?? .standard
        let reuse = defaults.integer(forKey: "reuseMinutes")
        reuseMinutes = reuse
        relayOverride = defaults.string(forKey: "relayOverride") ?? ""
        phoneName = defaults.string(forKey: "phoneName") ?? UIDevice.current.name
        apnsToken = defaults.string(forKey: "apnsToken") ?? ""
        authCache = AuthenticationContextCache(reuseWindow: TimeInterval(reuse * 60))
        let backend = AppConfig.signingBackend
        usesSoftwareKeys = !backend.isHardwareBacked
        keyStore = KeychainSSHKeyStore(storage: AppConfig.sshKeyStorage, backend: backend)
        do {
            let id = try TransportIdentityStore(storage: AppConfig.transportStorage).loadOrCreate()
            identity = id
            deviceID = id.deviceID
        } catch {
            setupError = String(localized: "Could not create the device identity.")
            log.error("transport identity unavailable: \(String(describing: error), privacy: .public)")
        }
        refresh()
    }

    var now: Int64 { Int64(Date().timeIntervalSince1970) }
    var relayOverrideURL: URL? {
        guard let u = URL(string: relayOverride.trimmingCharacters(in: .whitespaces)), u.scheme == "https", u.host != nil else { return nil }
        return u
    }
    var phoneInfo: PhoneInfo { PhoneInfo(name: phoneName, apnsToken: apnsToken, apnsEnv: AppConfig.apnsEnvironment) }

    func refresh() {
        keys = (try? keyStore.list()) ?? []
        desktops = container.desktops.load()
        pending = (try? container.pending.all(now: now)) ?? []
        if let p = presentedRequest, !pending.contains(where: { $0.id == p.id }) { presentedRequest = nil }
    }

    func summary(for p: PendingRequest) -> RequestSummary {
        RequestDescriber.describe(p, keys: keys.map(KeyIndexEntry.init))
    }

    // MARK: keys

    func createKey(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm = .ecdsaP256) throws {
        _ = try keyStore.create(name: name, policy: policy, algorithm: algorithm)
        keysChanged()
    }

    func deleteKey(_ key: SSHKey) {
        do { try keyStore.delete(id: key.id) } catch { banner = String(localized: "Could not delete the key.") }
        keysChanged()
    }

    private func keysChanged() {
        refresh()
        try? container.keyIndex.save(keys.map(KeyIndexEntry.init))
        Task { await syncAll() }
    }

    // MARK: notifications

    func updateAPNsToken(_ token: Data) {
        let hex = PhoneInfo.hex(token)
        guard hex != apnsToken else { return }
        apnsToken = hex
        defaults.set(hex, forKey: "apnsToken")
        Task { await syncAll() }
    }

    /// App-side fallback when the NSE did not store the request (or for a
    /// foreground notification): look it up, else verify + decrypt it here.
    func ingest(requestID: String?, envelope: Envelope?, notice: FetchNotice? = nil) async -> PendingRequest? {
        if let requestID, let p = try? container.pending.get(id: requestID) {
            refresh(); return p
        }
        if let notice { return await fetch(notice) }
        guard let envelope, let identity else { return nil }
        do {
            let p = try IncomingRequestProcessor(identity: identity, container: container).process(envelope: envelope)
            refresh()
            return p
        } catch {
            log.notice("push not accepted: \(String(describing: error), privacy: .public)")
            refresh()
            return pending.first { $0.id == envelope.id }
        }
    }

    /// §6.3: fetch a large request named by a `silo_fetch` notice (the NSE could
    /// not, or the app got the push first). Same verification as inline envelopes.
    func fetch(_ notice: FetchNotice) async -> PendingRequest? {
        guard let identity else { return nil }
        let processor = IncomingRequestProcessor(identity: identity, container: container)
        let client = delivery
        do {
            let p = try await processor.process(notice: notice, relayOverride: relayOverrideURL) { n, t in
                try await client.fetch(n, from: t)
            }
            container.removePendingNotice(id: notice.id)
            refresh()
            return p
        } catch {
            if case IncomingError.fetchFailed = error {} else { container.removePendingNotice(id: notice.id) }
            log.notice("fetch notice not accepted: \(String(describing: error), privacy: .public)")
            refresh()
            return nil
        }
    }

    /// Notices the NSE left behind (fetch did not finish in its time budget).
    func fetchStoredNotices() async {
        for n in container.pendingNotices(now: now) { _ = await fetch(n) }
    }

    // MARK: approve / deny

    private var responder: RequestResponder? {
        identity.map { RequestResponder(identity: $0, keyStore: keyStore, container: container) }
    }

    /// Signs and delivers. Biometry keys always evaluate Face ID first (or reuse the
    /// in-memory context while the reuse window is open); presence keys sign directly.
    func approve(_ p: PendingRequest) async {
        guard let responder else { return }
        guard !p.isExpired(now: now) else { finish(p); banner = String(localized: "Request expired."); return }
        do {
            let key = try responder.key(for: p)
            var context: LAContext?
            if key?.policy == .biometry {
                let s = summary(for: p)
                context = try await authCache.evaluatedContext(
                    reason: String(localized: "Approve \(s.title) for \(p.desktopName)"))
            }
            guard !p.isExpired(now: now) else { finish(p); banner = String(localized: "Request expired."); return }
            let env = try responder.approvedEnvelope(for: p, context: context, now: now)
            try await send(env, for: p)
            banner = String(localized: "Signed.")
        } catch let e as LAError where e.code == .userCancel || e.code == .appCancel || e.code == .systemCancel {
            // Leave the request pending; the user can still approve or deny.
        } catch {
            log.error("approve failed: \(String(describing: type(of: error)), privacy: .public)")
            banner = message(for: error)
        }
    }

    func deny(_ p: PendingRequest) async {
        guard let responder else { return }
        guard !p.isExpired(now: now) else { finish(p); return }
        do {
            try await send(responder.deniedEnvelope(for: p, now: now), for: p)
        } catch {
            banner = message(for: error)
            finish(p)
        }
    }

    private func send(_ env: Envelope, for p: PendingRequest) async throws {
        guard let responder else { return }
        let target = try responder.target(for: p, relayOverride: relayOverrideURL)
        _ = try await delivery.deliver(env, to: target)
        finish(p)
    }

    private func finish(_ p: PendingRequest) {
        container.pending.delete(id: p.id)
        if presentedRequest?.id == p.id { presentedRequest = nil }
        refresh()
    }

    private func message(for error: any Error) -> String {
        switch error {
        case DeliveryError.rejected(let status) where status == 404 || status == 410:
            String(localized: "The desktop no longer waits for this request.")
        case DeliveryError.rejected(let status):
            String(localized: "The desktop rejected the response (HTTP \(status)).")
        case DeliveryError.unreachable:
            String(localized: "Could not reach the desktop (Tailscale or relay).")
        case is LAError:
            String(localized: "Authentication failed.")
        default:
            String(localized: "Signing failed.")
        }
    }

    // MARK: desktops

    /// §5 step 2: validated invite → pair_confirm to endpoints, then relay. Stored on success.
    func pair(_ invite: PairingInvite) async throws {
        guard let identity else { throw PairingError.badKey }
        busy = true
        defer { busy = false }
        let env = try Pairing.confirmEnvelope(invite: invite, identity: identity, phone: phoneInfo.record(for: identity),
                                              keys: keys.map(\.record), now: now)
        _ = try await delivery.deliver(env, to: Pairing.target(invite: invite, relayOverride: relayOverrideURL))
        var all = container.desktops.load().filter { $0.id != invite.id }
        all.append(DesktopRecord(invite: invite, pairedAt: Date()))
        try container.desktops.save(all)
        refresh()
    }

    /// Local only: the protocol has no unpair message. Run `silo-agent` unpair on the desktop too.
    func unpair(_ d: DesktopRecord) {
        try? container.desktops.save(container.desktops.load().filter { $0.id != d.id })
        refresh()
    }

    /// `phone_update` to every paired desktop (§4.4).
    @discardableResult
    func syncAll() async -> [String: Bool] {
        guard let identity else { return [:] }
        var results: [String: Bool] = [:]
        let record = phoneInfo.record(for: identity)
        let keyRecords = keys.map(\.record)
        for d in desktops {
            do {
                let env = try Pairing.updateEnvelope(desktop: d, identity: identity, phone: record, keys: keyRecords, now: now)
                _ = try await delivery.deliver(env, to: Pairing.target(desktop: d, relayOverride: relayOverrideURL))
                results[d.id] = true
            } catch {
                results[d.id] = false
            }
        }
        return results
    }
}
