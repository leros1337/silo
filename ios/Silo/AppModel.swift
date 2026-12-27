import Foundation
import LocalAuthentication
import Network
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
    /// Non-blocking relay warnings per desktop id (no push grant, see `RelayWarning`).
    private(set) var relayWarnings: [String: String] = [:]
    /// Phone-initiated unpairs whose `pair_revoke` isn't acknowledged yet (§4.5).
    private(set) var pendingUnpairs = 0
    var presentedRequest: PendingRequest?
    var pairingInvite: PairingInvite?
    var banner: String?
    /// Longer notice shown as an alert (e.g. a pairing that has no push path).
    var notice: String?
    var busy = false
    /// Relays "Reset Silo" couldn't reach: the reset stopped so their registration
    /// can still be deleted later; Settings offers "Reset Anyway".
    var resetUnreachableRelays: [String] = []
    /// The last connection check (indicator, details sheet, desktop rows).
    private(set) var connection: ConnectionSnapshot?
    private(set) var checkingConnection = false
    private(set) var network: NetworkKind = .unknown
    /// Timed approvals in force, and what was signed under them (§4.4.1).
    private(set) var timedGrants: [TimedGrant] = []
    private(set) var autoSignatures: [AutoSignature] = []
    /// The user's own names for servers, on this phone only.
    private(set) var hosts = HostNames()
    /// Last request from / last delivery to each desktop.
    private(set) var activity: [String: DesktopActivity] = [:]

    // Settings (app-group defaults).
    var reuseMinutes: Int { didSet { defaults.set(reuseMinutes, forKey: "reuseMinutes"); authCache.reuseWindow = TimeInterval(reuseMinutes * 60) } }
    /// Preselected in the approval sheet for timed keys, in seconds; 0 = once (§4.4.1).
    var timedDefaultSeconds: Int { didSet { defaults.set(timedDefaultSeconds, forKey: "timedDefaultSeconds") } }
    /// The times the approval sheet offers for timed keys, in seconds.
    private(set) var timedChoices: [Int64] { didSet { defaults.set(timedChoices.map(Int.init), forKey: "timedChoices") } }
    var phoneName: String { didSet { defaults.set(phoneName, forKey: "phoneName") } }
    var usesTailscale: Bool {
        didSet {
            TailscaleSetting.set(usesTailscale, in: defaults)
            delivery.usesEndpoints = usesTailscale
            Task { await refreshConnection() }
        }
    }
    /// Hex APNs token. Registered with relays only (§6.5), never sent to desktops.
    private(set) var apnsToken: String

    let usesSoftwareKeys: Bool
    /// Simulator notices about software keys (hidden for App Store screenshots).
    var showsSoftwareKeyNotices: Bool { usesSoftwareKeys && !AppConfig.screenshotMode }

    // MARK: services
    @ObservationIgnored let container = AppConfig.container
    @ObservationIgnored let keyStore: any SSHKeyStore
    @ObservationIgnored private var identity: (any TransportIdentity)?
    @ObservationIgnored private(set) var delivery: DeliveryClient
    @ObservationIgnored let authCache: AuthenticationContextCache
    @ObservationIgnored private let defaults: UserDefaults
    /// Background `silo_claim` pushes land here (§6.5 token reclaim).
    @ObservationIgnored let claimInbox = ClaimNonceInbox()
    @ObservationIgnored private var relaySyncRunning = false
    @ObservationIgnored private let pathMonitor = NWPathMonitor()
    @ObservationIgnored private var relaySyncAgain = false

    init() {
        defaults = AppConfig.appGroup.flatMap(UserDefaults.init(suiteName:)) ?? .standard
        let reuse = defaults.integer(forKey: "reuseMinutes")
        reuseMinutes = reuse
        timedDefaultSeconds = defaults.integer(forKey: "timedDefaultSeconds")
        timedChoices = TimedApproval.choices((defaults.array(forKey: "timedChoices") as? [Int])?.map(Int64.init))
        phoneName = defaults.string(forKey: "phoneName") ?? UIDevice.current.name
        apnsToken = defaults.string(forKey: "apnsToken") ?? ""
        let tailscale = TailscaleSetting.isOn(defaults)
        usesTailscale = tailscale
        delivery = DeliveryClient(usesEndpoints: tailscale)
        authCache = AuthenticationContextCache(reuseWindow: TimeInterval(reuse * 60))
        let backend = AppConfig.signingBackend
        usesSoftwareKeys = !backend.isHardwareBacked
        keyStore = KeychainSSHKeyStore(storage: AppConfig.sshKeyStorage, timedStorage: AppConfig.timedKeyStorage, backend: backend)
        loadIdentity()
        defaults.removeObject(forKey: "relayOverride") // §6.4: the relay is the desktop's choice
        refresh()
        startNetworkMonitor()
    }

    private func loadIdentity() {
        do {
            let id = try TransportIdentityStore(storage: AppConfig.transportStorage).loadOrCreate()
            identity = id
            deviceID = id.deviceID
            setupError = nil
        } catch {
            identity = nil
            setupError = String(localized: "Could not create the device identity.")
            log.error("transport identity unavailable: \(String(describing: error), privacy: .public)")
        }
    }

    var now: Int64 { Int64(Date().timeIntervalSince1970) }
    var phoneInfo: PhoneInfo { PhoneInfo(name: phoneName) }
    var token: String? { apnsToken.isEmpty ? nil : apnsToken }

    /// Relay URLs must be https with a host.
    static func relayURL(_ s: String) -> URL? {
        guard let u = URL(string: s.trimmingCharacters(in: .whitespaces)), u.scheme == "https", u.host?.isEmpty == false else { return nil }
        return u
    }

    private var relayManager: RelayManager? {
        guard let identity else { return nil }
        return RelayManager(container: container, identity: identity,
                            topic: Bundle.main.bundleIdentifier ?? "", env: AppConfig.apnsEnvironment,
                            makeClient: { RelayClient(baseURL: $0, identity: identity) },
                            claimInbox: claimInbox, claimTimeout: .seconds(60),
                            progress: { [weak self] e in Task { @MainActor in self?.claimProgress(e) } })
    }

    func refresh() {
        if let stored = try? keyStore.list() {
            keys = stored
            container.updateKeyIndex(stored)
        } else {
            keys = [] // unreadable, not empty: keep the key index
        }
        container.pruneUnconfirmed() // §5: unconfirmed desktops expire after 10 minutes
        desktops = container.desktops.load()
        // §4.1: only requests from paired, confirmed desktops are approvable.
        pending = (try? container.approvableRequests(now: now)) ?? []
        pendingUnpairs = container.tombstones.count
        timedGrants = container.timedGrants()
        autoSignatures = container.autoSignatures()
        hosts = container.hostNames()
        activity = container.activities()
        if let p = presentedRequest, !pending.contains(where: { $0.id == p.id }) { presentedRequest = nil }
    }

    // MARK: connection status

    private func startNetworkMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let kind = NetworkKind(path)
            Task { @MainActor in self?.networkChanged(kind) }
        }
        pathMonitor.start(queue: DispatchQueue(label: "silo.network"))
    }

    private func networkChanged(_ kind: NetworkKind) {
        guard kind != network else { return }
        let first = network == .unknown
        network = kind
        // The first report only says what the activation check already uses.
        if !first { Task { await refreshConnection() } }
    }

    /// Checks Tailscale (paired desktops' health), the relays in use and each
    /// desktop's presence at its relay. Called while the app is visible only:
    /// on activation, every 30 s, on network changes and on pull-to-refresh.
    func refreshConnection() async {
        guard let identity, !checkingConnection else { return }
        checkingConnection = true
        defer { checkingConnection = false }
        connection = await ConnectionChecker.check(desktops: container.desktops.load(), network: network,
                                                   probe: .live(delivery: delivery, identity: identity),
                                                   usesTailscale: usesTailscale)
        activity = container.activities()
    }

    /// The cloud button: check the connection again and retry what activation
    /// retries (relay registrations and grants, queued revocations and unpairs).
    func retryConnection() async {
        async let sync: Void = relaySync()
        await refreshConnection()
        await sync
    }

    private func recordDelivery(_ outcome: DeliveryOutcome, to desktopID: String) {
        container.recordDelivery(desktopID: desktopID, viaRelay: outcome.viaRelay, at: Date())
        activity = container.activities()
    }

    func summary(for p: PendingRequest) -> RequestSummary {
        RequestDescriber.describe(p, keys: keys.map(KeyIndexEntry.init), desktop: desktops.first { $0.id == p.desktopID }, hosts: hosts)
    }

    // MARK: settings

    /// Shows or hides one time in the approval sheet. The last one stays; hiding
    /// the default makes "Once" the default.
    func setTimedChoice(_ seconds: Int64, shown: Bool) {
        timedChoices = TimedApproval.choices(timedChoices, seconds, shown: shown)
        if timedDefaultSeconds != 0, !timedChoices.contains(Int64(timedDefaultSeconds)) { timedDefaultSeconds = 0 }
    }

    // MARK: names for servers

    /// Each returns what to tell the user if it didn't work.
    func nameHost(fingerprint: String, _ name: String) -> String? { changeHosts { try $0.nameHost(fingerprint: fingerprint, name) } }
    func renameHost(_ h: NamedHost, to name: String) -> String? { changeHosts { try $0.renameHost(id: h.id, to: name) } }
    func removeHostKey(_ fingerprint: String) { _ = changeHosts { try $0.removeHostKey(fingerprint: fingerprint) } }
    func removeHost(_ h: NamedHost) { _ = changeHosts { try $0.removeHost(id: h.id) } }

    private func changeHosts(_ change: (AppGroupContainer) throws -> Void) -> String? {
        defer { refresh() }
        do {
            try change(container)
            return nil
        } catch {
            return (error as? HostNameError)?.message ?? String(localized: "The name couldn't be saved.")
        }
    }

    /// This phone's fingerprint (§5), as `silo-agent pair` shows it.
    var phoneFingerprint: String { identity.map { PairingCodes.fingerprint(signingPublicKey: $0.signingPublicKey) } ?? "" }

    // MARK: keys

    func createKey(name: String, policy: KeyPolicy = .default, algorithm: SSHKeyAlgorithm = .ecdsaP256) throws {
        _ = try keyStore.create(name: name, policy: policy, algorithm: algorithm)
        keysChanged()
    }

    // MARK: software keys (§8.2)

    func createSoftwareKey(name: String, policy: KeyPolicy, algorithm: SSHKeyAlgorithm) throws {
        _ = try keyStore.createSoftware(name: name, policy: policy, algorithm: algorithm)
        keysChanged()
    }

    func importKey(_ imported: ImportedKey, name: String, policy: KeyPolicy) throws {
        _ = try keyStore.importSoftware(name: name, policy: policy, key: imported)
        keysChanged()
    }

    /// Always authenticates first (Face ID / passcode, also for "Tap to approve"
    /// keys), then decrypts and writes an OpenSSH private key file.
    func exportKey(_ key: SSHKey, passphrase: String?) async throws -> String {
        let laPolicy = key.policy.laPolicy ?? .deviceOwnerAuthentication
        let context = try await authCache.evaluatedContext(reason: String(localized: "Export the key \(key.name)"), policy: laPolicy)
        do {
            return try keyStore.exportOpenSSH(keyID: key.id, passphrase: passphrase, context: context)
        } catch KeyStoreError.invalidated {
            refresh()
            throw KeyStoreError.invalidated
        }
    }

    func deleteKey(_ key: SSHKey) {
        container.revokeTimedGrants { $0.keyID == key.id }
        do { try keyStore.delete(id: key.id) } catch { banner = String(localized: "Could not delete the key.") }
        keysChanged()
    }

    private func keysChanged() {
        refresh()
        Task { await syncAll() }
    }

    /// On activation: strict keys whose biometric enrolment changed are marked
    /// invalidated (never deleted). The key index (NSE) is updated too.
    func checkKeyInvalidation() {
        guard let newly = try? keyStore.checkInvalidation(), !newly.isEmpty else { return }
        refresh()
        notice = RequestSummary.invalidatedKeyMessage + "\n" + newly.map(\.name).joined(separator: ", ")
    }

    // MARK: notifications and relays

    /// New APNs token: re-register at every relay in use (§6.5), then hand fresh
    /// grants to desktops that had none.
    func updateAPNsToken(_ token: Data) {
        let hex = PhoneInfo.hex(token)
        guard hex != apnsToken else { return }
        apnsToken = hex
        defaults.set(hex, forKey: "apnsToken")
        Task { await relaySync(forceRegister: true) }
    }

    /// On activation and token change: due registrations (token change, 30-day
    /// refresh, token reclaim on 409), retries of failed registrations / grants,
    /// queued revocations. Runs one at a time (a reclaim waits for a push).
    func relaySync(forceRegister: Bool = false) async {
        guard !relaySyncRunning else { relaySyncAgain = true; return }
        relaySyncRunning = true
        defer { relaySyncRunning = false }
        repeat {
            relaySyncAgain = false
            await relaySyncOnce(forceRegister: forceRegister)
        } while relaySyncAgain
    }

    private func relaySyncOnce(forceRegister: Bool) async {
        guard let manager = relayManager else { return }
        // §6.8: a relay_update kept for a pairing that has been confirmed since (the
        // extension kept it just after the app confirmed): apply it, then the normal flow.
        if !container.applyHeldRelayUpdates().isEmpty { refresh() }
        await deliverPendingUnpairs()
        await manager.flushRevocations()
        let result = await manager.sync(desktops: container.desktops.load(), token: token, forceRegister: forceRegister)
        for (id, w) in result.warnings { relayWarnings[id] = w.message }
        if !result.updated.isEmpty { save(result.updated) }
        for d in result.updated {
            relayWarnings[d.id] = nil
            if await sendUpdate(to: d) { clearRelayChangePending(d.id) }
        }
        // §4.6 step 2: a desktop that moved also gets a phone_update when no new grant
        // was issued (no relay any more, or none possible yet), so it learns the move
        // is done. Retried on later activations until delivered.
        let granted = Set(result.updated.map(\.id))
        for d in container.desktops.load() where d.isConfirmed && d.isRelayChangePending && !granted.contains(d.id) {
            if await sendUpdate(to: d) { clearRelayChangePending(d.id) }
        }
        // §4.1.1: desktops learn this app's features, and are told again every few
        // days (an agent upgraded since may have ignored them); retried on later
        // activations until delivered.
        let told = Date()
        for d in container.desktops.load() where d.needsFeatureAnnouncement(now: told) {
            _ = await sendUpdate(to: d)
        }
        // §4.6 step 3 / §6.5: unregister from relays no desktop uses any more.
        if !(await manager.cleanupUnused(desktops: container.desktops.load())).isEmpty { refresh() }
    }

    private func clearRelayChangePending(_ id: String) {
        guard var d = container.desktops.load().first(where: { $0.id == id }), d.isRelayChangePending else { return }
        d.relayChangePending = nil
        try? container.replaceDesktop(d)
        refresh()
    }

    /// The primary relay's cached `/v1/info`.
    func relayInfo(for d: DesktopRecord) -> RelayInfo? {
        d.relay.flatMap { relayInfo(relay: $0) }
    }

    /// One relay's cached `/v1/info` (primary or backup, §6.8).
    func relayInfo(relay: String) -> RelayInfo? {
        relayManager?.record(for: relay)?.info
    }

    /// From the app delegate: a background push with `silo_claim.nonce`.
    func receivedClaimNonce(_ nonce: String) { claimInbox.deliver(nonce) }

    /// Non-blocking reclaim progress. Giving up (no push, e.g. preview builds) is quiet.
    private func claimProgress(_ e: ClaimProgress) {
        switch e {
        case .started: banner = String(localized: "Reclaiming notifications from a previous Silo install…")
        case .succeeded: banner = String(localized: "Notifications restored.")
        case .failed(_, let w): banner = w.message
        case .gaveUp: break
        }
    }

    func canNotify(_ info: RelayInfo) -> Bool { info.canNotify(topic: Bundle.main.bundleIdentifier ?? "") }

    /// Refreshes `/v1/info` of every relay of the desktop (§6.8).
    func refreshRelayInfo(for d: DesktopRecord) async {
        guard let manager = relayManager, !d.relayURLs.isEmpty else { return }
        // One at a time: the manager's state file is read-modify-write.
        for url in d.relayURLs { _ = await manager.refreshInfo(relay: url) }
        refresh()
    }

    private func save(_ updated: [DesktopRecord]) {
        for u in updated { try? container.replaceDesktop(u) } // keeps a name the user set meanwhile
        refresh()
    }

    /// Sets the user's own name for a desktop (empty = back to its own). Returns the name now shown.
    func renameDesktop(_ d: DesktopRecord, to name: String) -> String {
        do { try container.renameDesktop(id: d.id, to: name) } catch { banner = message(for: error) }
        refresh()
        return desktops.first { $0.id == d.id }?.displayName ?? d.displayName
    }

    /// App-side fallback when the NSE did not store the request (or for a
    /// foreground notification): look it up, else verify + decrypt it here.
    func ingest(requestID: String?, envelope: Envelope?, notice: FetchNotice? = nil) async -> PendingRequest? {
        // Never surface a stored request whose desktop has been unpaired or isn't confirmed.
        if let requestID, let p = container.trustedPendingRequest(id: requestID) {
            refresh(); return p
        }
        if let notice { return await fetch(notice) }
        guard let envelope, let identity else { return nil }
        do {
            switch try IncomingRequestProcessor(identity: identity, container: container).handle(envelope: envelope) {
            case let .request(p):
                refresh()
                return p
            case let .pairing(d, status):
                refresh()
                banner = status == .paired ? String(localized: "Paired with \(d.displayName).") : PairingOutcome.declined.message
                // §6.8: a relay_update that overtook the pair_ack was applied on confirmation.
                if status == .paired, d.isRelayChangePending { Task { await relaySync() } }
                return nil
            case let .revoked(d):
                desktopUnpairedUs(d)
                return nil
            case let .relayChanged(d, _):
                desktopChangedRelay(d)
                return nil
            case .relayUpdateHeld:
                refresh() // applied when the pairing is confirmed (§6.8)
                return nil
            }
        } catch {
            log.notice("push not accepted: \(String(describing: error), privacy: .public)")
            refresh()
            return pending.first { $0.id == envelope.id }
        }
    }

    /// §6.3: fetch a large request named by a `silo_fetch` notice (the NSE could
    /// not, or the app got the push first). Same verification as inline envelopes.
    /// The relay comes from the desktop record, never from the notice.
    func fetch(_ notice: FetchNotice) async -> PendingRequest? {
        guard let identity else { return nil }
        let processor = IncomingRequestProcessor(identity: identity, container: container)
        let client = delivery
        do {
            let p = try await processor.process(notice: notice) { n, t in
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
    /// `timed`: also approve matching requests for this many seconds (§4.4.1).
    func approve(_ p: PendingRequest, timed: Int64? = nil) async {
        guard let responder else { return }
        guard !p.isExpired(now: now) else { finish(p); banner = String(localized: "Request expired."); return }
        do {
            let key = try responder.key(for: p)
            var context: LAContext?
            // user_presence: Face ID or passcode; biometry: Face ID only. Not for invalidated keys.
            if let key, !key.invalidated, let laPolicy = key.policy.laPolicy {
                let s = summary(for: p)
                if let timed {
                    // Never from the "Reuse Face ID" cache: starting one always asks.
                    let ctx = LAContext()
                    let time = Strings.timedDuration(timed)
                    try await ctx.evaluatePolicy(laPolicy, localizedReason: String(localized: "Approve \(s.title) for \(s.desktopName) for \(time)"))
                    context = ctx
                } else {
                    context = try await authCache.evaluatedContext(
                        reason: String(localized: "Approve \(s.title) for \(s.desktopName)"), policy: laPolicy)
                }
            }
            guard !p.isExpired(now: now) else { finish(p); banner = String(localized: "Request expired."); return }
            let result = try responder.approval(for: p, context: context, now: now)
            try await send(result.envelope, for: p)
            if result.keyInvalidated {
                // The desktop got {"status":"error","error":"key invalidated by a Face ID change on the phone"}.
                refresh()
                notice = RequestSummary.invalidatedMessage(storage: key?.storage ?? .secureEnclave)
            } else if let timed, let key {
                let g = try? container.startTimedApproval(for: p, key: key, seconds: timed)
                refresh()
                banner = g == nil ? String(localized: "Signed once. The timed approval couldn't be started.")
                    : String(localized: "Signed. Matching requests are approved for now.")
            } else {
                banner = String(localized: "Signed.")
            }
        } catch let e as LAError where e.code == .userCancel || e.code == .appCancel || e.code == .systemCancel {
            // Leave the request pending; the user can still approve or deny.
        } catch {
            log.error("approve failed: \(String(describing: type(of: error)), privacy: .public)")
            banner = message(for: error)
        }
    }

    func revokeTimedApproval(id: String) {
        container.revokeTimedGrants { $0.id == id }
        refresh()
    }

    func revokeAllTimedApprovals() {
        container.revokeAllTimedGrants()
        refresh()
    }

    func clearAutoSignatures() {
        container.clearAutoSignatures()
        refresh()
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
        let target = try responder.target(for: p)
        recordDelivery(try await delivery.deliver(env, to: target), to: p.desktopID)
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

    @ObservationIgnored let localAuthentication: any LocalAuthenticationProviding = SystemLocalAuthentication()

    /// nil = Face ID / Touch ID locked out (pairing not possible right now).
    func pairingAuthMode() -> PairingAuthorization.Mode? { PairingAuthorization.mode(localAuthentication) }

    /// §5 step 2: biometric authentication (passcode only without enrolled biometrics).
    func authorizePairing(desktopName: String) async throws {
        try await PairingAuthorization.authorize(localAuthentication, reason: String(localized: "Pair with \(desktopName)"))
    }

    func pairingSAS(_ invite: PairingInvite) -> String? {
        identity.map { PairingCodes.sas(desktopID: invite.id, phoneID: $0.deviceID, secret: invite.secret.data) }
    }

    struct PairResult {
        var outcome: PairingOutcome
        var relayWarning: RelayWarning?
    }

    /// §5 steps 2 and 6 (call after `authorizePairing`): relay registration +
    /// grant, store the desktop **unconfirmed**, send `pair_confirm` (the direct
    /// call is long-polled, up to 125 s), then apply 200 / 403 / 408. Via the
    /// relay (202) the answer comes later as a `pair_ack` push.
    func pair(_ invite: PairingInvite) async -> PairResult {
        guard let identity, let manager = relayManager else { return PairResult(outcome: .failed) }
        busy = true
        defer { busy = false }
        let relay = await manager.prepare(relay: invite.relayURL, desktopID: invite.id, token: token)
        var record = DesktopRecord(invite: invite, pairedAt: Date())
        record.grant = relay.grant
        do {
            let env = try Pairing.confirmEnvelope(invite: invite, identity: identity, phone: phoneInfo.record(for: identity),
                                                  keys: keys.map(\.record), grant: relay.grant, now: now)
            // Stored before sending so a fast pair_ack finds its desktop.
            try container.saveDesktop(record)
            refresh()
            let result: Result<DeliveryOutcome, DeliveryError>
            do {
                // Health-probed endpoints get the 125 s long poll; dead ones fall through to the relay quickly.
                result = .success(try await delivery.deliverPairConfirm(env, to: Pairing.target(invite: invite)))
            } catch {
                result = .failure(error)
            }
            let outcome = PairingConfirmation.outcome(result)
            // A pair_ack may already have settled it while the request was open.
            if container.desktops.load().first(where: { $0.id == invite.id })?.isConfirmed != true {
                PairingConfirmation.apply(outcome, desktopID: invite.id, container: container)
            }
            relayWarnings[invite.id] = relay.warning?.message
            refresh()
            // §6.8: a relay_update that arrived before the confirmation was applied with it;
            // the relay-change flow (registration at every relay, grant, phone_update) follows.
            let moved = container.desktops.load().first { $0.id == invite.id }.map { $0.isConfirmed && $0.isRelayChangePending } ?? false
            if moved || (outcome == .confirmed || outcome == .awaitingAck) && relay.warning == .registrationFailed(.tokenInUse) {
                Task { await relaySync() } // also reclaims a token held by an old install
            }
            return PairResult(outcome: outcome, relayWarning: relay.warning)
        } catch {
            container.removeDesktop(id: invite.id)
            refresh()
            return PairResult(outcome: .failed, relayWarning: relay.warning)
        }
    }

    /// §4.5 phone-initiated unpair: forget the desktop and its requests now, keep a
    /// tombstone to deliver `pair_revoke` (retried for 7 days), and revoke its grant
    /// at every relay it uses (§6.5, §6.8; queued if offline).
    /// Then unregisters from relays no desktop uses any more (§6.5).
    func unpair(_ d: DesktopRecord) {
        unpairLocally(d)
        guard let manager = relayManager else { return }
        Task {
            await manager.unpaired(d)
            await deliverPendingUnpairs()
            await cleanupRelays()
        }
    }

    private func unpairLocally(_ d: DesktopRecord) {
        container.unpair(desktopID: d.id)
        relayWarnings[d.id] = nil
        refresh()
    }

    /// §6.5: `DELETE /v1/phones` at relays no paired desktop uses (10-minute grace).
    private func cleanupRelays() async {
        guard let manager = relayManager else { return }
        _ = await manager.cleanupUnused(desktops: container.desktops.load())
        refresh()
    }

    /// Relays for Settings: every relay a desktop uses or this phone is registered at.
    var knownRelays: [KnownRelay] {
        _ = desktops // observation: recompute when desktops change
        return relayManager?.knownRelays(desktops: container.desktops.load()) ?? []
    }

    /// §6.5 "users can also forget a relay by hand": desktops still using it are
    /// unpaired first (tombstone + `pair_revoke`, grant revoked), then the phone
    /// unregisters there and forgets it.
    func forgetRelay(_ relay: KnownRelay) async {
        guard let manager = relayManager else { return }
        busy = true
        defer { busy = false }
        let users = container.desktops.load().filter { d in relay.usedBy.contains { $0.id == d.id } }
        for d in users {
            unpairLocally(d)
            await manager.unpaired(d)
        }
        await deliverPendingUnpairs()
        let done = await manager.forget(relay: relay.url)
        refresh()
        banner = done
            ? String(localized: "Silo forgot the relay \(relay.host).")
            : String(localized: "\(relay.host) couldn't be reached. Silo will unregister there later.")
    }

    /// Delivers outstanding `pair_revoke`s (on unpair, activation, and after other relay work).
    func deliverPendingUnpairs() async {
        guard let identity, !container.tombstones.isEmpty else { return }
        let client = delivery
        await TombstoneDelivery.run(identity: identity, container: container) { env, target throws(DeliveryError) in
            try await client.deliver(env, to: target)
        }
        refresh()
    }

    /// §4.5 desktop-initiated unpair (already removed by the processor, grant
    /// revocation queued): tell the user and flush the queue.
    func desktopUnpairedUs(_ d: DesktopRecord) {
        relayWarnings[d.id] = nil
        refresh()
        notice = UnpairText.unpairedByDesktop(d.displayName)
        Task { await relaySync() }
    }

    /// §4.6 / §6.8: the desktop moved to another relay or changed its backups
    /// (applied by the processor; revocations at relays that left the list are
    /// queued). Registration at every relay of the list, the grant, the
    /// `phone_update` and the cleanup of relays no desktop uses any more happen in
    /// `relaySync`.
    func desktopChangedRelay(_ d: DesktopRecord) {
        relayWarnings[d.id] = nil
        refresh()
        banner = RelayChangeText.banner(d.displayName, host: d.relayURL.map { $0.host ?? $0.absoluteString })
        Task { await relaySync() }
    }

    /// "Reset Silo": unregister at every relay, forget all desktops and pending
    /// requests, and create a new device identity. SSH keys are kept.
    /// `force`: go ahead even if a relay can't be reached (its registration then
    /// expires there on its own; this iPhone can no longer delete it).
    func resetSilo(force: Bool = false) async {
        busy = true
        defer { busy = false }
        let all = container.desktops.load()
        if let manager = relayManager {
            let failed = await manager.reset(desktops: all, force: force)
            if !failed.isEmpty && !force {
                resetUnreachableRelays = failed
                return
            }
        }
        resetUnreachableRelays = []
        // Tell each desktop once (§4.5), while the old identity can still sign; then forget.
        for d in all { container.unpair(desktopID: d.id) }
        await deliverPendingUnpairs()
        container.clearTombstones()
        container.revokeAllTimedGrants()
        container.clearAutoSignatures()
        try? container.desktops.save([])
        for p in pending { container.pending.delete(id: p.id) }
        for n in container.pendingNotices(now: now) { container.removePendingNotice(id: n.id) }
        relayWarnings = [:]
        try? TransportIdentityStore(storage: AppConfig.transportStorage).reset()
        loadIdentity()
        refresh()
        banner = String(localized: "Silo was reset. Pair your desktops again.")
    }

    /// `phone_update` to one desktop, always carrying its current grant (§4.4
    /// replaces the stored grant, so omitting it would drop the push path).
    private func sendUpdate(to d: DesktopRecord) async -> Bool {
        guard let identity else { return false }
        do {
            let env = try Pairing.updateEnvelope(desktop: d, identity: identity, phone: phoneInfo.record(for: identity),
                                                 keys: keys.map(\.record), now: now)
            recordDelivery(try await delivery.deliver(env, to: Pairing.target(desktop: d)), to: d.id)
            container.markFeaturesAnnounced(desktopID: d.id)
            return true
        } catch {
            return false
        }
    }

    /// `phone_update` to every paired desktop (§4.4).
    @discardableResult
    func syncAll() async -> [String: Bool] {
        var results: [String: Bool] = [:]
        for d in desktops where d.isConfirmed { results[d.id] = await sendUpdate(to: d) }
        return results
    }
}

extension NetworkKind {
    init(_ path: NWPath) {
        guard path.status == .satisfied else { self = .offline; return }
        if path.usesInterfaceType(.wifi) { self = .wifi }
        else if path.usesInterfaceType(.cellular) { self = .cellular }
        else if path.usesInterfaceType(.wiredEthernet) { self = .wired }
        else { self = .other }
    }
}
