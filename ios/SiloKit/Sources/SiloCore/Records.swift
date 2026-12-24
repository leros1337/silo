import Foundation
import SiloKeys
import SiloProtocol

/// A paired desktop. Public data only (stored in the app-group container so
/// the NSE can verify senders).
public struct DesktopRecord: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    /// The computer's own name, from the pairing QR. Compared with `ctx.desktop` (§4.1).
    public var name: String
    /// The user's name for it, on this phone only; never sent anywhere.
    /// Set with `AppGroupContainer.renameDesktop`.
    public internal(set) var customName: String?
    public var os: String?
    public var kem: Data
    public var sig: Data
    public var endpoints: [String]
    /// The primary relay: from the pairing QR (§5) or a `relay_update` (§4.6). The
    /// relay is the desktop's choice (§6.4): the phone never overrides it, and never
    /// takes one from a push notice (§6.3).
    /// Records written by older builds may carry a `relayOverride` key; it is ignored.
    public var relay: String?
    /// §6.8 backup relays after the primary, in order (at most two); from an
    /// authenticated `relay_update` only. Absent in records from older builds and
    /// when there are none, so older builds still read `relay` as the primary.
    public var backupRelays: [String]?
    public var pairedAt: Date
    /// The push grant last handed to this desktop (§6.5); nil = it cannot wake the phone.
    public var grant: Grant?
    /// §5: false until the computer confirms the SAS (200 / `pair_ack`). Absent in
    /// records from before the SAS step → confirmed.
    public var confirmed: Bool?
    /// Envelope `ts` of the last applied `relay_update` (§4.6); later ones must be
    /// newer. Absent in older records (= none applied).
    public var relayUpdatedAt: Int64?
    /// Set when a `relay_update` was applied; cleared once a `phone_update` reached
    /// the desktop (§4.6 step 2), so a failed delivery is retried on the next activation.
    public var relayChangePending: Bool?
    /// Optional features (`PhoneFeature`) this desktop has been told about, in a
    /// `pair_confirm` or a delivered `phone_update`. Absent in records from older
    /// builds: those desktops get one `phone_update` (§4.1.1 compatibility).
    public var announcedFeatures: [String]?
    /// When `announcedFeatures` last reached the desktop. Absent in older records.
    public var featuresAnnouncedAt: Date?

    /// How often a desktop is told the features again (§4.1.1): one that was told
    /// while running an agent that ignored them learns them after its upgrade.
    public static let featureReannounceInterval: TimeInterval = 3 * 86_400

    /// What the app and notifications call this computer.
    public var displayName: String { customName ?? name }
    public var isConfirmed: Bool { confirmed ?? true }
    /// A confirmed desktop that doesn't know this app's current features yet, or
    /// was last told them `featureReannounceInterval` or longer ago.
    public func needsFeatureAnnouncement(now: Date) -> Bool {
        guard isConfirmed else { return false }
        guard (announcedFeatures ?? []) == PhoneFeature.supported, let at = featuresAnnouncedAt else { return true }
        return now.timeIntervalSince(at) >= Self.featureReannounceInterval
    }
    public var isRelayChangePending: Bool { relayChangePending ?? false }
    /// §5 fingerprint of the desktop's signing key, e.g. `6020-0D67-F930-6555`.
    public var fingerprint: String { PairingCodes.fingerprint(signingPublicKey: sig) }
    /// "New" badge: paired within the last 7 days (§4.1).
    public func isNew(now: Date = Date()) -> Bool { now.timeIntervalSince(pairedAt) < 7 * 86_400 }

    /// The primary relay URL.
    public var relayURL: URL? { relay.flatMap(URL.init(string:)) }
    /// Every relay of this desktop, primary first (§6.8); empty = none.
    public var relays: [String] { relay.map { [$0] + (backupRelays ?? []) } ?? [] }
    public var relayURLs: [URL] { relays.compactMap(URL.init(string:)) }

    /// Stores a relay list (primary first; empty = no relay).
    public mutating func setRelays(_ list: [String]) {
        relay = list.first
        backupRelays = list.count > 1 ? Array(list.dropFirst()) : nil
    }

    public init(id: String, name: String, os: String?, kem: Data, sig: Data, endpoints: [String], relay: String?, pairedAt: Date) {
        self.id = id; self.name = name; self.os = os; self.kem = kem; self.sig = sig
        self.endpoints = endpoints; self.relay = relay; self.pairedAt = pairedAt
    }

    /// A new pairing: unconfirmed until the computer confirms the SAS.
    public init(invite: PairingInvite, pairedAt: Date) {
        self.init(id: invite.id, name: invite.name, os: invite.os, kem: invite.kem.data, sig: invite.sig.data,
                  endpoints: invite.endpoints, relay: invite.relay, pairedAt: pairedAt)
        confirmed = false
        announcedFeatures = PhoneFeature.supported // carried by the pair_confirm
        featuresAnnouncedAt = pairedAt
    }

    public func peer() throws -> Peer {
        let p = try Peer(kem: kem, sig: sig)
        guard p.id == id else { throw EnvelopeError.malformed }
        return p
    }
}

/// Non-secret mirror of the SSH key list for the NSE (which cannot and need not
/// touch key material): name, policy and public blob.
public struct KeyIndexEntry: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var policy: KeyPolicy
    public var blob: Data
    /// Strict key invalidated by a biometric enrolment change (absent in older files).
    public var invalidated: Bool?
    /// Absent in older files → Secure Enclave.
    public var storage: KeyStorageKind?

    public var isInvalidated: Bool { invalidated ?? false }
    public var keyStorage: KeyStorageKind { storage ?? .secureEnclave }

    public init(id: String, name: String, policy: KeyPolicy, blob: Data, invalidated: Bool = false,
                storage: KeyStorageKind = .secureEnclave) {
        self.id = id; self.name = name; self.policy = policy; self.blob = blob
        self.invalidated = invalidated ? true : nil
        self.storage = storage == .software ? .software : nil
    }

    public init(_ key: SSHKey) {
        self.init(id: key.id, name: key.name, policy: key.policy, blob: key.blob, invalidated: key.invalidated, storage: key.storage)
    }
}

/// Clipboard settings for an exported private key: this device only, gone after 60 s.
public enum SensitiveClipboard {
    public static let lifetime: TimeInterval = 60
    public struct Policy: Equatable, Sendable {
        public var localOnly: Bool
        public var expiration: Date
    }
    public static func policy(now: Date = Date()) -> Policy { Policy(localOnly: true, expiration: now.addingTimeInterval(lifetime)) }
}

public enum KeyAdvice {
    /// Backup nudge: a single Secure Enclave key can't be exported or recovered.
    public static func showBackupTip(keyCount: Int, dismissed: Bool) -> Bool { keyCount == 1 && !dismissed }
}

/// A decrypted, verified sign request waiting for the user.
public struct PendingRequest: Codable, Hashable, Sendable, Identifiable {
    /// Envelope id (= request id, echoed in the response).
    public var id: String
    public var desktopID: String
    public var desktopName: String
    public var receivedAt: Int64
    public var request: SignRequest

    public init(id: String, desktopID: String, desktopName: String, receivedAt: Int64, request: SignRequest) {
        self.id = id; self.desktopID = desktopID; self.desktopName = desktopName; self.receivedAt = receivedAt; self.request = request
    }

    public func isExpired(now: Int64) -> Bool { now > request.expires }
}
