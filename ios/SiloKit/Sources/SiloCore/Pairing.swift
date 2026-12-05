import Foundation
import SiloProtocol

/// Phone details sent in `pair_confirm` / `phone_update`.
public struct PhoneInfo: Hashable, Sendable {
    public var name: String
    /// Hex APNs device token ("" before registration completes).
    public var apnsToken: String
    /// "development" | "production".
    public var apnsEnv: String

    public init(name: String, apnsToken: String, apnsEnv: String) {
        self.name = name; self.apnsToken = apnsToken; self.apnsEnv = apnsEnv
    }

    public func record(for identity: any TransportIdentity) -> PhoneRecord {
        PhoneRecord(id: identity.deviceID, name: name, kem: B64(identity.kemPublicKey), sig: B64(identity.signingPublicKey),
                    apns: apnsToken, apnsEnv: apnsEnv)
    }

    public static func hex(_ token: Data) -> String { token.map { String(format: "%02x", $0) }.joined() }
}

/// §5 pairing and §4.4 updates, phone side.
public enum Pairing {
    public static func confirmEnvelope(invite: PairingInvite, identity: any TransportIdentity, phone: PhoneRecord,
                                       keys: [KeyRecord], now: Int64) throws -> Envelope {
        let body = PairConfirm(secret: invite.secret, phone: phone, keys: keys)
        return try EnvelopeCrypto.seal(JSONEncoder.silo.encode(body), kind: .pairConfirm, id: DeviceID.random(),
                                       from: identity, to: invite.peer(), now: now)
    }

    public static func updateEnvelope(desktop: DesktopRecord, identity: any TransportIdentity, phone: PhoneRecord,
                                      keys: [KeyRecord], now: Int64) throws -> Envelope {
        let body = PhoneUpdate(phone: phone, keys: keys)
        return try EnvelopeCrypto.seal(JSONEncoder.silo.encode(body), kind: .phoneUpdate, id: DeviceID.random(),
                                       from: identity, to: desktop.peer(), now: now)
    }

    public static func target(invite: PairingInvite, relayOverride: URL?) -> DeliveryTarget {
        DeliveryTarget(endpoints: invite.endpointURLs, relay: relayOverride ?? invite.relayURL, desktopID: invite.id)
    }

    public static func target(desktop: DesktopRecord, relayOverride: URL?) -> DeliveryTarget {
        DeliveryTarget(endpoints: desktop.endpoints.compactMap(URL.init(string:)),
                       relay: relayOverride ?? desktop.relay.flatMap(URL.init(string:)), desktopID: desktop.id)
    }
}
