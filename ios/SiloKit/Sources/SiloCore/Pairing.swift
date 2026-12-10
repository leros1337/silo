import Foundation
import SiloProtocol

/// Phone details sent in `pair_confirm` / `phone_update`.
public struct PhoneInfo: Hashable, Sendable {
    public var name: String

    public init(name: String) { self.name = name }

    public func record(for identity: any TransportIdentity) -> PhoneRecord {
        PhoneRecord(id: identity.deviceID, name: name, kem: B64(identity.kemPublicKey), sig: B64(identity.signingPublicKey))
    }

    public static func hex(_ token: Data) -> String { token.map { String(format: "%02x", $0) }.joined() }
}

/// §5 pairing and §4.4 updates, phone side.
public enum Pairing {
    public static func confirmEnvelope(invite: PairingInvite, identity: any TransportIdentity, phone: PhoneRecord,
                                       keys: [KeyRecord], grant: Grant?, now: Int64) throws -> Envelope {
        let body = PairConfirm(secret: invite.secret, phone: phone, keys: keys, grant: grant)
        return try EnvelopeCrypto.seal(JSONEncoder.silo.encode(body), kind: .pairConfirm, id: DeviceID.random(),
                                       from: identity, to: invite.peer(), now: now)
    }

    /// §4.4: always carries the desktop's current grant (absent = no push path).
    public static func updateEnvelope(desktop: DesktopRecord, identity: any TransportIdentity, phone: PhoneRecord,
                                      keys: [KeyRecord], now: Int64) throws -> Envelope {
        let body = PhoneUpdate(phone: phone, keys: keys, grant: desktop.grant)
        return try EnvelopeCrypto.seal(JSONEncoder.silo.encode(body), kind: .phoneUpdate, id: DeviceID.random(),
                                       from: identity, to: desktop.peer(), now: now)
    }

    public static func target(invite: PairingInvite) -> DeliveryTarget {
        DeliveryTarget(endpoints: invite.endpointURLs, relay: invite.relayURL, desktopID: invite.id)
    }

    /// Stored endpoints, then every relay in order (§6.8).
    public static func target(desktop: DesktopRecord) -> DeliveryTarget {
        DeliveryTarget(endpoints: desktop.endpoints.compactMap(URL.init(string:)),
                       relays: desktop.relayURLs, desktopID: desktop.id)
    }
}
