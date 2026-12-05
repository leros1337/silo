import Foundation
import LocalAuthentication
import SiloKeys
import SiloProtocol
import SiloSSH

public enum ResponderError: Error, Equatable, Sendable {
    case unknownDesktop
}

/// Builds `sign_response` envelopes (§4.2) and their delivery target.
/// Signing is synchronous (call with an already evaluated LAContext);
/// delivery is done separately by `DeliveryClient`.
public struct RequestResponder: Sendable {
    let identity: any TransportIdentity
    let keyStore: any SSHKeyStore
    let container: AppGroupContainer

    public init(identity: any TransportIdentity, keyStore: any SSHKeyStore, container: AppGroupContainer) {
        self.identity = identity
        self.keyStore = keyStore
        self.container = container
    }

    public func desktop(for p: PendingRequest) throws -> DesktopRecord {
        guard let d = container.desktops.load().first(where: { $0.id == p.desktopID }) else { throw ResponderError.unknownDesktop }
        return d
    }

    /// The SSH key on this phone for the request, if any.
    public func key(for p: PendingRequest) throws -> SSHKey? {
        try keyStore.list().first { $0.blob == p.request.key.data }
    }

    /// Error text sent to the desktop for an invalidated strict key (§4.4).
    public static let invalidatedKeyError = "key invalidated by a Face ID change on the phone"

    /// Signs `data` and seals `{"status":"approved","signature":…}`. If the key
    /// is not on this phone, seals an `error` response instead; an invalidated
    /// strict key (already marked, or refused by the Secure Enclave now) gets
    /// `{"status":"error","error":"key invalidated by a Face ID change on the phone"}`.
    /// Throws if the signature fails otherwise (e.g. authentication cancelled):
    /// nothing is sent then.
    public func approval(for p: PendingRequest, context: LAContext?, now: Int64) throws -> (envelope: Envelope, keyInvalidated: Bool) {
        guard let key = try key(for: p) else {
            return (try seal(.error(String(localized: "key not on this phone")), for: p, now: now), false)
        }
        if key.invalidated { return (try seal(.error(Self.invalidatedKeyError), for: p, now: now), true) }
        do {
            let blob = try keyStore.signatureBlob(p.request.data.data, key: key, context: context)
            return (try seal(.approved(signature: blob), for: p, now: now), false)
        } catch KeyStoreError.invalidated {
            return (try seal(.error(Self.invalidatedKeyError), for: p, now: now), true)
        }
    }

    public func approvedEnvelope(for p: PendingRequest, context: LAContext?, now: Int64) throws -> Envelope {
        try approval(for: p, context: context, now: now).envelope
    }

    public func deniedEnvelope(for p: PendingRequest, now: Int64) throws -> Envelope {
        try seal(.denied, for: p, now: now)
    }

    public func errorEnvelope(_ message: String, for p: PendingRequest, now: Int64) throws -> Envelope {
        try seal(.error(message), for: p, now: now)
    }

    func seal(_ r: SignResponse, for p: PendingRequest, now: Int64) throws -> Envelope {
        let peer = try desktop(for: p).peer()
        return try EnvelopeCrypto.seal(JSONEncoder.silo.encode(r), kind: .signResponse, id: p.id, from: identity, to: peer, now: now)
    }

    /// §6.2: `reply.endpoints` in order, then the relay if `reply.relay`.
    /// Without a reply block, the endpoints and relay stored at pairing are used.
    /// A user relay override replaces the desktop's relay URL.
    public func target(for p: PendingRequest) throws -> DeliveryTarget {
        let d = try desktop(for: p)
        let endpoints = (p.request.reply?.endpoints ?? d.endpoints)
            .filter { PairingInvite.isDesktopEndpoint($0) }
            .compactMap(URL.init(string:))
        let useRelay = p.request.reply?.relay ?? true
        let relay = useRelay ? d.relayURL : nil
        return DeliveryTarget(endpoints: endpoints, relay: relay, desktopID: d.id)
    }
}
