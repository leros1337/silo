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

    /// Signs `data` and seals `{"status":"approved","signature":…}`. If the key
    /// is not on this phone, seals an `error` response instead. Throws if the
    /// signature itself fails (e.g. authentication cancelled) — nothing is sent then.
    public func approvedEnvelope(for p: PendingRequest, context: LAContext?, now: Int64) throws -> Envelope {
        let response: SignResponse
        if let key = try key(for: p) {
            response = .approved(signature: try keyStore.signatureBlob(p.request.data.data, key: key, context: context))
        } else {
            response = .error(String(localized: "key not on this phone"))
        }
        return try seal(response, for: p, now: now)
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
    public func target(for p: PendingRequest, relayOverride: URL?) throws -> DeliveryTarget {
        let d = try desktop(for: p)
        let endpoints = (p.request.reply?.endpoints ?? d.endpoints)
            .filter { PairingInvite.isDesktopEndpoint($0) }
            .compactMap(URL.init(string:))
        let useRelay = p.request.reply?.relay ?? true
        let relay = useRelay ? (relayOverride ?? d.relay.flatMap(URL.init(string:))) : nil
        return DeliveryTarget(endpoints: endpoints, relay: relay, desktopID: d.id)
    }
}
