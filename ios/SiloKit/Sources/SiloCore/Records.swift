import Foundation
import SiloKeys
import SiloProtocol

/// A paired desktop. Public data only (stored in the app-group container so
/// the NSE can verify senders).
public struct DesktopRecord: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var os: String?
    public var kem: Data
    public var sig: Data
    public var endpoints: [String]
    public var relay: String?
    public var pairedAt: Date

    public init(id: String, name: String, os: String?, kem: Data, sig: Data, endpoints: [String], relay: String?, pairedAt: Date) {
        self.id = id; self.name = name; self.os = os; self.kem = kem; self.sig = sig
        self.endpoints = endpoints; self.relay = relay; self.pairedAt = pairedAt
    }

    public init(invite: PairingInvite, pairedAt: Date) {
        self.init(id: invite.id, name: invite.name, os: invite.os, kem: invite.kem.data, sig: invite.sig.data,
                  endpoints: invite.endpoints, relay: invite.relay, pairedAt: pairedAt)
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

    public init(id: String, name: String, policy: KeyPolicy, blob: Data) {
        self.id = id; self.name = name; self.policy = policy; self.blob = blob
    }

    public init(_ key: SSHKey) { self.init(id: key.id, name: key.name, policy: key.policy, blob: key.blob) }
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
