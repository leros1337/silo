import Foundation

// Plaintext payloads (PROTOCOL.md §4). Optional fields decode leniently: the
// desktop may omit any advisory context.

/// §4.1 desktop → phone.
public struct SignRequest: Codable, Hashable, Sendable {
    public var key: B64
    public var data: B64
    public var flags: UInt32
    public var expires: Int64
    public var ctx: Context?
    public var reply: Reply?

    public init(key: Data, data: Data, flags: UInt32 = 0, expires: Int64, ctx: Context? = nil, reply: Reply? = nil) {
        self.key = B64(key); self.data = B64(data); self.flags = flags; self.expires = expires; self.ctx = ctx; self.reply = reply
    }

    /// Advisory, desktop-supplied context.
    public struct Context: Codable, Hashable, Sendable {
        public var desktop: String?
        public var process: Process?
        public var sessionBind: SessionBind?
        /// §4.1.1: the command this login runs. Shown only when it agrees with `data`.
        public var action: Action?
        /// An `action` was present but could not be read: the request is still
        /// shown (as a plain login, with a warning), never dropped.
        public var actionUnreadable: Bool = false
        /// §4.1.2: the agent is sure this comes from a process on the desktop
        /// itself, not through a forwarded agent. Absent (older agents) = unknown.
        public var local: Bool?
        enum CodingKeys: String, CodingKey { case desktop, process, sessionBind = "session_bind", action, local }
        public init(desktop: String? = nil, process: Process? = nil, sessionBind: SessionBind? = nil, action: Action? = nil,
                    local: Bool? = nil) {
            self.desktop = desktop; self.process = process; self.sessionBind = sessionBind; self.action = action; self.local = local
        }

        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            desktop = try c.decodeIfPresent(String.self, forKey: .desktop)
            process = try c.decodeIfPresent(Process.self, forKey: .process)
            sessionBind = try c.decodeIfPresent(SessionBind.self, forKey: .sessionBind)
            local = try? c.decodeIfPresent(Bool.self, forKey: .local)
            if c.contains(.action) {
                action = try? c.decodeIfPresent(Action.self, forKey: .action)
                actionUnreadable = action == nil && (try? c.decodeNil(forKey: .action)) != true
            }
        }

        public func encode(to encoder: any Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encodeIfPresent(desktop, forKey: .desktop)
            try c.encodeIfPresent(process, forKey: .process)
            try c.encodeIfPresent(sessionBind, forKey: .sessionBind)
            try c.encodeIfPresent(action, forKey: .action)
            try c.encodeIfPresent(local, forKey: .local)
        }
    }

    /// §4.1.1 `ctx.action`: a named command, defined on the desktop, that this login runs.
    public struct Action: Codable, Hashable, Sendable {
        public var name: String
        /// `ssh` (run `argv` on the server) or `git` (run git locally in `dir`).
        public var via: String
        public var host: String
        public var user: String
        /// SHA-256 fingerprint of the server host key the desktop pinned.
        public var hostKey: String
        public var argv: [String]
        public var dir: String?
        /// The local process that asked the agent to run the action.
        public var caller: Process?
        enum CodingKeys: String, CodingKey { case name, via, host, user, hostKey = "host_key", argv, dir, caller }
        public init(name: String, via: String, host: String, user: String, hostKey: String, argv: [String],
                    dir: String? = nil, caller: Process? = nil) {
            self.name = name; self.via = via; self.host = host; self.user = user; self.hostKey = hostKey
            self.argv = argv; self.dir = dir; self.caller = caller
        }
    }

    public struct Process: Codable, Hashable, Sendable {
        public var pid: Int?
        public var name: String?
        public var path: String?
        public var chain: [String]?
        public init(pid: Int? = nil, name: String? = nil, path: String? = nil, chain: [String]? = nil) {
            self.pid = pid; self.name = name; self.path = path; self.chain = chain
        }
    }

    public struct SessionBind: Codable, Hashable, Sendable {
        public var hostKey: B64?
        public var forwarded: Bool?
        /// §4.1.2: the server's signature blob over the session id in `data`.
        public var signature: B64?
        enum CodingKeys: String, CodingKey { case hostKey = "host_key", forwarded, signature }
        public init(hostKey: Data?, forwarded: Bool?, signature: Data? = nil) {
            self.hostKey = hostKey.map(B64.init); self.forwarded = forwarded; self.signature = signature.map(B64.init)
        }
    }

    public struct Reply: Codable, Hashable, Sendable {
        public var endpoints: [String]?
        public var relay: Bool?
        public init(endpoints: [String]?, relay: Bool?) { self.endpoints = endpoints; self.relay = relay }
    }
}

/// §4.2 phone → desktop. Envelope id equals the request id.
public struct SignResponse: Codable, Hashable, Sendable {
    public enum Status: String, Codable, Sendable { case approved, denied, error }
    public var status: Status
    public var signature: B64?
    public var error: String?

    public static func approved(signature blob: Data) -> SignResponse { .init(status: .approved, signature: B64(blob)) }
    public static var denied: SignResponse { .init(status: .denied) }
    public static func error(_ message: String) -> SignResponse { .init(status: .error, error: message) }
}

/// Key `policy` values (§4.4), in picker order.
public enum KeyPolicy: String, Codable, Sendable, CaseIterable, Identifiable {
    /// "Face ID or passcode" (default): Face ID / Touch ID with passcode fallback.
    /// Survives biometric enrolment changes.
    case userPresence = "user_presence"
    /// "Face ID only, strict": bound to the biometrics enrolled at creation; any
    /// enrolment change permanently invalidates the key.
    case biometry
    /// "Tap to approve": device unlocked + tap "Approve"; no app launch needed.
    case presence
    /// "Face ID, then timed": Face ID or passcode in the app, which may also start
    /// a timed approval (§4.4.1). Only the app enforces Face ID: to the Secure
    /// Enclave (and on the wire, see `KeyRecord.timed`) it is a `presence` key.
    case timed

    /// The §4.4 `policy` value sent to desktops.
    public var wireValue: String { self == .timed ? Self.presence.rawValue : rawValue }

    public static let `default`: KeyPolicy = .userPresence
    public var id: String { rawValue }
}

/// Phone record in `pair_confirm` / `phone_update` (§4.3). Desktops never learn
/// the APNs token (§3.4): the phone registers it with the relay itself and hands
/// out push grants (§6.5). Old `apns` / `apns_env` fields are ignored on decode.
public struct PhoneRecord: Codable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var kem: B64
    public var sig: B64

    public init(id: String, name: String, kem: B64, sig: B64) {
        self.id = id; self.name = name; self.kem = kem; self.sig = sig
    }
}

/// Where a key's private half lives (§4.3). Absent on the wire = Secure Enclave.
public enum KeyStorageKind: String, Codable, Sendable, CaseIterable {
    case secureEnclave = "secure_enclave"
    /// Extractable key, HPKE-sealed to a per-key Secure Enclave key (§8.2).
    case software
}

public struct KeyRecord: Codable, Hashable, Sendable {
    public var name: String
    public var blob: B64
    public var policy: String
    /// `true` for `KeyPolicy.timed` keys, omitted otherwise. Not a `policy` value:
    /// desktops that predate it answer an unknown policy with `400`.
    public var timed: Bool?
    /// `software` for software keys; omitted (= `secure_enclave`) otherwise.
    public var storage: KeyStorageKind?
    public init(name: String, blob: B64, policy: String, timed: Bool? = nil, storage: KeyStorageKind? = nil) {
        self.name = name; self.blob = blob; self.policy = policy; self.timed = timed; self.storage = storage
    }
}

/// Optional protocol features this app announces in `pair_confirm` / `phone_update`.
public enum PhoneFeature {
    /// §4.1.1: shows `ctx.action`.
    public static let action = "action"
    /// §6.8: backup relays (`relays` in `relay_update`).
    public static let relays = "relays"
    public static let supported = [action, relays]
}

/// §4.3 phone → desktop.
public struct PairConfirm: Codable, Hashable, Sendable {
    public var secret: B64
    public var phone: PhoneRecord
    public var keys: [KeyRecord]
    /// §6.5 push grant; omitted when the phone could not register with the relay.
    public var grant: Grant?
    public var features: [String]?
    public init(secret: B64, phone: PhoneRecord, keys: [KeyRecord], grant: Grant? = nil,
                features: [String]? = PhoneFeature.supported) {
        self.secret = secret; self.phone = phone; self.keys = keys; self.grant = grant; self.features = features
    }
}

/// §5 step 6: desktop → phone result of the pairing confirmation on the computer.
public struct PairAck: Codable, Hashable, Sendable {
    public enum Status: String, Codable, Sendable { case paired, declined }
    public var status: Status
    public init(status: Status) { self.status = status }
}

/// §4.5 `pair_revoke`, either direction.
public struct PairRevoke: Codable, Hashable, Sendable {
    public var reason: String
    public init(reason: String = "unpaired") { self.reason = reason }
}

/// §4.6 desktop → phone: the desktop moved to another relay, or stopped using
/// one (`relay` absent), without re-pairing (`silo-agent relay set <url|off>`).
public struct RelayUpdate: Codable, Hashable, Sendable {
    /// The new relay (https with a host); omitted when the desktop stops using one.
    public var relay: String?
    /// §6.8 (v1.2): the whole list, primary first. Absent means `[relay]` (or none);
    /// read it through `list()`, which validates it.
    public var relays: [String]?
    /// How the phone answers, as in `sign_request`; `reply.relay` refers to the **new** relay.
    public var reply: SignRequest.Reply?
    public init(relay: String?, relays: [String]? = nil, reply: SignRequest.Reply?) {
        self.relay = relay; self.relays = relays; self.reply = reply
    }
}

/// §4.4 phone → desktop: same as `pair_confirm` without `secret`.
public struct PhoneUpdate: Codable, Hashable, Sendable {
    public var phone: PhoneRecord
    public var keys: [KeyRecord]
    /// Replaces the desktop's stored grant (§4.4), so it is sent on every update.
    public var grant: Grant?
    public var features: [String]?
    public init(phone: PhoneRecord, keys: [KeyRecord], grant: Grant? = nil, features: [String]? = PhoneFeature.supported) {
        self.phone = phone; self.keys = keys; self.grant = grant; self.features = features
    }
}

/// §6.3 `silo_fetch` push payload: where to fetch a sign_request that did not
/// fit into the APNs payload. Unauthenticated metadata, only used to locate
/// the envelope, which is then verified like any other.
public struct FetchNotice: Codable, Hashable, Sendable {
    public var v: Int
    public var from: String
    public var to: String
    public var id: String
    public var endpoints: [String]?
    public var relay: Bool?

    public init(v: Int = 1, from: String, to: String, id: String, endpoints: [String]?, relay: Bool?) {
        self.v = v; self.from = from; self.to = to; self.id = id; self.endpoints = endpoints; self.relay = relay
    }

    /// Request ids are b64u of 16 random bytes; anything else must not reach a URL path.
    public static func isSafeID(_ id: String) -> Bool {
        (1 ... 64).contains(id.count) && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
    }
}
