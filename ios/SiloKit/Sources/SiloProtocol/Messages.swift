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
        enum CodingKeys: String, CodingKey { case desktop, process, sessionBind = "session_bind" }
        public init(desktop: String? = nil, process: Process? = nil, sessionBind: SessionBind? = nil) {
            self.desktop = desktop; self.process = process; self.sessionBind = sessionBind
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
        enum CodingKeys: String, CodingKey { case hostKey = "host_key", forwarded }
        public init(hostKey: Data?, forwarded: Bool?) { self.hostKey = hostKey.map(B64.init); self.forwarded = forwarded }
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

/// Key `policy` values (§4.4).
public enum KeyPolicy: String, Codable, Sendable, CaseIterable, Identifiable {
    /// Face ID / Touch ID every use (optionally reused for a short window).
    case biometry
    /// Device unlocked + tap "Approve"; no app launch needed.
    case presence
    public var id: String { rawValue }
}

public struct PhoneRecord: Codable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var kem: B64
    public var sig: B64
    /// Hex APNs device token.
    public var apns: String
    /// "development" | "production".
    public var apnsEnv: String
    enum CodingKeys: String, CodingKey { case id, name, kem, sig, apns, apnsEnv = "apns_env" }

    public init(id: String, name: String, kem: B64, sig: B64, apns: String, apnsEnv: String) {
        self.id = id; self.name = name; self.kem = kem; self.sig = sig; self.apns = apns; self.apnsEnv = apnsEnv
    }

    // PROTOCOL.md §3.4: optional fields are omitted, never sent empty.
    // `apns` is absent until the phone has registered for remote notifications.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        kem = try c.decode(B64.self, forKey: .kem)
        sig = try c.decode(B64.self, forKey: .sig)
        apns = try c.decodeIfPresent(String.self, forKey: .apns) ?? ""
        apnsEnv = try c.decode(String.self, forKey: .apnsEnv)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(kem, forKey: .kem)
        try c.encode(sig, forKey: .sig)
        if !apns.isEmpty { try c.encode(apns, forKey: .apns) }
        try c.encode(apnsEnv, forKey: .apnsEnv)
    }
}

public struct KeyRecord: Codable, Hashable, Sendable {
    public var name: String
    public var blob: B64
    public var policy: String
    public init(name: String, blob: B64, policy: String) { self.name = name; self.blob = blob; self.policy = policy }
}

/// §4.3 phone → desktop.
public struct PairConfirm: Codable, Hashable, Sendable {
    public var secret: B64
    public var phone: PhoneRecord
    public var keys: [KeyRecord]
    public init(secret: B64, phone: PhoneRecord, keys: [KeyRecord]) { self.secret = secret; self.phone = phone; self.keys = keys }
}

/// §4.4 phone → desktop: same as `pair_confirm` without `secret`.
public struct PhoneUpdate: Codable, Hashable, Sendable {
    public var phone: PhoneRecord
    public var keys: [KeyRecord]
    public init(phone: PhoneRecord, keys: [KeyRecord]) { self.phone = phone; self.keys = keys }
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
