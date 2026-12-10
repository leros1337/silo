import CryptoKit
import Foundation

// Relay API, phone side (PROTOCOL.md §6.2, §6.4–§6.6).

/// Device request authentication (§6.2): `X-Silo-Device`, `X-Silo-Key`,
/// `X-Silo-Timestamp`, `X-Silo-Signature`.
public enum RelayAuth {
    public static let clockWindow: Int64 = 60

    /// `"silo/v1/req\n" + METHOD + "\n" + PATH + "\n" + device + "\n" + ts + "\n" + b64u(SHA-256(body))`.
    public static func signingString(method: String, path: String, device: String, ts: Int64, body: Data) -> String {
        "silo/v1/req\n\(method)\n\(path)\n\(device)\n\(ts)\n\(Base64URL.encode(Data(SHA256.hash(data: body))))"
    }

    public static func headers(identity: any TransportIdentity, method: String, path: String, body: Data, ts: Int64) throws -> [String: String] {
        let device = identity.deviceID
        let sig = try identity.signRaw(Data(signingString(method: method, path: path, device: device, ts: ts, body: body).utf8))
        return [
            "X-Silo-Device": device,
            "X-Silo-Key": Base64URL.encode(identity.signingPublicKey),
            "X-Silo-Timestamp": String(ts),
            "X-Silo-Signature": Base64URL.encode(sig),
        ]
    }

    /// Relay-side check, mirrored from proto/go/relayapi `Verify` (used in tests).
    /// Returns the device id, or nil for any failure.
    public static func verify(headers: [String: String], method: String, path: String, body: Data, now: Int64) -> String? {
        guard let device = headers["X-Silo-Device"], let key = headers["X-Silo-Key"],
              let tsString = headers["X-Silo-Timestamp"], let sigString = headers["X-Silo-Signature"],
              tsString.count <= 12, let ts = Int64(tsString), ts > 0, abs(now - ts) <= clockWindow,
              let pub = try? Base64URL.decode(key), pub.count == 65, DeviceID.from(signingPublicKey: pub) == device,
              let sig = try? Base64URL.decode(sigString), sig.count == 64,
              let peerKey = try? P256.Signing.PublicKey(x963Representation: pub),
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: sig),
              peerKey.isValidSignature(ecdsa, for: Data(signingString(method: method, path: path, device: device, ts: ts, body: body).utf8))
        else { return nil }
        return device
    }
}

/// Phone-signed authorisation for one desktop to wake the phone (§6.5).
public struct Grant: Codable, Hashable, Sendable {
    public var v: Int
    public var phone: String
    public var desktop: String
    public var iat: Int64
    public var sig: B64

    public init(v: Int = 1, phone: String, desktop: String, iat: Int64, sig: B64) {
        self.v = v; self.phone = phone; self.desktop = desktop; self.iat = iat; self.sig = sig
    }

    /// `"silo/v1/grant\n" + phone + "\n" + desktop + "\n" + decimal(iat)`.
    public static func signingString(phone: String, desktop: String, iat: Int64) -> String {
        "silo/v1/grant\n\(phone)\n\(desktop)\n\(iat)"
    }

    public static func sign(phone: any TransportIdentity, desktopID: String, iat: Int64) throws -> Grant {
        let id = phone.deviceID
        let sig = try phone.signRaw(Data(signingString(phone: id, desktop: desktopID, iat: iat).utf8))
        return Grant(phone: id, desktop: desktopID, iat: iat, sig: B64(sig))
    }

    /// Shape + signature against the phone's signing key (x963), like Go's `VerifyGrant`.
    public func verify(phoneSigningKey: Data) -> Bool {
        guard v == 1, !phone.isEmpty, !desktop.isEmpty, iat > 0, sig.data.count == 64,
              DeviceID.from(signingPublicKey: phoneSigningKey) == phone,
              let peer = try? Peer(kem: phoneSigningKey, sig: phoneSigningKey)
        else { return false }
        return peer.verify(sig.data, for: Data(Self.signingString(phone: phone, desktop: desktop, iat: iat).utf8))
    }
}

/// `GET /v1/info`.
public struct RelayInfo: Codable, Hashable, Sendable {
    public var v: Int
    public var impl: String?
    public var version: String?
    /// public | private
    public var mode: String
    /// direct | upstream | none
    public var push: String
    public var upstream: String?
    public var apnsTopics: [String]
    public var stashTTL: Int?

    enum CodingKeys: String, CodingKey {
        case v, impl, version, mode, push, upstream, apnsTopics = "apns_topics", stashTTL = "stash_ttl"
    }

    public init(v: Int = 1, impl: String? = nil, version: String? = nil, mode: String, push: String,
                upstream: String? = nil, apnsTopics: [String], stashTTL: Int? = nil) {
        self.v = v; self.impl = impl; self.version = version; self.mode = mode; self.push = push
        self.upstream = upstream; self.apnsTopics = apnsTopics; self.stashTTL = stashTTL
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        impl = try c.decodeIfPresent(String.self, forKey: .impl)
        version = try c.decodeIfPresent(String.self, forKey: .version)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "public"
        push = try c.decodeIfPresent(String.self, forKey: .push) ?? "none"
        upstream = try c.decodeIfPresent(String.self, forKey: .upstream)
        apnsTopics = try c.decodeIfPresent([String].self, forKey: .apnsTopics) ?? []
        stashTTL = try c.decodeIfPresent(Int.self, forKey: .stashTTL)
    }

    /// Whether this relay can wake an app with this bundle id.
    public func canNotify(topic: String) -> Bool { push != "none" && apnsTopics.contains(topic) }
}

public enum RelayError: Error, Equatable, Sendable {
    /// 409: the APNs token is registered to another phone id.
    case tokenInUse
    /// 422: the relay (or its upstream) cannot push to this topic.
    case topicNotSupported
    /// 429, with `Retry-After` seconds when given.
    case rateLimited(retryAfter: Int?)
    /// 401.
    case unauthorized
    /// 403 (e.g. wrong, expired or foreign claim nonce).
    case forbidden
    /// Any other non-2xx.
    case http(Int)
    /// Connection error or timeout.
    case unreachable
    /// 2xx with an unusable body.
    case badResponse
}

/// Phone-side relay operations. `RelayClient` in production, fakes in tests.
public protocol RelayAPI: Sendable {
    func info() async throws(RelayError) -> RelayInfo
    func register(token: String, env: String, topic: String) async throws(RelayError)
    func unregister() async throws(RelayError)
    func revoke(desktop: String, before: Int64) async throws(RelayError)
    /// §6.5 reclaim step 1: `POST /v1/phones/claim` (registration body); the relay
    /// sends a background push with `silo_claim.nonce` to the token and answers 202.
    func claim(token: String, env: String, topic: String) async throws(RelayError)
    /// §6.5 reclaim step 2: `POST /v1/phones/claim/confirm {"nonce"}`.
    func confirmClaim(nonce: String) async throws(RelayError)
}

/// HTTPS client for one relay, signing requests with the phone's transport
/// identity (Secure Enclave signing key on device).
public struct RelayClient: RelayAPI {
    public static let timeout: TimeInterval = 10

    public let baseURL: URL
    let identity: any TransportIdentity
    let session: URLSession
    let now: @Sendable () -> Int64

    public init(baseURL: URL, identity: any TransportIdentity, session: URLSession? = nil,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }) {
        self.baseURL = baseURL
        self.identity = identity
        self.now = now
        if let session { self.session = session } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.waitsForConnectivity = false
            cfg.httpCookieStorage = nil
            cfg.urlCache = nil
            self.session = URLSession(configuration: cfg)
        }
    }

    public func info() async throws(RelayError) -> RelayInfo {
        let data = try await send("GET", ["v1", "info"], body: nil, signed: false)
        do { return try JSONDecoder().decode(RelayInfo.self, from: data) } catch { throw .badResponse }
    }

    public func register(token: String, env: String, topic: String) async throws(RelayError) {
        struct Body: Encodable { var token: String; var env: String; var topic: String }
        _ = try await send("POST", ["v1", "phones"], body: encode(Body(token: token, env: env, topic: topic)), signed: true)
    }

    public func unregister() async throws(RelayError) {
        _ = try await send("DELETE", ["v1", "phones"], body: nil, signed: true)
    }

    public func revoke(desktop: String, before: Int64) async throws(RelayError) {
        struct Body: Encodable { var desktop: String; var before: Int64 }
        _ = try await send("POST", ["v1", "phones", "revoke"], body: encode(Body(desktop: desktop, before: before)), signed: true)
    }

    public func claim(token: String, env: String, topic: String) async throws(RelayError) {
        struct Body: Encodable { var token: String; var env: String; var topic: String }
        _ = try await send("POST", ["v1", "phones", "claim"], body: encode(Body(token: token, env: env, topic: topic)), signed: true)
    }

    public func confirmClaim(nonce: String) async throws(RelayError) {
        struct Body: Encodable { var nonce: String }
        _ = try await send("POST", ["v1", "phones", "claim", "confirm"], body: encode(Body(nonce: nonce)), signed: true)
    }

    /// `GET /v1/health` (unauthenticated): returns when the relay answers 2xx.
    public func health() async throws(RelayError) {
        _ = try await send("GET", ["v1", "health"], body: nil, signed: false)
    }

    /// v1.1 `GET /v1/relay/{desktopId}/status` (phone-authenticated): whether the
    /// desktop's WebSocket is attached right now. A relay without the endpoint
    /// answers 404 (`.http(404)`): the caller treats that as unknown.
    public func desktopConnected(_ desktopID: String) async throws(RelayError) -> Bool {
        struct Status: Decodable { var connected: Bool }
        let data = try await send("GET", ["v1", "relay", desktopID, "status"], body: nil, signed: true)
        do { return try JSONDecoder().decode(Status.self, from: data).connected } catch { throw .badResponse }
    }

    private func encode(_ v: some Encodable) throws(RelayError) -> Data {
        do { return try JSONEncoder.silo.encode(v) } catch { throw .badResponse }
    }

    private func send(_ method: String, _ path: [String], body: Data?, signed: Bool) async throws(RelayError) -> Data {
        let url = path.reduce(baseURL) { $0.appending(path: $1, directoryHint: .notDirectory) }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: Self.timeout)
        req.httpMethod = method
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if signed {
            // §6.2: PATH is the URL path only (no query), exactly as sent.
            let headers: [String: String]
            do {
                headers = try RelayAuth.headers(identity: identity, method: method, path: url.path(percentEncoded: true),
                                                body: body ?? Data(), ts: now())
            } catch { throw .unauthorized }
            for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        }
        let data: Data, resp: URLResponse
        do { (data, resp) = try await session.data(for: req) } catch { throw .unreachable }
        guard let http = resp as? HTTPURLResponse else { throw .badResponse }
        switch http.statusCode {
        case 200 ..< 300: return data
        case 401: throw .unauthorized
        case 403: throw .forbidden
        case 409: throw .tokenInUse
        case 422: throw .topicNotSupported
        case 429: throw .rateLimited(retryAfter: http.value(forHTTPHeaderField: "Retry-After").flatMap { Int($0) })
        default: throw .http(http.statusCode)
        }
    }
}
