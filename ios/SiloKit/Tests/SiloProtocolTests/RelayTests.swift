import CryptoKit
import Foundation
import Testing
@testable import SiloProtocol

@Suite("Relay vectors (relay.json, §6.2 / §6.5)")
struct RelayVectorTests {
    let file: [String: Any]
    let ids: [String: SoftwareTransportIdentity]

    init() throws {
        file = try Vectors.json("relay.json")
        ids = try EnvelopeVectorTests.identities(Vectors.json("envelope.json"))
    }

    @Test func deviceIDsMatch() {
        let devices = file["devices"] as! [String: String]
        #expect(ids["desktop"]!.deviceID == devices["desktop"])
        #expect(ids["phone"]!.deviceID == devices["phone"])
    }

    @Test func requestSigningStringsAndHeaders() throws {
        let reqs = file["requests"] as! [[String: Any]]
        #expect(reqs.count >= 3)
        for r in reqs {
            let name = r["name"] as! String
            let signer = ids[r["signer"] as! String]!
            let method = r["method"] as! String, path = r["path"] as! String
            let ts = (r["ts"] as! NSNumber).int64Value
            let body = Data((r["body"] as! String).utf8)
            let expected = r["signing_string"] as! String
            let vh = r["headers"] as! [String: String]

            // Identical signing string.
            #expect(RelayAuth.signingString(method: method, path: path, device: signer.deviceID, ts: ts, body: body) == expected, "\(name)")
            // Go's signature verifies in Swift.
            #expect(signer.peer.verify(try Base64URL.decode(vh["X-Silo-Signature"]!), for: Data(expected.utf8)), "\(name)")
            #expect(RelayAuth.verify(headers: vh, method: method, path: path, body: body, now: ts) == signer.deviceID, "\(name)")

            // Swift headers: identical except the (randomized) signature, which verifies.
            let mine = try RelayAuth.headers(identity: signer, method: method, path: path, body: body, ts: ts)
            #expect(Set(mine.keys) == ["X-Silo-Device", "X-Silo-Key", "X-Silo-Timestamp", "X-Silo-Signature"], "\(name)")
            for k in ["X-Silo-Device", "X-Silo-Key", "X-Silo-Timestamp"] { #expect(mine[k] == vh[k], "\(name) \(k)") }
            #expect(signer.peer.verify(try Base64URL.decode(mine["X-Silo-Signature"]!), for: Data(expected.utf8)), "\(name)")
            #expect(RelayAuth.verify(headers: mine, method: method, path: path, body: body, now: ts) == signer.deviceID)
        }
    }

    @Test func verifierRejectsTampering() throws {
        let r = (file["requests"] as! [[String: Any]])[2]
        let vh = r["headers"] as! [String: String]
        let body = Data((r["body"] as! String).utf8)
        let ts = (r["ts"] as! NSNumber).int64Value
        #expect(RelayAuth.verify(headers: vh, method: "POST", path: "/v1/phones", body: body, now: ts + 61) == nil, "clock")
        #expect(RelayAuth.verify(headers: vh, method: "POST", path: "/v1/phones/revoke", body: body, now: ts) == nil, "path")
        #expect(RelayAuth.verify(headers: vh, method: "POST", path: "/v1/phones", body: body + Data([0x20]), now: ts) == nil, "body")
        var wrongDevice = vh; wrongDevice["X-Silo-Device"] = ids["desktop"]!.deviceID
        #expect(RelayAuth.verify(headers: wrongDevice, method: "POST", path: "/v1/phones", body: body, now: ts) == nil, "id/key")
    }

    @Test func grant() throws {
        let g = file["grant"] as! [String: Any]
        let expected = g["signing_string"] as! String
        let goGrant = try JSONDecoder().decode(Grant.self, from: JSONSerialization.data(withJSONObject: g["grant"]!))
        let phone = ids["phone"]!, desktop = ids["desktop"]!
        #expect(Grant.signingString(phone: phone.deviceID, desktop: desktop.deviceID, iat: 1_764_800_000) == expected)
        #expect(goGrant.verify(phoneSigningKey: phone.signingPublicKey))
        #expect(!goGrant.verify(phoneSigningKey: desktop.signingPublicKey))

        let mine = try Grant.sign(phone: phone, desktopID: desktop.deviceID, iat: 1_764_800_000)
        #expect(mine.v == 1 && mine.phone == goGrant.phone && mine.desktop == goGrant.desktop && mine.iat == goGrant.iat)
        #expect(mine.sig.data.count == 64)
        #expect(mine.verify(phoneSigningKey: phone.signingPublicKey))
        let obj = try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(mine)) as! [String: Any]
        #expect(Set(obj.keys) == ["v", "phone", "desktop", "iat", "sig"])
        var tampered = mine; tampered.iat += 1
        #expect(!tampered.verify(phoneSigningKey: phone.signingPublicKey))
    }
}

extension StubbedNetworkTests {
    @Suite("Relay client (§6.2 / §6.5)")
    struct RelayClientTests {
        let phone = SoftwareTransportIdentity.generate()
        let base = URL(string: "https://relay.example.dev")!
        let now: Int64 = 1_764_800_000

        func client(_ base: URL? = nil) -> RelayClient {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [StubURLProtocol.self]
            return RelayClient(baseURL: base ?? self.base, identity: phone, session: URLSession(configuration: cfg), now: { [now] in now })
        }

        func json(_ s: String) -> Data { Data(s.utf8) }

        @Test func info() async throws {
            StubURLProtocol.reset(["https://relay.example.dev/v1/info": .body(200, json("""
            {"v":1,"impl":"silo-relayd","version":"0.3.0","mode":"public","push":"upstream",
             "upstream":"https://silo-relay.neechan.pro","apns_topics":["com.leros1337.silo"],"stash_ttl":120}
            """))])
            let i = try await client().info()
            #expect(i.mode == "public" && i.push == "upstream" && i.upstream == "https://silo-relay.neechan.pro")
            #expect(i.apnsTopics == ["com.leros1337.silo"] && i.stashTTL == 120)
            #expect(i.canNotify(topic: "com.leros1337.silo"))
            #expect(!i.canNotify(topic: "com.other.silo"))
            #expect(StubURLProtocol.methods == ["GET"])
            #expect(StubURLProtocol.lastHeaders["X-Silo-Signature"] == nil, "info is unauthenticated")
        }

        @Test func pushNoneCannotNotify() throws {
            let i = try JSONDecoder().decode(RelayInfo.self, from: json(#"{"v":1,"mode":"private","push":"none","apns_topics":["com.leros1337.silo"]}"#))
            #expect(!i.canNotify(topic: "com.leros1337.silo"))
            let missing = try JSONDecoder().decode(RelayInfo.self, from: json(#"{"v":1,"mode":"public","push":"direct"}"#))
            #expect(missing.apnsTopics.isEmpty)
        }

        @Test func registerSignsExactRequest() async throws {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones": .body(200, json(#"{"registered":true}"#))])
            try await client().register(token: "abcd", env: "development", topic: "com.leros1337.silo")
            let body = try #require(StubURLProtocol.lastBody)
            let obj = try JSONSerialization.jsonObject(with: body) as! [String: String]
            #expect(obj == ["token": "abcd", "env": "development", "topic": "com.leros1337.silo"])
            let h = StubURLProtocol.lastHeaders
            #expect(h["X-Silo-Device"] == phone.deviceID)
            #expect(h["X-Silo-Key"] == Base64URL.encode(phone.signingPublicKey))
            #expect(h["X-Silo-Timestamp"] == "\(now)")
            #expect(RelayAuth.verify(headers: h, method: "POST", path: "/v1/phones", body: body, now: now) == phone.deviceID)
            #expect(h["Content-Type"] == "application/json")
        }

        @Test(arguments: [
            (409, RelayError.tokenInUse), (422, RelayError.topicNotSupported), (401, RelayError.unauthorized),
            (400, RelayError.http(400)), (503, RelayError.http(503)),
        ])
        func registerErrors(status: Int, expected: RelayError) async {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones": .body(status, json(#"{"error":"x"}"#))])
            await #expect(throws: expected) { try await client().register(token: "t", env: "production", topic: "a.b") }
        }

        @Test func rateLimitedWithRetryAfter() async {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones": .full(429, json(#"{"error":"rate limited"}"#), ["Retry-After": "30"])])
            await #expect(throws: RelayError.rateLimited(retryAfter: 30)) { try await client().register(token: "t", env: "production", topic: "a.b") }
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones": .status(429)])
            await #expect(throws: RelayError.rateLimited(retryAfter: nil)) { try await client().register(token: "t", env: "production", topic: "a.b") }
        }

        @Test func unreachable() async {
            StubURLProtocol.reset([:])
            await #expect(throws: RelayError.unreachable) { try await client().info() }
        }

        @Test func unregisterIsSignedDeleteWithEmptyBody() async throws {
            StubURLProtocol.reset(["DELETE https://relay.example.dev/v1/phones": .status(200)])
            try await client().unregister()
            #expect(StubURLProtocol.methods == ["DELETE"])
            let body = StubURLProtocol.lastBody ?? Data()
            #expect(body.isEmpty)
            #expect(RelayAuth.verify(headers: StubURLProtocol.lastHeaders, method: "DELETE", path: "/v1/phones", body: Data(), now: now) == phone.deviceID)
        }

        @Test func revoke() async throws {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones/revoke": .status(200)])
            try await client().revoke(desktop: "DESK", before: now)
            let body = try #require(StubURLProtocol.lastBody)
            let obj = try JSONSerialization.jsonObject(with: body) as! [String: Any]
            #expect(obj["desktop"] as? String == "DESK" && (obj["before"] as? NSNumber)?.int64Value == now)
            #expect(RelayAuth.verify(headers: StubURLProtocol.lastHeaders, method: "POST", path: "/v1/phones/revoke", body: body, now: now) == phone.deviceID)
        }

        @Test func claimIsSignedWithRegistrationBody() async throws {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones/claim": .status(202)])
            try await client().claim(token: "abcd", env: "development", topic: "com.leros1337.silo")
            let body = try #require(StubURLProtocol.lastBody)
            #expect(try JSONSerialization.jsonObject(with: body) as! [String: String]
                == ["token": "abcd", "env": "development", "topic": "com.leros1337.silo"])
            #expect(RelayAuth.verify(headers: StubURLProtocol.lastHeaders, method: "POST", path: "/v1/phones/claim", body: body, now: now) == phone.deviceID)
        }

        @Test func confirmClaim() async throws {
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones/claim/confirm": .body(200, json(#"{"registered":true}"#))])
            try await client().confirmClaim(nonce: "AAECAwQFBgcICQoLDA0ODw")
            let body = try #require(StubURLProtocol.lastBody)
            #expect(try JSONSerialization.jsonObject(with: body) as! [String: String] == ["nonce": "AAECAwQFBgcICQoLDA0ODw"])
            #expect(RelayAuth.verify(headers: StubURLProtocol.lastHeaders, method: "POST", path: "/v1/phones/claim/confirm", body: body, now: now) == phone.deviceID)
            StubURLProtocol.reset(["POST https://relay.example.dev/v1/phones/claim/confirm": .body(403, json(#"{"error":"forbidden"}"#))])
            await #expect(throws: RelayError.forbidden) { try await client().confirmClaim(nonce: "wrong") }
        }

        @Test func basePathPrefixIsSigned() async throws {
            StubURLProtocol.reset(["POST https://relay.example.dev/silo/v1/phones": .status(200)])
            try await client(URL(string: "https://relay.example.dev/silo/")!).register(token: "t", env: "development", topic: "a.b")
            let body = try #require(StubURLProtocol.lastBody)
            #expect(RelayAuth.verify(headers: StubURLProtocol.lastHeaders, method: "POST", path: "/silo/v1/phones", body: body, now: now) == phone.deviceID)
        }
    }
}
