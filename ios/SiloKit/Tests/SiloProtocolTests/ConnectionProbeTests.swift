import Foundation
import Testing
@testable import SiloProtocol

extension StubbedNetworkTests {
    @Suite("Desktop health probe (§6.1)")
    struct DesktopHealthTests {
        let client: DeliveryClient = {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [StubURLProtocol.self]
            return DeliveryClient(session: URLSession(configuration: cfg))
        }()
        let endpoint = URL(string: "http://100.101.102.103:7465")!

        @Test func answersWithLatencyWhenTheIDMatches() async {
            StubURLProtocol.reset(["http://100.101.102.103:7465/v1/health": .body(200, Data(#"{"ok":true,"id":"D1"}"#.utf8))])
            let latency = await client.health(of: endpoint, desktopID: "D1")
            #expect(latency != nil)
            #expect(StubURLProtocol.seenTimeouts == [DeliveryClient.endpointTimeout])
        }

        @Test func anotherDesktopAtThatAddressIsNotThisOne() async {
            StubURLProtocol.reset(["http://100.101.102.103:7465/v1/health": .body(200, Data(#"{"ok":true,"id":"OTHER"}"#.utf8))])
            #expect(await client.health(of: endpoint, desktopID: "D1") == nil)
        }

        @Test func errorsAndUnreachableAreNil() async {
            StubURLProtocol.reset(["http://100.101.102.103:7465/v1/health": .status(503)])
            #expect(await client.health(of: endpoint, desktopID: "D1") == nil)
            StubURLProtocol.reset([:])
            #expect(await client.health(of: endpoint, desktopID: "D1") == nil)
        }
    }

    @Suite("Relay health and desktop status (§6.2)")
    struct RelayStatusTests {
        let phone = SoftwareTransportIdentity.generate()
        let base = URL(string: "https://relay.example.dev")!
        let now: Int64 = 1_764_800_000

        func client() -> RelayClient {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [StubURLProtocol.self]
            return RelayClient(baseURL: base, identity: phone, session: URLSession(configuration: cfg), now: { [now] in now })
        }

        @Test func healthIsUnauthenticated() async throws {
            StubURLProtocol.reset(["https://relay.example.dev/v1/health": .body(200, Data(#"{"ok":true}"#.utf8))])
            try await client().health()
            #expect(StubURLProtocol.methods == ["GET"])
            #expect(StubURLProtocol.lastHeaders["X-Silo-Signature"] == nil)
        }

        @Test func healthFailures() async {
            StubURLProtocol.reset(["https://relay.example.dev/v1/health": .status(502)])
            await #expect(throws: RelayError.http(502)) { try await client().health() }
            StubURLProtocol.reset([:])
            await #expect(throws: RelayError.unreachable) { try await client().health() }
        }

        @Test func desktopStatusIsSignedByThePhone() async throws {
            let url = "https://relay.example.dev/v1/relay/D1/status"
            StubURLProtocol.reset([url: .body(200, Data(#"{"connected":true}"#.utf8))])
            #expect(try await client().desktopConnected("D1") == true)
            let h = StubURLProtocol.lastHeaders
            #expect(RelayAuth.verify(headers: h, method: "GET", path: "/v1/relay/D1/status", body: Data(), now: now) == phone.deviceID)

            StubURLProtocol.reset([url: .body(200, Data(#"{"connected":false}"#.utf8))])
            #expect(try await client().desktopConnected("D1") == false)
        }

        /// A relay without the endpoint (404) or a bad body: the caller shows "unknown".
        @Test func desktopStatusErrors() async {
            let url = "https://relay.example.dev/v1/relay/D1/status"
            StubURLProtocol.reset([url: .status(404)])
            await #expect(throws: RelayError.http(404)) { try await client().desktopConnected("D1") }
            StubURLProtocol.reset([url: .body(200, Data("nope".utf8))])
            await #expect(throws: RelayError.badResponse) { try await client().desktopConnected("D1") }
        }
    }
}
