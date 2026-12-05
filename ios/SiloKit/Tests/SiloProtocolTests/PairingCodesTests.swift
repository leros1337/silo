import Foundation
import Testing
@testable import SiloProtocol

@Suite("Pairing fingerprint and SAS (pairing.json, §5)")
struct PairingCodesTests {
    @Test func vectors() throws {
        let v = try Vectors.json("pairing.json")
        let ids = try EnvelopeVectorTests.identities(Vectors.json("envelope.json"))
        let desktop = ids["desktop"]!, phone = ids["phone"]!
        #expect(desktop.deviceID == v["desktop_id"] as? String && phone.deviceID == v["phone_id"] as? String)
        #expect(PairingCodes.fingerprint(signingPublicKey: desktop.signingPublicKey) == "6020-0D67-F930-6555")
        #expect(PairingCodes.fingerprint(signingPublicKey: phone.signingPublicKey) == "9B18-5973-2A8B-DA0E")
        #expect(PairingCodes.fingerprint(signingPublicKey: desktop.signingPublicKey) == v["desktop_fingerprint"] as? String)
        #expect(PairingCodes.fingerprint(signingPublicKey: phone.signingPublicKey) == v["phone_fingerprint"] as? String)
        let secret = try Base64URL.decode(v["secret"] as! String)
        let sas = PairingCodes.sas(desktopID: desktop.deviceID, phoneID: phone.deviceID, secret: secret)
        #expect(sas == "823662" && sas == v["sas"] as? String)
        #expect(PairingCodes.formatSAS(sas) == "823 662" && PairingCodes.formatSAS(sas) == v["sas_display"] as? String)
    }

    @Test func sasIsZeroPaddedSixDigits() {
        for i in 0 ..< 50 {
            let s = PairingCodes.sas(desktopID: "d\(i)", phoneID: "p", secret: Data([UInt8(i)]))
            #expect(s.count == 6 && s.allSatisfy(\.isNumber))
        }
        #expect(PairingCodes.formatSAS("12345") == "12345")
    }

    @Test func pairAckKindAndPayload() throws {
        #expect(EnvelopeKind(rawValue: "pair_ack") == .pairAck)
        #expect(EnvelopeKind.pairAck.maxSkew == 120)
        #expect(try JSONDecoder().decode(PairAck.self, from: Data(#"{"status":"paired"}"#.utf8)).status == .paired)
        #expect(try JSONDecoder().decode(PairAck.self, from: Data(#"{"status":"declined"}"#.utf8)).status == .declined)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(PairAck.self, from: Data(#"{"status":"maybe"}"#.utf8)) }
    }
}

extension StubbedNetworkTests {
    @Suite("Long-polled pair_confirm delivery (§5 step 6)")
    struct PairingDeliveryTests {
        let client: DeliveryClient = {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.protocolClasses = [StubURLProtocol.self]
            return DeliveryClient(session: URLSession(configuration: cfg))
        }()
        let env: Envelope = {
            let a = SoftwareTransportIdentity.generate(), b = SoftwareTransportIdentity.generate()
            return try! EnvelopeCrypto.seal(Data("{}".utf8), kind: .pairConfirm, id: "p", from: a, to: b.peer, now: 1)
        }()
        let target = DeliveryTarget(endpoints: [URL(string: "http://100.1.1.1:7465")!], relay: URL(string: "https://relay.example.dev")!, desktopID: "D")

        let health = "http://100.1.1.1:7465/v1/health"
        let inbox = "http://100.1.1.1:7465/v1/inbox"
        var healthy: StubURLProtocol.Answer { .body(200, Data(#"{"ok":true,"id":"D"}"#.utf8)) }

        @Test func probedEndpointGetsTheLongPoll() async throws {
            StubURLProtocol.reset([health: healthy, inbox: .status(200)])
            let out = try await client.deliverPairConfirm(env, to: target)
            #expect(out.status == 200 && !out.viaRelay)
            #expect(StubURLProtocol.seenURLs == [health, inbox])
            #expect(StubURLProtocol.methods == ["GET", "POST"])
            #expect(StubURLProtocol.seenTimeouts == [2, 125], "2 s probe, then the 125 s long poll")
        }

        @Test func declinedAndTimedOutAreFinal() async {
            StubURLProtocol.reset([health: healthy, inbox: .status(403)])
            await #expect(throws: DeliveryError.rejected(status: 403)) { try await client.deliverPairConfirm(env, to: target) }
            StubURLProtocol.reset([health: healthy, inbox: .status(408)])
            await #expect(throws: DeliveryError.rejected(status: 408)) { try await client.deliverPairConfirm(env, to: target) }
        }

        @Test func hangingEndpointFallsBackToRelayWithinTheProbeTimeout() async throws {
            StubURLProtocol.reset([health: .hang, "https://relay.example.dev/v1/relay/D": .status(202)])
            let start = ContinuousClock.now
            let out = try await client.deliverPairConfirm(env, to: target)
            let elapsed = ContinuousClock.now - start
            #expect(out.viaRelay && out.status == 202)
            #expect(elapsed < .seconds(5), "relay tried after the ~2 s probe, not after 125 s (took \(elapsed))")
            #expect(!StubURLProtocol.seenURLs.contains(inbox), "no long poll to a dead endpoint")
        }

        @Test func mismatchingOrUnhealthyEndpointsAreSkipped() async throws {
            for answer in [StubURLProtocol.Answer.body(200, Data(#"{"ok":true,"id":"SOMEONE-ELSE"}"#.utf8)),
                           .body(200, Data("not json".utf8)), .status(404), .connectionError] {
                StubURLProtocol.reset([health: answer, inbox: .status(200), "https://relay.example.dev/v1/relay/D": .status(202)])
                let out = try await client.deliverPairConfirm(env, to: target)
                #expect(out.viaRelay, "\(answer)")
                #expect(!StubURLProtocol.seenURLs.contains(inbox))
            }
        }

        @Test func relayDeliveryIsMarked() async throws {
            StubURLProtocol.reset(["https://relay.example.dev/v1/relay/D": .status(202)])
            let out = try await client.deliverPairConfirm(env, to: target)
            #expect(out.viaRelay && out.status == 202)
        }
    }
}
