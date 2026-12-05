import Foundation
import Testing
@testable import SiloProtocol

@Suite("Messages")
struct MessagesTests {
    @Test func signRequestFullExample() throws {
        let json = """
        {"key":"AAAA","data":"AQID","flags":0,"expires":1764800060,
         "ctx":{"desktop":"mac-studio",
                "process":{"pid":4242,"name":"git","path":"/usr/bin/git","chain":["ssh","git","zsh"]},
                "session_bind":{"host_key":"AQI","forwarded":false}},
         "reply":{"endpoints":["http://100.101.102.103:7465"],"relay":true}}
        """
        let r = try JSONDecoder().decode(SignRequest.self, from: Data(json.utf8))
        #expect(r.ctx?.desktop == "mac-studio")
        #expect(r.ctx?.process?.chain == ["ssh", "git", "zsh"])
        #expect(r.ctx?.process?.pid == 4242)
        #expect(r.ctx?.sessionBind?.hostKey?.data == Data([1, 2]))
        #expect(r.reply?.endpoints == ["http://100.101.102.103:7465"])
        #expect(r.reply?.relay == true)
    }

    @Test func signResponseShapes() throws {
        func obj(_ r: SignResponse) throws -> [String: String] {
            try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(r)) as! [String: String]
        }
        #expect(try obj(.denied) == ["status": "denied"])
        #expect(try obj(.approved(signature: Data([0xfb]))) == ["status": "approved", "signature": "-w"])
        #expect(try obj(.error("nope")) == ["status": "error", "error": "nope"])
    }

    /// §3.4 / §4.3: desktops never learn the APNs token.
    @Test func phoneRecordHasNoAPNsFields() throws {
        let rec = PhoneRecord(id: "i", name: "n", kem: B64(Data([1])), sig: B64(Data([2])))
        let o = try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(PhoneUpdate(phone: rec, keys: []))) as! [String: Any]
        let phone = o["phone"] as! [String: String]
        #expect(Set(phone.keys) == ["id", "name", "kem", "sig"])
        #expect(phone["kem"] == "AQ")
        #expect(o["keys"] as? [Any] != nil)
        #expect(o["secret"] == nil)
        #expect(o["grant"] == nil, "absent grant is omitted")
        // Old records with apns fields still decode.
        let old = #"{"id":"i","name":"n","kem":"AQ","sig":"Ag","apns":"ab","apns_env":"development"}"#
        #expect(try JSONDecoder().decode(PhoneRecord.self, from: Data(old.utf8)) == rec)
    }

    @Test func grantTravelsInPairConfirmAndUpdate() throws {
        let rec = PhoneRecord(id: "i", name: "n", kem: B64(Data([1])), sig: B64(Data([2])))
        let g = Grant(phone: "i", desktop: "d", iat: 5, sig: B64(Data(repeating: 1, count: 64)))
        let pc = PairConfirm(secret: B64(Data(count: 32)), phone: rec, keys: [], grant: g)
        let o = try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(pc)) as! [String: Any]
        let go = o["grant"] as! [String: Any]
        #expect(go["desktop"] as? String == "d" && go["iat"] as? Int == 5 && go["v"] as? Int == 1)
        #expect(try JSONDecoder().decode(PairConfirm.self, from: JSONEncoder.silo.encode(pc)) == pc)
        let pu = PhoneUpdate(phone: rec, keys: [], grant: g)
        #expect(try JSONDecoder().decode(PhoneUpdate.self, from: JSONEncoder.silo.encode(pu)).grant == g)
    }
}

@Suite("Pairing URL (§5)")
struct PairingTests {
    let desktop = SoftwareTransportIdentity.generate()
    let now: Int64 = 1_764_800_000

    func invite(_ mutate: (inout [String: Any]) -> Void = { _ in }) throws -> String {
        var p: [String: Any] = [
            "v": 1, "id": desktop.deviceID, "name": "mac-studio", "os": "darwin",
            "kem": Base64URL.encode(desktop.kemPublicKey), "sig": Base64URL.encode(desktop.signingPublicKey),
            "endpoints": ["http://100.101.102.103:7465", "http://mac-studio.tail1234.ts.net:7465"],
            "relay": "https://silo-relay.example.workers.dev",
            "secret": Base64URL.encode(Data(repeating: 7, count: 32)), "exp": now + 300,
        ]
        mutate(&p)
        return "silo://pair?p=" + Base64URL.encode(try JSONSerialization.data(withJSONObject: p))
    }

    @Test func valid() throws {
        let inv = try PairingInvite.parse(invite(), now: now)
        #expect(inv.id == desktop.deviceID)
        #expect(inv.name == "mac-studio")
        #expect(inv.endpointURLs.map(\.absoluteString) == ["http://100.101.102.103:7465", "http://mac-studio.tail1234.ts.net:7465"])
        #expect(inv.relayURL?.absoluteString == "https://silo-relay.example.workers.dev")
        #expect(inv.secret.data.count == 32)
        #expect(try inv.peer().id == desktop.deviceID)
    }

    @Test func idSigMismatchRejected() throws {
        let other = SoftwareTransportIdentity.generate()
        #expect(throws: PairingError.idMismatch) {
            try PairingInvite.parse(invite { $0["sig"] = Base64URL.encode(other.signingPublicKey) }, now: now)
        }
        #expect(throws: PairingError.idMismatch) {
            try PairingInvite.parse(invite { $0["id"] = other.deviceID }, now: now)
        }
    }

    @Test func rejectsBadInvites() throws {
        #expect(throws: PairingError.expired) { try PairingInvite.parse(invite(), now: now + 301) }
        #expect(throws: PairingError.unsupportedVersion) { try PairingInvite.parse(invite { $0["v"] = 2 }, now: now) }
        #expect(throws: PairingError.badSecret) {
            try PairingInvite.parse(invite { $0["secret"] = Base64URL.encode(Data(count: 16)) }, now: now)
        }
        #expect(throws: PairingError.badKey) {
            try PairingInvite.parse(invite { $0["kem"] = Base64URL.encode(Data(repeating: 4, count: 65)) }, now: now)
        }
        #expect(throws: PairingError.badEndpoint) {
            try PairingInvite.parse(invite { $0["endpoints"] = ["ftp://100.1.1.1"] }, now: now)
        }
        #expect(throws: PairingError.badEndpoint) {
            try PairingInvite.parse(invite { $0["relay"] = "http://relay.example" }, now: now)
        }
        #expect(throws: PairingError.badEndpoint) {
            try PairingInvite.parse(invite { $0["endpoints"] = [String](); $0["relay"] = nil }, now: now)
        }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("https://pair?p=abc", now: now) }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("silo://other?p=abc", now: now) }
        #expect(throws: PairingError.badURL) { try PairingInvite.parse("silo://pair", now: now) }
        #expect(throws: PairingError.badPayload) { try PairingInvite.parse("silo://pair?p=!!!", now: now) }
        #expect(throws: PairingError.badPayload) { try PairingInvite.parse("silo://pair?p=" + Base64URL.encode(Data("[]".utf8)), now: now) }
    }

    /// silo-agent emits `"relay": ""` (no omitempty) when no relay is configured.
    @Test func emptyRelayMeansNoRelay() throws {
        let inv = try PairingInvite.parse(invite { $0["relay"] = "" }, now: now)
        #expect(inv.relay == nil && inv.relayURL == nil)
        #expect(throws: PairingError.badEndpoint) {
            try PairingInvite.parse(invite { $0["relay"] = ""; $0["endpoints"] = [String]() }, now: now)
        }
    }

    @Test func toleratesWhitespaceAroundPastedURL() throws {
        _ = try PairingInvite.parse("  " + invite() + "\n", now: now)
    }
}
