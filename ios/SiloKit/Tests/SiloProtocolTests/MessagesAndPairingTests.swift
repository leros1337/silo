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

