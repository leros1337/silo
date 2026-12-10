import Foundation
import Testing
@testable import SiloProtocol

/// §6.8 relay URL normalisation, mirrored from proto/go/msg `NormalizeRelayURL`.
@Suite("Relay URL normalisation (§6.8)")
struct RelayURLNormalisationTests {
    @Test(arguments: [
        ("https://relay.example.com", "https://relay.example.com"),
        ("https://relay.example.com/", "https://relay.example.com"),
        ("https://relay.example.com//", "https://relay.example.com"),
        ("  https://relay.example.com/ ", "https://relay.example.com"),
        ("HTTPS://Relay.Example.COM", "https://relay.example.com"),
        ("https://relay.example.com:443", "https://relay.example.com"),
        ("http://relay.example.com:80/", "http://relay.example.com"),
        ("https://relay.example.com:8443/", "https://relay.example.com:8443"),
        ("http://relay.example.com:443", "http://relay.example.com:443"),
        ("https://relay.example.com/Silo/", "https://relay.example.com/Silo"),
        ("https://[FD7A::1]:443/", "https://[fd7a::1]"),
        ("https://[fd7a::1]:8443", "https://[fd7a::1]:8443"),
        ("relay.example.com/", "relay.example.com"),
        // The port is compared as a number.
        ("https://relay.example.com:0443", "https://relay.example.com"),
        ("https://relay.example.com:08443/", "https://relay.example.com:8443"),
        ("http://relay.example.com:080", "http://relay.example.com"),
        ("https://[fd7a::1]:0443", "https://[fd7a::1]"),
    ])
    func normalises(input: String, expected: String) {
        #expect(RelayURL.normalize(input) == expected)
    }

    @Test(arguments: [
        ("https://relay.example.com", true), ("HTTPS://relay.example.com", true), ("https://relay.example.com:8443/x", true),
        ("http://relay.example.com", false), ("https://", false), ("relay.example.com", false),
        ("ftp://relay.example.com", false), ("", false),
        // Hosts must be ASCII (IDNs in their xn-- form); URL(string:) would punycode them silently.
        ("https://bücher.example", false), ("https://BÜCHER.example/x", false), ("https://user@bücher.example:443", false),
        ("https://xn--bcher-kva.example", true),
    ])
    func validity(input: String, valid: Bool) {
        #expect(RelayURL.isValid(input) == valid)
    }

    @Test func portFormsAreOneRelay() {
        let forms = ["https://h.example:0443", "https://h.example:443", "https://h.example", "HTTPS://H.example:443/"]
        #expect(Set(forms.map(RelayURL.normalize)) == ["https://h.example"])
    }

    @Test func nonASCIIHostsAreNotPunycoded() {
        #expect(RelayURL.normalize("https://Bücher.example/") != "https://xn--bcher-kva.example")
        #expect(RelayURL.normalize("https://Bücher.example/") == "https://bücher.example")
    }
}

@Suite("relay_update relays list (§6.8)")
struct RelayUpdateListTests {
    let a = "https://relay.example.com"
    let b = "https://backup.example.net"
    let c = "https://third.example.org"

    @Test func absentRelaysMeansThePrimaryOrNone() throws {
        #expect(try RelayUpdate(relay: a, reply: nil).list() == [a])
        #expect(try RelayUpdate(relay: nil, reply: nil).list() == [])
    }

    @Test func fullListIsReturnedInOrder() throws {
        #expect(try RelayUpdate(relay: a, relays: [a, b, c], reply: nil).list() == [a, b, c])
        #expect(try RelayUpdate(relay: a, relays: [a], reply: nil).list() == [a])
    }

    @Test func firstEntryMatchesRelayAfterNormalising() throws {
        #expect(try RelayUpdate(relay: "https://Relay.Example.com:443/", relays: [a, b], reply: nil).list() == [a, b])
    }

    @Test(arguments: [
        RelayUpdate(relay: nil, relays: ["https://relay.example.com"], reply: nil),           // relays without relay
        RelayUpdate(relay: "https://relay.example.com", relays: [], reply: nil),             // empty list
        RelayUpdate(relay: "https://relay.example.com",
                    relays: ["https://relay.example.com", "https://b.example", "https://c.example", "https://d.example"],
                    reply: nil),                                                             // more than three
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://b.example", "https://relay.example.com"],
                    reply: nil),                                                             // relays[0] != relay
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://relay.example.com", "http://b.example"],
                    reply: nil),                                                             // not https
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://relay.example.com", "https://"],
                    reply: nil),                                                             // no host
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://relay.example.com", "b.example"],
                    reply: nil),                                                             // not a URL
        RelayUpdate(relay: "https://relay.example.com",
                    relays: ["https://relay.example.com", "https://B.example:443/", "https://b.example"],
                    reply: nil),                                                             // duplicate after normalising
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://relay.example.com", "https://relay.example.com/"],
                    reply: nil),                                                             // primary twice
        RelayUpdate(relay: "http://relay.example.com", relays: ["http://relay.example.com"], reply: nil), // primary not https
        RelayUpdate(relay: "http://relay.example.com", reply: nil),                         // v1: primary not https
        RelayUpdate(relay: "https://relay.example.com", relays: ["https://relay.example.com", "https://bücher.example"],
                    reply: nil),                                                             // non-ASCII host
        RelayUpdate(relay: "https://relay.example.com",
                    relays: ["https://relay.example.com:0443", "https://relay.example.com"], reply: nil), // same port, as a number
        RelayUpdate(relay: "https://bücher.example", reply: nil),                           // v1: non-ASCII primary
    ])
    func rejects(update: RelayUpdate) {
        #expect(throws: RelayUpdate.ListError.self) { try update.list() }
    }

    @Test func wireFormat() throws {
        let json = #"""
        { "relay": "https://relay.example.com",
          "relays": ["https://relay.example.com", "https://backup.example.net"],
          "reply": { "endpoints": ["http://100.101.102.103:7465"], "relay": true } }
        """#
        let u = try JSONDecoder().decode(RelayUpdate.self, from: Data(json.utf8))
        #expect(u.relays == [a, b] && u.relay == a)
        #expect(try u.list() == [a, b])
        let v1 = try JSONSerialization.jsonObject(with: JSONEncoder.silo.encode(RelayUpdate(relay: a, reply: nil))) as! [String: Any]
        #expect(v1["relays"] == nil, "absent unless set")
    }

    @Test func phoneAnnouncesTheFeature() {
        #expect(PhoneFeature.relays == "relays")
        #expect(PhoneFeature.supported == ["action", "relays"])
        #expect(RelayURL.maxRelays == 3)
    }
}
