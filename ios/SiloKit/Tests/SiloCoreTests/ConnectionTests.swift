import Foundation
import Synchronization
import Testing
@testable import SiloCore
@testable import SiloProtocol

/// Records every probe and answers from tables.
final class FakeProbes: Sendable {
    struct State: Sendable {
        var healthy: [String: Duration] = [:]      // "endpoint|desktop" → latency
        var relaysUp: Set<String> = []
        var presence: [String: RelayPresence] = [:] // desktop id → answer
        var presenceAt: [String: RelayPresence] = [:] // "relay|desktop" → answer (wins over `presence`)
        var calls: [String] = []
    }
    let state: Mutex<State>
    init(_ s: State = State()) { state = Mutex(s) }
    var calls: [String] { state.withLock { $0.calls } }

    var probe: ConnectionProbe {
        ConnectionProbe(
            desktopHealth: { url, id in
                self.state.withLock { s in s.calls.append("health \(url.absoluteString) \(id)"); return s.healthy["\(url.absoluteString)|\(id)"] }
            },
            relayHealth: { url in
                self.state.withLock { s in s.calls.append("relay \(url.absoluteString)"); return s.relaysUp.contains(url.absoluteString) }
            },
            desktopPresence: { relay, id in
                self.state.withLock { s in s.calls.append("presence \(relay.absoluteString) \(id)"); return s.presenceAt["\(relay.absoluteString)|\(id)"] ?? s.presence[id] ?? .unknown }
            })
    }
}

func desktop(_ id: String, endpoints: [String], relay: String?, confirmed: Bool = true) -> DesktopRecord {
    var d = DesktopRecord(id: id, name: id, os: nil, kem: Data(), sig: Data(), endpoints: endpoints, relay: relay,
                          pairedAt: Date(timeIntervalSince1970: 0))
    d.confirmed = confirmed
    return d
}

@Suite("Connection status")
struct ConnectionCheckerTests {
    let at = Date(timeIntervalSince1970: 1_764_800_000)

    @Test func aDesktopAnsweringAtATailscaleAddressIsReachableViaTheTailnet() async {
        let p = FakeProbes(.init(healthy: ["http://mac.tail1.ts.net:7465|A": .milliseconds(38)]))
        let a = desktop("A", endpoints: ["http://100.64.0.9:7465", "http://mac.tail1.ts.net:7465"], relay: nil)
        let s = await ConnectionChecker.check(desktops: [a], network: .wifi, probe: p.probe, at: at)
        #expect(s.desktops["A"]?.direct == .reachable(endpoint: URL(string: "http://mac.tail1.ts.net:7465")!, latency: .milliseconds(38)))
        #expect(s.desktops["A"]?.viaTailnet == true)
        #expect(p.calls == ["health http://100.64.0.9:7465 A", "health http://mac.tail1.ts.net:7465 A"], "endpoints in order, first answer wins")
        #expect(s.checkedAt == at && s.network == .wifi)
    }

    @Test func withTailscaleOffOnlyDesktopsWithoutARelayAreProbed() async {
        let p = FakeProbes(.init(healthy: ["http://100.64.0.8:7465|B": .milliseconds(5)]))
        let a = desktop("A", endpoints: ["http://100.64.0.9:7465"], relay: "https://relay.example.dev")
        let b = desktop("B", endpoints: ["http://100.64.0.8:7465"], relay: nil)
        let s = await ConnectionChecker.check(desktops: [a, b], network: .wifi, probe: p.probe, usesTailscale: false, at: at)
        #expect(s.desktops["A"]?.direct == .off)
        #expect(s.desktops["B"]?.isReachableDirectly == true)
        #expect(p.calls.filter { $0.hasPrefix("health") } == ["health http://100.64.0.8:7465 B"])
    }

    @Test func tailscaleIsOnUntilTurnedOff() throws {
        let suite = "silo.tests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        #expect(TailscaleSetting.isOn(defaults))
        TailscaleSetting.set(false, in: defaults)
        #expect(!TailscaleSetting.isOn(defaults))
    }

    @Test func aDesktopThatDoesNotAnswerIsUnreachable() async {
        let p = FakeProbes()
        let a = desktop("A", endpoints: ["http://100.64.0.9:7465"], relay: nil)
        let b = desktop("B", endpoints: [], relay: nil)
        let s = await ConnectionChecker.check(desktops: [a, b], network: .cellular, probe: p.probe, at: at)
        #expect(s.desktops["A"]?.direct == .unreachable)
        #expect(s.desktops["B"]?.direct == .noEndpoints)
        #expect(s.desktops["A"]?.relay == .noRelay)
    }

    /// A LAN endpoint is direct, but not through the tailnet.
    @Test func anEndpointOutsideTailscaleIsNotViaTheTailnet() async {
        let p = FakeProbes(.init(healthy: ["http://192.168.1.5:7465|A": .milliseconds(3)]))
        let a = desktop("A", endpoints: ["http://192.168.1.5:7465"], relay: nil)
        let s = await ConnectionChecker.check(desktops: [a], network: .wifi, probe: p.probe, at: at)
        #expect(s.desktops["A"]?.direct == .reachable(endpoint: URL(string: "http://192.168.1.5:7465")!, latency: .milliseconds(3)))
        #expect(s.desktops["A"]?.viaTailnet == false)
    }

    @Test func eachRelayIsCheckedOnceAndAllMustAnswer() async {
        let p = FakeProbes(.init(relaysUp: ["https://r1.example"], presence: ["A": .connected, "B": .notConnected]))
        let ds = [desktop("A", endpoints: [], relay: "https://r1.example"),
                  desktop("B", endpoints: [], relay: "https://r1.example/"),
                  desktop("C", endpoints: [], relay: "https://r2.example")]
        let s = await ConnectionChecker.check(desktops: ds, network: .wifi, probe: p.probe, at: at)
        #expect(s.relays == [RelayHealth(url: URL(string: "https://r1.example")!, reachable: true),
                             RelayHealth(url: URL(string: "https://r2.example")!, reachable: false)])
        #expect(!s.relaysConnected, "r2 does not answer")
        #expect(p.calls.filter { $0.hasPrefix("relay ") }.count == 2)
        #expect(s.desktops["A"]?.relay == .connected)
        #expect(s.desktops["B"]?.relay == .notConnected)
        #expect(s.desktops["C"]?.relay == .relayDown, "no presence check through a relay that is down")
        #expect(!p.calls.contains { $0.hasPrefix("presence https://r2.example") })
    }

    @Test func relaysConnectedWhenEveryRelayAnswers() async {
        let p = FakeProbes(.init(relaysUp: ["https://r1.example"]))
        let s = await ConnectionChecker.check(desktops: [desktop("A", endpoints: [], relay: "https://r1.example")],
                                              network: .wifi, probe: p.probe, at: at)
        #expect(s.relaysConnected)
        #expect(s.desktops["A"]?.relay == .unknown, "the relay doesn't say (older relay)")
    }

    @Test func offlineChecksNothing() async {
        let p = FakeProbes(.init(healthy: ["http://100.64.0.9:7465|A": .milliseconds(1)], relaysUp: ["https://r1.example"]))
        let a = desktop("A", endpoints: ["http://100.64.0.9:7465"], relay: "https://r1.example")
        let s = await ConnectionChecker.check(desktops: [a], network: .offline, probe: p.probe, at: at)
        #expect(p.calls.isEmpty)
        #expect(!s.relaysConnected)
        #expect(s.desktops["A"]?.direct == .unreachable && s.desktops["A"]?.relay == .relayDown)
    }

    @Test func unconfirmedDesktopsAreLeftOut() async {
        let p = FakeProbes()
        let s = await ConnectionChecker.check(desktops: [desktop("A", endpoints: ["http://100.64.0.9:7465"], relay: "https://r1.example", confirmed: false)],
                                              network: .wifi, probe: p.probe, at: at)
        #expect(p.calls.isEmpty && s.desktops.isEmpty && s.relays.isEmpty)
        #expect(!s.relaysConnected)
    }
}

@Suite("Desktop activity (last seen)")
struct DesktopActivityTests {
    @Test func aRequestFromTheDesktopIsRecorded() throws {
        let f = try Fixture()
        let req = SignRequest(key: Data([1]), data: sshsigData("git"), expires: f.now + 60)
        _ = try f.processor.process(envelope: f.requestEnvelope(req))
        #expect(f.container.activity(desktopID: f.desktop.deviceID)?.lastRequest == Date(timeIntervalSince1970: TimeInterval(f.now)))
    }

    @Test func deliveriesAreRecordedWithTheirRoute() throws {
        let f = try Fixture()
        let id = f.desktop.deviceID
        f.container.recordDelivery(desktopID: id, viaRelay: true, at: Date(timeIntervalSince1970: 10))
        #expect(f.container.activity(desktopID: id) == DesktopActivity(lastDelivery: Date(timeIntervalSince1970: 10), lastDeliveryViaRelay: true))
        f.container.recordDelivery(desktopID: id, viaRelay: false, at: Date(timeIntervalSince1970: 20))
        f.container.recordRequest(desktopID: id, at: Date(timeIntervalSince1970: 15))
        #expect(f.container.activity(desktopID: id) == DesktopActivity(lastRequest: Date(timeIntervalSince1970: 15),
                                                                       lastDelivery: Date(timeIntervalSince1970: 20), lastDeliveryViaRelay: false))
        #expect(f.container.activities().keys.sorted() == [id])
    }

    @Test func forgettingTheDesktopForgetsItsActivity() throws {
        let f = try Fixture()
        let id = f.desktop.deviceID
        f.container.recordRequest(desktopID: id, at: Date(timeIntervalSince1970: 5))
        _ = f.container.unpair(desktopID: id)
        #expect(f.container.activity(desktopID: id) == nil)
    }
}
