import Foundation
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

@Suite("Request kinds")
struct RequestKindTests {
    func kind(_ data: Data, action: SignRequest.Action? = nil) -> RequestKind {
        let r = SignRequest(key: Data([1]), data: data, expires: 60, ctx: .init(action: action))
        return RequestDescriber.describe(PendingRequest(id: "r", desktopID: "d", desktopName: "m", receivedAt: 0, request: r), keys: []).kind
    }

    @Test func comeFromTheSignedData() {
        let k = Data([1])
        #expect(kind(sshsigData("git")) == .gitSigning)
        #expect(kind(sshsigData("file")) == .fileSignature)
        #expect(kind(userauthData(user: "git", key: k, hostKey: nil)) == .gitServer)
        #expect(kind(userauthData(user: "me", key: k, hostKey: githubHostKey)) == .gitServer, "known by its host key")
        #expect(kind(userauthData(user: "root", key: k, hostKey: boundHosts[0].key)) == .login)
        #expect(kind(userauthData(user: "root", key: k, hostKey: nil)) == .login)
        #expect(kind(Data("whatever".utf8)) == .unknown)
    }

    @Test func aCommandMustMatchItsLogin() {
        let data = userauthData(user: "root", key: Data([1]), hostKey: boundHosts[0].key)
        func action(_ user: String) -> SignRequest.Action {
            .init(name: "pull", via: "ssh", host: "prod", user: user, hostKey: SSHFingerprint.sha256(boundHosts[0].key), argv: ["uptime"], dir: nil, caller: nil)
        }
        #expect(kind(data, action: action("root")) == .command)
        #expect(kind(data, action: action("other")) == .login)
        #expect(kind(sshsigData("git"), action: action("root")) == .gitSigning)
    }

    @Test func timedScopesHaveTheSameKinds() {
        #expect(TimedScope.gitSigning.kind == .gitSigning)
        #expect(TimedScope.login(user: "git", hostKey: "SHA256:x").kind == .gitServer)
        #expect(TimedScope.login(user: "root", hostKey: "SHA256:x").kind == .login)
    }

    @Test func historyFromOlderBuildsStillReads() throws {
        let old = #"{"id":"a","at":1,"title":"Git signing","detail":"d","desktopName":"m","keyName":"k"}"#
        #expect(try JSONDecoder().decode(AutoSignature.self, from: Data(old.utf8)).kind == nil)
    }
}

@Suite("Custom computer names")
struct CustomNameTests {
    let f: Fixture
    var id: String { f.desktop.deviceID }
    var stored: DesktopRecord { f.container.desktops.load().first { $0.id == id }! }
    init() throws { f = try Fixture() }

    @Test func renameTrimsLimitsAndResets() throws {
        try f.container.renameDesktop(id: id, to: "  Work\nMac ")
        #expect(stored.displayName == "Work Mac" && stored.name == "mac-studio")
        try f.container.renameDesktop(id: id, to: String(repeating: "x", count: 100))
        #expect(stored.displayName.count == AppGroupContainer.desktopNameLimit)
        for reset in ["", "  \n", "mac-studio"] {
            try f.container.renameDesktop(id: id, to: "Work")
            try f.container.renameDesktop(id: id, to: reset)
            #expect(stored.customName == nil && stored.displayName == "mac-studio")
        }
        try f.container.renameDesktop(id: "gone", to: "x")
        #expect(f.container.desktops.load().count == 1)
    }

    @Test func recordsFromOlderBuildsStillRead() throws {
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(stored)) as? [String: Any])
        json["customName"] = nil
        let d = try JSONDecoder().decode(DesktopRecord.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(d.displayName == "mac-studio")
    }

    /// The extension and the app's relay sync write records they read earlier.
    @Test func backgroundUpdatesKeepTheName() throws {
        var stale = stored
        try f.container.renameDesktop(id: id, to: "Work Mac")
        stale.endpoints = ["http://100.64.0.9:7465"]
        try f.container.replaceDesktop(stale)
        #expect(stored.displayName == "Work Mac" && stored.endpoints == stale.endpoints)
        try f.container.renameDesktop(id: id, to: "")
        var named = stale; named.customName = "Work Mac"
        try f.container.replaceDesktop(named)
        #expect(stored.customName == nil, "a removed name doesn't come back")
    }

    @Test func pairingAgainKeepsTheNameUnpairingForgetsIt() throws {
        try f.container.renameDesktop(id: id, to: "Work Mac")
        try f.container.saveDesktop(f.desktopRecord)
        #expect(stored.displayName == "Work Mac")
        f.container.removeDesktop(id: id)
        try f.container.saveDesktop(f.desktopRecord)
        #expect(stored.customName == nil)
    }

    @Test func requestsShowItWithoutAFalseWarning() throws {
        try f.container.renameDesktop(id: id, to: "Work Mac")
        func summary(_ reported: String) -> RequestSummary {
            let r = SignRequest(key: Data([1]), data: sshsigData("git"), expires: 60, ctx: .init(desktop: reported))
            return RequestDescriber.describe(PendingRequest(id: "r", desktopID: id, desktopName: "mac-studio", receivedAt: 0, request: r), keys: [], desktop: stored)
        }
        let s = summary("mac-studio")
        #expect(s.desktopName == "Work Mac" && s.desktopOriginalName == "mac-studio" && s.reportedNameMismatch == nil)
        #expect(NotificationText.title(s).contains("Work Mac"))
        #expect(summary("Work Mac").reportedNameMismatch == "Work Mac", "a desktop doesn't know the user's name for it")
        #expect(summary("evil").reportedNameMismatch == "evil")
    }

    @Test func timedApprovalsFollowARename() throws {
        let key = try f.keyStore.create(name: "T", policy: .timed)
        let clock = TestClock(f.now).clock
        let p = PendingRequest(id: "r", desktopID: id, desktopName: "mac-studio", receivedAt: f.now,
                               request: SignRequest(key: key.blob, data: sshsigData("git"), expires: f.now + 60, ctx: .init(local: true)))
        try f.container.startTimedApproval(for: p, key: key, seconds: 300, clock: clock)
        try f.container.renameDesktop(id: id, to: "Work Mac")
        #expect(f.container.timedGrants(clock: clock).map(\.desktopName) == ["Work Mac"])
        #expect(NotificationText.autoTitle(f.container.timedGrants(clock: clock)[0]).contains("Work Mac"))
    }
}
