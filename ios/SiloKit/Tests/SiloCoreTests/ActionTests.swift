import Foundation
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

@Suite("Actions (§4.1.1)")
struct ActionTests {
    let key = Data([1, 2, 3])
    let githubFP = "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM"

    func action(user: String = "deploy", hostKey: String? = nil, via: String = "ssh", argv: [String] = ["git", "-C", "/srv/app", "pull", "--ff-only"],
                dir: String? = nil, name: String = "prod-pull") -> SignRequest.Action {
        SignRequest.Action(name: name, via: via, host: "prod", user: user, hostKey: hostKey ?? githubFP, argv: argv, dir: dir,
                           caller: .init(pid: 7, name: "silo-agent", chain: ["silo-agent", "claude", "zsh"]))
    }

    func pending(user: String = "deploy", hostbound: Data? = githubHostKey, bound: Data? = nil, data: Data? = nil,
                 action: SignRequest.Action?) -> PendingRequest {
        let ctx = SignRequest.Context(desktop: "mac-studio", sessionBind: bound.map { .init(hostKey: $0, forwarded: false) }, action: action)
        return PendingRequest(id: "r", desktopID: "d", desktopName: "mac-studio", receivedAt: 0,
                              request: SignRequest(key: key, data: data ?? userauthData(user: user, key: key, hostKey: hostbound),
                                                   expires: 60, ctx: ctx))
    }

    @Test func decodesTheActionFromTheWire() throws {
        let json = """
        {"key":"AQID","data":"","flags":0,"expires":60,"ctx":{"desktop":"m","action":{"name":"silo-pull","via":"git",
        "host":"github.com","user":"git","host_key":"\(githubFP)","argv":["git","pull"],"dir":"/Users/a/silo",
        "caller":{"pid":4,"name":"silo-agent","chain":["silo-agent","claude"]}}},"reply":{"endpoints":[],"relay":true}}
        """
        let req = try JSONDecoder().decode(SignRequest.self, from: Data(json.utf8))
        let a = try #require(req.ctx?.action)
        #expect(a.name == "silo-pull" && a.via == "git" && a.hostKey == githubFP && a.dir == "/Users/a/silo" && a.argv == ["git", "pull"])
        #expect(a.caller?.chain == ["silo-agent", "claude"])
        #expect(req.ctx?.actionUnreadable == false)
    }

    @Test func anUnreadableActionDoesNotLoseTheRequest() throws {
        let json = #"{"key":"AQID","data":"","flags":0,"expires":60,"ctx":{"action":{"name":5}}}"#
        let req = try JSONDecoder().decode(SignRequest.self, from: Data(json.utf8))
        #expect(req.ctx?.action == nil)
        #expect(req.ctx?.actionUnreadable == true)
        let s = RequestDescriber.describe(PendingRequest(id: "r", desktopID: "d", desktopName: "m", receivedAt: 0, request: req), keys: [])
        #expect(s.action == nil && s.warning != nil)
    }

    @Test func shownWhenItMatchesTheLogin() {
        let s = RequestDescriber.describe(pending(action: action()), keys: [])
        let a = try! #require(s.action)
        #expect(s.title == "Run prod-pull")
        #expect(a.command == "git -C /srv/app pull --ff-only")
        #expect(a.host == "prod" && a.user == "deploy" && a.caller == "silo-agent ← claude ← zsh")
        #expect(s.detail.contains("git -C /srv/app pull --ff-only") && s.detail.contains("prod"))
        #expect(s.warning == nil)
        #expect(s.hostName == "github.com", "the login itself is still described")
    }

    @Test func gitActionsNameTheRepository() {
        let s = RequestDescriber.describe(pending(action: action(via: "git", argv: ["git", "pull", "--ff-only"], dir: "/Users/a/silo")), keys: [])
        #expect(s.action?.dir == "/Users/a/silo")
        #expect(s.detail.contains("/Users/a/silo"))
    }

    @Test func matchesASessionBindHostKeyToo() {
        let s = RequestDescriber.describe(pending(hostbound: nil, bound: githubHostKey, action: action()), keys: [])
        #expect(s.action != nil)
    }

    @Test(arguments: ["user", "hostKey", "noHost", "notALogin", "badName", "badVia", "noArgv", "dirOnSSH"])
    func hiddenWhenItDoesNotMatch(_ what: String) {
        var p: PendingRequest
        switch what {
        case "user": p = pending(user: "root", action: action())
        case "hostKey": p = pending(action: action(hostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        case "noHost": p = pending(hostbound: nil, action: action())
        case "notALogin": p = pending(data: sshsigData("git"), action: action())
        case "badName": p = pending(action: action(name: "Has Space"))
        case "badVia": p = pending(action: action(via: "local"))
        case "noArgv": p = pending(action: action(argv: []))
        default: p = pending(action: action(dir: "/tmp"))
        }
        let s = RequestDescriber.describe(p, keys: [])
        #expect(s.action == nil, "\(what)")
        #expect(s.warning?.contains("prod-pull") == true || s.warning?.contains("Has Space") == true, "\(what): \(s.warning ?? "-")")
        #expect(!s.title.hasPrefix("Run"))
    }

    @Test func controlAndFormatCharactersAreShownEscaped() {
        let s = RequestDescriber.describe(pending(action: action(argv: ["sh", "-c", "true\nrm -rf /srv\u{202E}gpj.txt", "\u{200B}"])), keys: [])
        let cmd = try! #require(s.action?.command)
        #expect(!cmd.contains("\n") && !cmd.contains("\u{202E}") && !cmd.contains("\u{200B}"))
        #expect(cmd.contains("\\n") && cmd.contains("\\u{202E}") && cmd.contains("\\u{200B}"))
        #expect(cmd.contains("rm -rf /srv"))
    }

    @Test func quotingMatchesTheDesktop() throws {
        let v = try Vectors.json("action.json")
        let cases = try #require(v["quoting"] as? [[String: Any]])
        #expect(!cases.isEmpty)
        for c in cases {
            let argv = c["argv"] as! [String]
            #expect(ActionText.shellJoin(argv) == c["command"] as! String, "\(argv)")
        }
    }

    @Test func notificationShowsTheCommand() {
        let s = RequestDescriber.describe(pending(action: action()), keys: [])
        #expect(NotificationText.title(s).hasPrefix("Run prod-pull · mac-studio"))
        let body = NotificationText.body(s)
        #expect(body.contains("git -C /srv/app pull --ff-only") && body.contains("silo-agent ← claude ← zsh"))
    }

    @Test func pairingMessagesAnnounceTheFeature() throws {
        let phone = PhoneRecord(id: "p", name: "n", kem: B64(Data([4])), sig: B64(Data([5])))
        for body in [try JSONEncoder.silo.encode(PhoneUpdate(phone: phone, keys: [])),
                     try JSONEncoder.silo.encode(PairConfirm(secret: B64(Data([1])), phone: phone, keys: []))] {
            let obj = try JSONSerialization.jsonObject(with: body) as! [String: Any]
            #expect(obj["features"] as? [String] == ["action"])
        }
        #expect(PhoneFeature.supported == ["action"])
    }
}

@Suite("Feature announcement")
struct FeatureAnnouncementTests {
    @Test func desktopsPairedBeforeTheUpdateAreToldOnce() throws {
        let f = try Fixture()
        var d = try #require(f.container.desktops.load().first)
        #expect(d.needsFeatureAnnouncement, "paired by an older app: not told yet")
        f.container.markFeaturesAnnounced(desktopID: d.id)
        d = try #require(f.container.desktops.load().first)
        #expect(!d.needsFeatureAnnouncement)
        #expect(d.announcedFeatures == PhoneFeature.supported)
    }

    @Test func newPairingsAnnounceInPairConfirm() throws {
        let f = try Fixture()
        let invite = PairingInvite(id: f.desktop.deviceID, name: "m", os: nil, kem: B64(f.desktop.kemPublicKey),
                                   sig: B64(f.desktop.signingPublicKey), endpoints: [], relay: nil, secret: B64(Data(count: 16)), exp: f.now + 60)
        var d = DesktopRecord(invite: invite, pairedAt: Date())
        #expect(!d.needsFeatureAnnouncement, "unconfirmed, and pair_confirm carries the features")
        d.confirmed = true
        #expect(!d.needsFeatureAnnouncement)
    }
}
