import Foundation
import Testing
import SiloKeys
import SiloProtocol
import SiloSSH
@testable import SiloCore

@Suite("Names for servers")
struct HostNameTests {
    let c: AppGroupContainer
    let a = "SHA256:aaa", b = "SHA256:bbb"
    static let github = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"

    init() throws { c = try Fixture().container }
    var stored: [NamedHost] { c.hostNames().named }

    @Test func severalKeysShareAName() throws {
        try c.nameHost(fingerprint: a, "  web1\n")
        try c.nameHost(fingerprint: b, "Web1")
        #expect(stored.count == 1 && stored[0].name == "web1" && stored[0].fingerprints == [a, b])
        #expect(c.hostNames().name(for: b) == "web1" && c.hostNames().name(for: "SHA256:x") == nil)
        try c.nameHost(fingerprint: b, "web1")
        #expect(stored[0].fingerprints == [a, b], "naming it again changes nothing")
    }

    @Test func aKeyHasOneName() throws {
        try c.nameHost(fingerprint: a, "web1")
        try c.nameHost(fingerprint: a, "web2")
        #expect(stored.map(\.name) == ["web2"], "a server without keys is forgotten")
        try c.nameHost(fingerprint: a, " ")
        #expect(stored.isEmpty)
    }

    @Test func renameAndRemove() throws {
        try c.nameHost(fingerprint: a, "web1")
        try c.nameHost(fingerprint: b, "db")
        #expect(stored.map(\.name) == ["db", "web1"], "sorted")
        let db = stored[0].id
        try c.renameHost(id: db, to: "")
        #expect(stored[0].name == "db")
        try c.renameHost(id: db, to: "DB")
        #expect(stored[0].name == "DB")
        try c.renameHost(id: db, to: "web1")
        #expect(stored.count == 1 && Set(stored[0].fingerprints) == [a, b], "joined")
        try c.removeHostKey(fingerprint: a)
        #expect(stored[0].fingerprints == [b])
        try c.removeHost(id: stored[0].id)
        #expect(stored.isEmpty)
    }

    @Test func builtInServersKeepTheirNames() throws {
        #expect(throws: HostNameError.reserved) { try c.nameHost(fingerprint: Self.github, "mine") }
        #expect(throws: HostNameError.reserved) { try c.nameHost(fingerprint: a, " GitHub.com") }
        #expect(throws: HostNameError.reserved) { try c.nameHost(fingerprint: a, "github\u{200B}.com") }
        try c.nameHost(fingerprint: a, "web1")
        #expect(throws: HostNameError.reserved) { try c.renameHost(id: stored[0].id, to: "gitlab.com") }
        #expect(HostNames([NamedHost(id: "x", name: "evil", fingerprints: [Self.github])]).name(for: Self.github) == "github.com")
        #expect(!HostNameError.reserved.message.isEmpty)
    }

    @Test func namesAreCleaned() {
        #expect(AppGroupContainer.cleanHostName(" a\nb\u{202E}c ") == "a bc")
        #expect(AppGroupContainer.cleanHostName(String(repeating: "x", count: 100)).count == AppGroupContainer.hostNameLimit)
    }

    @Test func requestsShowTheNameButKeepTheirKind() throws {
        let host = boundHosts[0].key, fp = SSHFingerprint.sha256(host)
        try c.nameHost(fingerprint: fp, "web1")
        func summary(_ hosts: HostNames) -> RequestSummary {
            let r = SignRequest(key: Data([1]), data: userauthData(user: "root", key: Data([1]), hostKey: host), expires: 60)
            return RequestDescriber.describe(PendingRequest(id: "r", desktopID: "d", desktopName: "m", receivedAt: 0, request: r), keys: [], hosts: hosts)
        }
        let s = summary(c.hostNames())
        #expect(s.detail == "as root to web1" && s.hostName == "web1" && s.hostFingerprint == fp && !s.hostIsBuiltIn)
        #expect(s.kind == .login, "a named server isn't a Git server")
        #expect(NotificationText.body(s).contains("web1"))
        #expect(summary(HostNames()).detail.contains(fp))
        let scope = TimedScope.login(user: "root", hostKey: fp)
        #expect(scope.detail(c.hostNames()) == "as root to web1" && scope.detail().contains(fp) && scope.kind == .login)
    }
}

@Suite("Sudo requests from a server")
struct ServerApprovalTests {
    static func data(user: String = "alice", by: String = "alice", service: String = "sudo", dir: String = "/home/alice",
                     args: [String] = ["sudo", "systemctl", "restart", "nginx"], host: String = "web1", key: Data = Data([1])) -> Data {
        func u32(_ v: Int) -> Data { withUnsafeBytes(of: UInt32(v).bigEndian) { Data($0) } }
        let command = args.isEmpty ? Data() : args.reduce(u32(args.count)) { $0 + $1.lengthAndData }
        var r = u32(101) + Data(repeating: 7, count: 32).lengthAndData + user.lengthAndData + by.lengthAndData
        r += service.lengthAndData + dir.lengthAndData + command.lengthAndData + host.lengthAndData + u32(0) + u32(5)
        var d = r.lengthAndData + Data([54]) + by.lengthAndData + "pam_ssh_agent_auth".lengthAndData
        d += "publickey".lengthAndData + Data([1]) + "ssh-ed25519".lengthAndData + key.lengthAndData
        return d
    }

    func request(_ data: Data, ctx: SignRequest.Context? = nil) -> SignRequest { SignRequest(key: Data([1]), data: data, expires: 60, ctx: ctx) }
    func summary(_ data: Data, ctx: SignRequest.Context? = nil, hosts: HostNames = HostNames()) -> RequestSummary {
        RequestDescriber.describe(PendingRequest(id: "r", desktopID: "d", desktopName: "m", receivedAt: 0, request: request(data, ctx: ctx)),
                                  keys: [], hosts: hosts)
    }

    @Test func showsCommandAndServer() throws {
        let s = summary(Self.data())
        let a = try #require(s.server)
        #expect(s.title == "sudo" && s.kind == .serverApproval && s.warning == nil)
        #expect(s.detail == "on web1 by alice: sudo systemctl restart nginx")
        #expect(a.command == "sudo systemctl restart nginx" && a.host == "web1" && a.requestedBy == "alice" && a.directory == "/home/alice")
        #expect(a.account == nil && a.via == nil)
        #expect(!s.detail.contains("root"), "the data doesn't say who the command runs as")
        #expect(summary(Self.data(user: "root", service: "su")).server?.account == "root")
        #expect(summary(Self.data(service: "su")).title == "su")
    }

    @Test func theCommandCantHideOrImitateAnything() throws {
        let s = summary(Self.data(args: ["sudo", "sh", "-c", "rm -rf /\u{202E}\n on web2 by bob"], host: "web1\nweb2"))
        #expect(s.detail == #"on web1\nweb2 by alice: sudo sh -c 'rm -rf /\u{202E}\n on web2 by bob'"#)
    }

    @Test func warns() {
        #expect(summary(Self.data(args: [])).warning != nil && summary(Self.data(args: [])).server?.command == nil)
        #expect(summary(Self.data(args: ["sudo", String(repeating: "x", count: 256)])).warning != nil)
        #expect(summary(Self.data(key: Data([2]))).warning != nil, "another key")
    }

    @Test func namesTheServerTheAgentWasForwardedTo() {
        let host = boundHosts[0].key, fp = SSHFingerprint.sha256(host)
        let ctx = SignRequest.Context(sessionBind: .init(hostKey: host, forwarded: true))
        #expect(summary(Self.data(), ctx: ctx).server?.via == fp)
        let named = HostNames([NamedHost(id: "x", name: "Bastion", fingerprints: [fp])])
        let s = summary(Self.data(), ctx: ctx, hosts: named)
        #expect(s.server?.via == "Bastion" && s.forwarded && s.hostName == nil, "it isn't proof of where sudo runs")
    }

    @Test func neverApprovedForATime() {
        for ctx in [nil, SignRequest.Context(local: true), .init(sessionBind: .init(hostKey: boundHosts[0].key, forwarded: true), local: true)] {
            guard case .failure(.serverApproval) = TimedApproval.scope(of: request(Self.data(), ctx: ctx)) else {
                Issue.record("\(String(describing: ctx))"); continue
            }
        }
    }
}
