import Foundation
import Testing
@testable import SiloSSH

@Suite("Data classification (§7)")
struct ClassificationTests {
    @Test func vectors() throws {
        let file = try Vectors.json("ssh.json")
        for case let v as [String: Any] in file["data"] as! [Any] {
            let name = v["name"] as! String
            let expected = v["expected"] as! [String: Any]
            let c = DataClassifier.classify(b64u(v["data"] as! String))
            switch expected["kind"] as! String {
            case "sshsig":
                guard case let .sshsig(sig) = c else { Issue.record("\(name): \(c)"); continue }
                #expect(sig.namespace == expected["namespace"] as? String, "\(name)")
                #expect(sig.hashAlgorithm == expected["hash_algorithm"] as? String, "\(name)")
            case "userauth":
                guard case let .userAuth(ua) = c else { Issue.record("\(name): \(c)"); continue }
                #expect(ua.user == expected["user"] as? String, "\(name)")
                #expect(ua.service == expected["service"] as? String, "\(name)")
                #expect(ua.hostBound == (expected["host_bound"] as? Bool ?? false), "\(name)")
                #expect(ua.key == b64u(expected["key"] as! String), "\(name)")
                #expect(ua.hostKey == (expected["host_key"] as? String).map(b64u), "\(name)")
            case "pam":
                guard case let .pam(p) = c else { Issue.record("\(name): \(c)"); continue }
                let want = expected["pam"] as! [String: Any]
                #expect(p.user == want["user"] as? String && p.requestingUser == want["requesting_user"] as? String, "\(name)")
                #expect(p.service == want["service"] as? String && p.host == want["host"] as? String, "\(name)")
                #expect(p.directory == want["dir"] as? String ?? "" && p.command == want["command"] as? [String] ?? [], "\(name)")
                #expect(p.time == want["time"] as? UInt64 && p.key == b64u(expected["key"] as! String), "\(name)")
                #expect(!p.commandMayBeCut, "\(name)")
            default:
                #expect(c == .unknown, "\(name)")
            }
        }
    }

    // MARK: edge cases

    private func sshsig(ns: String, reserved: Data = Data(), alg: String = "sha512", hash: Data = Data(repeating: 1, count: 64)) -> Data {
        var d = Data("SSHSIG".utf8)
        d += ns.lengthAndData; d += reserved.lengthAndData; d += alg.lengthAndData; d += hash.lengthAndData
        return d
    }

    private func userauth(method: String = "publickey", hasSig: UInt8 = 1, hostKey: Data? = nil, trailing: Data = Data()) -> Data {
        var d = Data(repeating: 7, count: 32).lengthAndData
        d.append(50)
        d += "git".lengthAndData; d += "ssh-connection".lengthAndData; d += method.lengthAndData
        d.append(hasSig)
        d += "ecdsa-sha2-nistp256".lengthAndData
        d += Data([1, 2, 3]).lengthAndData
        if let hostKey { d += hostKey.lengthAndData }
        return d + trailing
    }

    @Test func sshsigEdgeCases() {
        #expect(DataClassifier.classify(sshsig(ns: "git")) == .sshsig(.init(namespace: "git", hashAlgorithm: "sha512")))
        #expect(DataClassifier.classify(sshsig(ns: "")) == .unknown, "empty namespace")
        #expect(DataClassifier.classify(sshsig(ns: "git") + Data([0])) == .unknown, "trailing bytes")
        #expect(DataClassifier.classify(sshsig(ns: "git").dropLast()) == .unknown, "truncated")
        #expect(DataClassifier.classify(Data("SSHSIG".utf8)) == .unknown, "magic only")
        #expect(DataClassifier.classify(Data("SSHSIX".utf8) + sshsig(ns: "git").dropFirst(6)) == .unknown, "bad magic")
    }

    @Test func userauthEdgeCases() {
        guard case .userAuth = DataClassifier.classify(userauth()) else { Issue.record("baseline"); return }
        #expect(DataClassifier.classify(userauth(hasSig: 0)) == .unknown, "has-signature FALSE")
        #expect(DataClassifier.classify(userauth(method: "password")) == .unknown, "unknown method")
        #expect(DataClassifier.classify(userauth(method: "publickey-hostbound-v00@openssh.com")) == .unknown, "hostbound without host key")
        #expect(DataClassifier.classify(userauth(trailing: Data([0]))) == .unknown, "trailing bytes")
        #expect(DataClassifier.classify(userauth(hostKey: Data([9]))) == .unknown, "host key on plain publickey")
        var wrongMsg = userauth(); wrongMsg[36] = 51
        #expect(DataClassifier.classify(wrongMsg) == .unknown, "message type != 50")
        #expect(DataClassifier.classify(Data()) == .unknown)
        #expect(DataClassifier.classify(Data([0xff, 0xff, 0xff, 0xff])) == .unknown)
    }

    private func pamRequest(version: UInt32 = 101, cookie: Int = 32, user: String = "alice", host: Data = Data("web1".utf8),
                            args: [Data] = [Data("sudo".utf8), Data("ls".utf8)], count: UInt32? = nil, trailing: Data = Data()) -> Data {
        func u32(_ v: UInt32) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
        let command = args.isEmpty && count == nil ? Data() : args.reduce(u32(count ?? UInt32(args.count))) { $0 + $1.lengthAndData }
        var d = u32(version) + Data(repeating: 7, count: cookie).lengthAndData
        d += user.lengthAndData + "alice".lengthAndData + "sudo".lengthAndData + "/tmp".lengthAndData
        d += command.lengthAndData + host.lengthAndData + u32(0) + u32(5)
        return d + trailing
    }

    private func pam(_ request: Data? = nil, type: UInt8 = 54, user: String = "alice", service: String = "pam_ssh_agent_auth",
                     hasSig: UInt8 = 1, trailing: Data = Data()) -> Data {
        var d = (request ?? pamRequest()).lengthAndData
        d.append(type)
        d += user.lengthAndData + service.lengthAndData + "publickey".lengthAndData
        d.append(hasSig)
        return d + "ssh-ed25519".lengthAndData + Data([1, 2, 3]).lengthAndData + trailing
    }

    @Test func pamEdgeCases() {
        guard case let .pam(ok) = DataClassifier.classify(pam()) else { Issue.record("baseline"); return }
        #expect(ok.command == ["sudo", "ls"] && ok.host == "web1" && ok.time == 5 && ok.key == Data([1, 2, 3]))
        #expect(DataClassifier.classify(pam(type: 55)) == .unknown, "message type != 54")
        #expect(DataClassifier.classify(pam(user: "mallory")) == .unknown, "outer and inner requesting user differ")
        #expect(DataClassifier.classify(pam(service: "ssh-connection")) == .unknown)
        #expect(DataClassifier.classify(pam(hasSig: 0)) == .unknown)
        #expect(DataClassifier.classify(pam(trailing: Data([0]))) == .unknown, "trailing bytes")
        #expect(DataClassifier.classify(pam().dropLast()) == .unknown, "truncated")
        #expect(DataClassifier.classify(pam(pamRequest(version: 102))) == .unknown, "another version")
        #expect(DataClassifier.classify(pam(pamRequest(cookie: 15))) == .unknown, "short cookie")
        #expect(DataClassifier.classify(pam(pamRequest(host: Data([0xff])))) == .unknown, "host isn't UTF-8")
        #expect(DataClassifier.classify(pam(pamRequest(count: 3))) == .unknown, "too few arguments")
        #expect(DataClassifier.classify(pam(pamRequest(count: 1))) == .unknown, "too many arguments")
        #expect(DataClassifier.classify(pam(pamRequest(args: [], count: 0))) == .unknown, "empty count")
        #expect(DataClassifier.classify(pam(pamRequest(count: .max))) == .unknown, "huge count")
        #expect(DataClassifier.classify(pam(pamRequest(trailing: Data([0])))) == .unknown, "trailing bytes inside")
        #expect(DataClassifier.classify(pamRequest()) == .unknown, "inner data alone")
    }

    /// `pam_ssh_agent_auth` keeps 256 bytes of an argument and 255 arguments.
    @Test func pamCommandsThatMayBeCut() {
        func cut(_ args: [Data]) -> Bool? {
            if case let .pam(p) = DataClassifier.classify(pam(pamRequest(args: args))) { p.commandMayBeCut } else { nil }
        }
        let a = Data("a".utf8)
        #expect(cut([]) == false)
        #expect(cut([a, Data(repeating: 97, count: 255)]) == false)
        #expect(cut([a, Data(repeating: 97, count: 256)]) == true)
        #expect(cut([a, Data(repeating: 97, count: 300)]) == false, "pam_rssh doesn't cut")
        #expect(cut(Array(repeating: a, count: 254)) == false)
        #expect(cut(Array(repeating: a, count: 255)) == true)
        #expect(cut([Data(repeating: 97, count: 255) + Data([0xc3])]) == true, "cut inside a character")
    }

    @Test func knownHosts() {
        #expect(KnownHosts.name(forFingerprint: "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM") == "github.com")
        #expect(KnownHosts.name(forFingerprint: "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw") == "gitlab.com")
        #expect(KnownHosts.name(forFingerprint: "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0") == "bitbucket.org")
        // The vector host key is not a known host.
        #expect(KnownHosts.name(forFingerprint: "SHA256:qUSxPldadgdLEgPUF7mQ4Ue44ovhvbR30M/67dOb0Wc") == nil)
    }
}
