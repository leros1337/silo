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

    @Test func knownHosts() {
        #expect(KnownHosts.name(forFingerprint: "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM") == "github.com")
        #expect(KnownHosts.name(forFingerprint: "SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw") == "gitlab.com")
        #expect(KnownHosts.name(forFingerprint: "SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0") == "bitbucket.org")
        // The vector host key is not a known host.
        #expect(KnownHosts.name(forFingerprint: "SHA256:qUSxPldadgdLEgPUF7mQ4Ue44ovhvbR30M/67dOb0Wc") == nil)
    }
}
