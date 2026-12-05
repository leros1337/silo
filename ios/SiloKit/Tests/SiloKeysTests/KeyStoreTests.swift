import CryptoKit
import Foundation
import Security
import Testing
import SiloProtocol
import SiloSSH
@testable import SiloKeys

@Suite("SSH key store (software backend)")
struct KeyStoreTests {
    let storage = InMemorySecretStorage()
    var store: KeychainSSHKeyStore { KeychainSSHKeyStore(storage: storage, backend: SoftwareSigningBackend()) }

    @Test func createListSignDelete() throws {
        let created = try store.create(name: "GitHub", policy: .biometry)
        #expect(created.name == "GitHub" && created.policy == .biometry)
        #expect(created.publicKey.count == 65)
        // A fresh store over the same storage sees the key (metadata persisted).
        let listed = try KeychainSSHKeyStore(storage: storage, backend: SoftwareSigningBackend()).list()
        #expect(listed == [created])

        let data = Data("SSHSIG test".utf8)
        let raw = try store.sign(data, keyID: created.id, context: nil)
        let blob = try SSHSignature.blob(rawRS: raw)
        #expect(try SSHSignature.verify(blob: blob, data: data, key: created.sshPublicKey))

        try store.delete(id: created.id)
        #expect(try store.list().isEmpty)
        #expect(throws: KeyStoreError.notFound) { try store.sign(data, keyID: created.id, context: nil) }
    }

    @Test func listIsSortedByCreation() throws {
        let a = try store.create(name: "A", policy: .presence)
        let b = try store.create(name: "B", policy: .biometry)
        #expect(try store.list().map(\.id) == [a.id, b.id])
    }

    @Test func keyRecordForProtocol() throws {
        let k = try store.create(name: "Work", policy: .presence)
        #expect(k.record == KeyRecord(name: "Work", blob: B64(k.sshPublicKey.blob), policy: "presence"))
    }

    @Test func rejectsEmptyName() {
        #expect(throws: KeyStoreError.invalidName) { try store.create(name: "  ", policy: .presence) }
    }

    @Test func accessControlFlagsPerPolicy() {
        #expect(SecureEnclaveSigningBackend.flags(for: .biometry) == [.privateKeyUsage, .biometryCurrentSet])
        #expect(SecureEnclaveSigningBackend.flags(for: .presence) == [.privateKeyUsage])
    }
}

@Suite("Transport identity store")
struct TransportIdentityStoreTests {
    @Test func createsOnceThenReloads() throws {
        let storage = InMemorySecretStorage()
        let a = try TransportIdentityStore(storage: storage, preferSecureEnclave: false).loadOrCreate()
        let b = try TransportIdentityStore(storage: storage, preferSecureEnclave: false).loadOrCreate()
        #expect(a.deviceID == b.deviceID)
        #expect(a.kemPublicKey == b.kemPublicKey)

        // The identity works end to end with the envelope code.
        let desktop = SoftwareTransportIdentity.generate()
        let env = try EnvelopeCrypto.seal(Data("hi".utf8), kind: .signRequest, id: "x", from: desktop, to: b.peer, now: 100)
        #expect(try EnvelopeCrypto.open(env, as: b, from: desktop.peer, now: 100, replay: nil) == Data("hi".utf8))
    }

    @Test func resetCreatesNewIdentity() throws {
        let storage = InMemorySecretStorage()
        let store = TransportIdentityStore(storage: storage, preferSecureEnclave: false)
        let a = try store.loadOrCreate()
        try store.reset()
        #expect(try store.loadOrCreate().deviceID != a.deviceID)
    }
}

@Suite("ML-DSA-87 keys and metadata migration")
struct MLDSAKeyStoreTests {
    @Test func mldsaKeyCreateSignVerify() throws {
        guard #available(macOS 26, iOS 26, *) else { return }
        let store = KeychainSSHKeyStore(storage: InMemorySecretStorage(), backend: SoftwareSigningBackend())
        let key = try store.create(name: "PQ", policy: .biometry, algorithm: .mldsa87)
        #expect(key.algorithm == .mldsa87)
        #expect(key.publicKey.count == 2592)
        #expect(key.sshPublicKey.algorithm == .mldsa87)
        #expect(key.authorizedKeysLine.hasPrefix("ssh-mldsa-87 "))
        #expect(try store.list() == [key])
        let data = Data("SSHSIG pq".utf8)
        let sig = try store.sign(data, keyID: key.id, context: nil)
        let blob = try SSHSignature.blob(algorithm: .mldsa87, signature: sig)
        #expect(try SSHSignature.verify(blob: blob, data: data, key: key.sshPublicKey))
        #expect(key.record.blob.data == key.sshPublicKey.blob)
    }

    @Test func supportedAlgorithmsFollowOSVersion() {
        if #available(macOS 26, iOS 26, *) {
            #expect(SSHKeyAlgorithm.supported == [.ecdsaP256, .mldsa87])
        } else {
            #expect(SSHKeyAlgorithm.supported == [.ecdsaP256])
        }
    }

    /// Keys created before ML-DSA support have no `algorithm` in their metadata.
    @Test func legacyP256MetadataStillLoads() throws {
        let storage = InMemorySecretStorage()
        let priv = P256.Signing.PrivateKey()
        let legacy = """
        {"name":"Old","policy":"presence","created":786000000,"publicKey":"\(priv.publicKey.x963Representation.base64EncodedString())"}
        """
        try storage.put(StoredItem(account: "legacy-id", value: priv.rawRepresentation, metadata: Data(legacy.utf8)),
                        accessibility: .whenUnlockedThisDeviceOnly)
        let store = KeychainSSHKeyStore(storage: storage, backend: SoftwareSigningBackend())
        let keys = try store.list()
        #expect(keys.count == 1)
        #expect(keys[0].algorithm == .ecdsaP256 && keys[0].name == "Old" && keys[0].policy == .presence)
        let data = Data("x".utf8)
        let raw = try store.sign(data, keyID: "legacy-id", context: nil)
        #expect(try SSHSignature.verify(blob: SSHSignature.blob(rawRS: raw), data: data, key: keys[0].sshPublicKey))
    }

    @Test func secureEnclaveFlagsSameForMLDSA() {
        // Policy flags do not depend on the algorithm (biometry keeps Face ID on ML-DSA keys).
        #expect(SecureEnclaveSigningBackend.flags(for: .biometry) == [.privateKeyUsage, .biometryCurrentSet])
    }
}
