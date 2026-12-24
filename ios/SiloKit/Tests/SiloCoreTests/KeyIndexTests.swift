import CryptoKit
import Foundation
import Testing
import SiloKeys
@testable import SiloCore

/// The key list the notification extension reads, kept in step with the keychain.
@Suite("Key index")
struct KeyIndexTests {
    let container = AppGroupContainer(root: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))

    let publicKey = P256.Signing.PrivateKey().publicKey.x963Representation

    func key(_ name: String) -> SSHKey {
        SSHKey(id: name, name: name, policy: .userPresence, created: Date(timeIntervalSince1970: 0), algorithm: .ecdsaP256, publicKey: publicKey)
    }

    /// Keys outlive a deleted app, the app group's files don't.
    @Test func isRebuiltAfterAReinstall() {
        defer { try? FileManager.default.removeItem(at: container.root) }
        #expect(container.keyIndex.load().isEmpty)
        container.updateKeyIndex([key("GitHub"), key("Deploys")])
        #expect(container.keyIndex.load() == [key("GitHub"), key("Deploys")].map(KeyIndexEntry.init))
    }

    @Test func followsAddedAndDeletedKeys() {
        defer { try? FileManager.default.removeItem(at: container.root) }
        container.updateKeyIndex([key("a")])
        container.updateKeyIndex([key("a"), key("b")])
        #expect(container.keyIndex.load().map(\.name) == ["a", "b"])
        container.updateKeyIndex([])
        #expect(container.keyIndex.load().isEmpty)
    }

    /// The app refreshes often; an unchanged list must not be written again.
    @Test func isWrittenOnlyWhenItChanged() throws {
        defer { try? FileManager.default.removeItem(at: container.root) }
        container.updateKeyIndex([key("a")])
        let old = Date(timeIntervalSince1970: 1_000_000)
        try FileManager.default.setAttributes([.modificationDate: old], ofItemAtPath: container.keyIndex.url.path)
        container.updateKeyIndex([key("a")])
        let after = try FileManager.default.attributesOfItem(atPath: container.keyIndex.url.path)[.modificationDate] as? Date
        #expect(after == old)
    }
}
