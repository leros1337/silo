import Foundation
import SiloSSH

/// Keyed strings that live in Localizable.xcstrings (the English default value
/// here mirrors the catalog's source language).
enum Strings {
    /// Key-creation warning for ML-DSA-87 (PROTOCOL.md §8.1 compatibility warning).
    static var mldsaCreateWarning: String {
        String(localized: "mldsa.warning.create",
               defaultValue: "Post-quantum ML-DSA-87 keys are not supported by most SSH servers and providers yet. Stock OpenSSH, GitHub, GitLab and Bitbucket don't accept them, and git commit signing needs an ssh-keygen that understands this key type. Keep a P-256 key for everyday use.",
               comment: "Warning under the algorithm picker when ML-DSA-87 is selected")
    }

    /// Short version for the key detail view.
    static var mldsaShortWarning: String {
        String(localized: "mldsa.warning.short",
               defaultValue: "Experimental post-quantum key: most SSH servers, GitHub, GitLab and Bitbucket don't accept ssh-mldsa-87 yet.",
               comment: "Warning on the detail screen of an ML-DSA-87 key")
    }

    static func algorithmPickerTitle(_ a: SSHKeyAlgorithm) -> String {
        switch a {
        case .ecdsaP256:
            String(localized: "algorithm.p256.picker", defaultValue: "P-256 (ECDSA) — recommended",
                   comment: "Algorithm picker option for the default P-256 key")
        case .mldsa87:
            String(localized: "algorithm.mldsa87.picker", defaultValue: "ML-DSA-87 (post-quantum, experimental)",
                   comment: "Algorithm picker option for ML-DSA-87 keys (iOS 26+)")
        }
    }
}
