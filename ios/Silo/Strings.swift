import Foundation
import SiloKeys
import SiloProtocol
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

    static func policyName(_ p: KeyPolicy) -> String {
        switch p {
        case .userPresence:
            String(localized: "policy.user_presence.name", defaultValue: "\(BiometryKind.current.name) or passcode", comment: "Key policy name (default)")
        case .biometry:
            String(localized: "policy.biometry.name", defaultValue: "\(BiometryKind.current.name) only, strict", comment: "Key policy name")
        case .presence:
            String(localized: "policy.presence.name", defaultValue: "Tap to approve", comment: "Key policy name")
        case .timed:
            String(localized: "policy.timed.name", defaultValue: "\(BiometryKind.current.name), then timed", comment: "Key policy name")
        }
    }

    static var strictWarning: String {
        String(localized: "policy.biometry.warning",
               defaultValue: "Strict keys are bound to the faces and fingerprints enrolled right now. Adding a fingerprint or an alternate appearance, or resetting \(BiometryKind.current.name), permanently destroys this key. You'll need to create a new key and replace it on your servers. Keep a backup key.",
               comment: "Warning shown when the strict biometry policy is selected")
    }

    static var userPresenceFooter: String {
        String(localized: "policy.user_presence.footer",
               defaultValue: "Every signature needs Face ID or Touch ID, or the device passcode. Keeps working when you change enrolled faces or fingers.",
               comment: "Footer under the policy picker for Face ID or passcode")
    }

    static var presenceFooter: String {
        String(localized: "policy.presence.footer",
               defaultValue: "The phone must be unlocked and you tap Approve on the notification. No app launch or \(BiometryKind.current.name) per use.",
               comment: "Footer under the policy picker for Tap to approve")
    }

    static var timedFooter: String {
        String(localized: "policy.timed.footer",
               defaultValue: "Asks for \(BiometryKind.current.name) or the passcode. You can then let matching requests from the same computer be signed for a limited time without asking again.",
               comment: "Footer under the policy picker for timed keys")
    }

    static var timedWarning: String {
        String(localized: "policy.timed.warning",
               defaultValue: "Less secure than the \(BiometryKind.current.name) options. Only the Silo app asks for \(BiometryKind.current.name), the Secure Enclave doesn't require it. While a timed approval is active, any program on that computer, including malware, can use this key for the same purpose without asking you.",
               comment: "Security warning for timed keys: creating, importing, key details")
    }

    static var timedScopeNote: String {
        String(localized: "timed.scope.note",
               defaultValue: "Until it ends, requests like this from this computer are signed without asking, while this iPhone is unlocked. Any program on that computer can use it. You can revoke it in Requests.",
               comment: "Approval sheet, under the duration picker of a timed key")
    }

    static var timedDefaultFooter: String {
        String(localized: "settings.timed_default.footer",
               defaultValue: "What Silo suggests when you approve a request for a “\(BiometryKind.current.name), then timed” key. You still confirm each time with \(BiometryKind.current.name) or the passcode, and can pick another time there. Longer is less secure: until it ends, any program on that computer can use the key. Doesn't change approvals that are already active.",
               comment: "Settings footer under the default time for timed keys")
    }

    static func timedDuration(_ seconds: Int64) -> String {
        seconds == 0 ? String(localized: "Once") : Duration.seconds(seconds).formatted(.units(allowed: [.hours, .minutes], width: .wide))
    }

    /// For the Approve button, e.g. "5 min".
    static func timedDurationShort(_ seconds: Int64) -> String {
        Duration.seconds(seconds).formatted(.units(allowed: [.hours, .minutes], width: .abbreviated))
    }

    static var timedChoicesFooter: String {
        String(localized: "settings.timed_choices.footer",
               defaultValue: "The approval screen offers these times. The longer an approval lasts, the longer any program on that computer can use the key without asking.",
               comment: "Settings footer under the list of times for timed keys")
    }

    static var backupTip: String {
        String(localized: "keys.backup.tip",
               defaultValue: "Keep a second key (or a hardware key) registered on your servers: Secure Enclave keys can't be exported or recovered.",
               comment: "Dismissible tip in the Keys tab when there is exactly one key")
    }

    static var invalidatedBadge: String {
        String(localized: "key.invalidated.badge", defaultValue: "Invalidated", comment: "Badge on an invalidated strict key")
    }

    /// The user's required warning (verbatim), for creating, importing, exporting and showing software keys.
    static var softwareWarning: String {
        String(localized: "software.warning",
               defaultValue: "Software keys are stored encrypted on this iPhone, not inside the Secure Enclave. They can be exported, and malware on a compromised device (for example a jailbroken iPhone) could extract them. Prefer Secure Enclave keys when your servers accept them.",
               comment: "Required warning for software keys")
    }

    static func storageName(_ s: KeyStorageKind) -> String {
        switch s {
        case .secureEnclave: String(localized: "storage.secure_enclave", defaultValue: "Secure Enclave", comment: "Storage badge")
        case .software: String(localized: "storage.software", defaultValue: "Software", comment: "Storage badge")
        }
    }

    static var seNotExportable: String {
        String(localized: "key.se.not_exportable",
               defaultValue: "Secure Enclave keys can't be exported. The private key never leaves this iPhone.",
               comment: "Detail view note for Secure Enclave keys")
    }

    static var exportWithoutPassphraseConfirm: String {
        String(localized: "export.no_passphrase.confirm",
               defaultValue: "Export without a passphrase? Anyone who gets the file can use this key.",
               comment: "Second confirmation before exporting without a passphrase")
    }

    static func algorithmPickerTitle(_ a: SSHKeyAlgorithm) -> String {
        switch a {
        case .ecdsaP256:
            String(localized: "algorithm.p256.picker", defaultValue: "P-256 (ECDSA) — recommended",
                   comment: "Algorithm picker option for the default P-256 key")
        case .mldsa87:
            String(localized: "algorithm.mldsa87.picker", defaultValue: "ML-DSA-87 (post-quantum, experimental)",
                   comment: "Algorithm picker option for ML-DSA-87 keys (iOS 26+)")
        default:
            a.displayName
        }
    }
}
