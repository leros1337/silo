import Foundation
import SiloCore
import SiloKeys

/// Build-time configuration surfaced through Info.plist (see project.yml).
enum AppConfig {
    static let appGroup = Bundle.main.object(forInfoDictionaryKey: "SiloAppGroup") as? String
    static let keychainGroup = Bundle.main.object(forInfoDictionaryKey: "SiloKeychainGroup") as? String
    static let apnsEnvironment = (Bundle.main.object(forInfoDictionaryKey: "SiloAPNsEnvironment") as? String) ?? "development"

    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }

    /// App Store screenshots from the simulator (`-SiloScreenshots` launch argument):
    /// hides the simulator-only software-key notices. Compiled out of device builds.
    static var screenshotMode: Bool {
        #if targetEnvironment(simulator)
        ProcessInfo.processInfo.arguments.contains("-SiloScreenshots")
        #else
        false
        #endif
    }

    /// Transport identity: shared keychain group, readable by the NSE.
    static var transportStorage: KeychainStorage { KeychainStorage(service: "silo.transport", accessGroup: keychainGroup) }
    /// SSH key handles: app's default (private) access group.
    static var sshKeyStorage: KeychainStorage { KeychainStorage(service: "silo.ssh-keys", accessGroup: nil) }

    /// "Face ID, then timed" SSH keys: shared group, because the NSE signs with them (§4.4.1).
    static var timedKeyStorage: KeychainStorage { KeychainStorage(service: KeychainStorage.timedKeysService, accessGroup: keychainGroup) }

    static var container: AppGroupContainer { .shared(groupID: appGroup) }

    /// Secure Enclave on device; software keys on the simulator (no SEP), with a visible banner.
    static var signingBackend: any SigningKeyBackend {
        #if targetEnvironment(simulator)
        SoftwareSigningBackend()
        #else
        SecureEnclaveSigningBackend()
        #endif
    }
}

/// Public pages linked from Settings › About (also the App Store Connect URLs).
enum AppLinks {
    static let privacyPolicy = URL(string: "https://silo.neechan.pro/en/privacy/")!
    static let support = URL(string: "https://github.com/leros1337/silo/issues")!
}
