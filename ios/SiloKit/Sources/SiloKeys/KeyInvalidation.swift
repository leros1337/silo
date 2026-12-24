import Foundation
import LocalAuthentication
import Security
import SiloProtocol

extension KeyPolicy {
    /// Only "Tap to approve" keys may be signed from a notification action without
    /// opening the app (§4.4); the others need a Face ID / passcode prompt.
    public var allowsBackgroundApproval: Bool { self == .presence }

    /// The LocalAuthentication policy evaluated before signing (nil = no prompt).
    public var laPolicy: LAPolicy? {
        switch self {
        case .userPresence, .timed: .deviceOwnerAuthentication
        case .biometry: .deviceOwnerAuthenticationWithBiometrics
        case .presence: nil
        }
    }
}

/// The biometric enrolment ("domain state") a strict key is bound to.
public protocol BiometryStateProvider: Sendable {
    /// Current state hash; nil if no biometrics are enrolled (or unavailable).
    func currentState() -> Data?
    /// The hash may change across major OS versions even without an enrolment change.
    var osMajorVersion: Int { get }
}

/// `LAContext().domainState.biometry.stateHash` (iOS 18 / macOS 15; replaces the
/// deprecated `evaluatedPolicyDomainState`). Readable without prompting.
public struct SystemBiometryStateProvider: BiometryStateProvider {
    public init() {}
    public func currentState() -> Data? { LAContext().domainState.biometry.stateHash }
    public var osMajorVersion: Int { ProcessInfo.processInfo.operatingSystemVersion.majorVersion }
}

/// Maps Secure Enclave signing failures to "this strict key was invalidated".
///
/// Conservative: only when the user has just authenticated successfully (an
/// evaluated LAContext was passed), so the failure can't be a cancelled or failed
/// Face ID; and only for authentication-type refusals from the Security /
/// CryptoTokenKit layers (`errSecAuthFailed`, TKError `authenticationFailed` /
/// `objectNotFound`), which is how a `biometryCurrentSet` key whose enrolled set
/// changed is refused. User cancellation, LAError and CryptoKit parameter errors
/// never count. Unverified on hardware: see the report.
public enum KeyInvalidation {
    static let tokenDomain = "CryptoTokenKit"
    static let tkAuthenticationFailed = -5
    static let tkObjectNotFound = -6

    public static func isInvalidation(_ error: any Error, authenticated: Bool) -> Bool {
        guard authenticated else { return false }
        var current: NSError? = error as NSError
        var depth = 0
        while let e = current, depth < 4 {
            if e.domain == LAError.errorDomain { return false }
            if e.domain == NSOSStatusErrorDomain, e.code == Int(errSecAuthFailed) { return true }
            if e.domain == tokenDomain, e.code == tkAuthenticationFailed || e.code == tkObjectNotFound { return true }
            current = e.userInfo[NSUnderlyingErrorKey] as? NSError
            depth += 1
        }
        return false
    }
}
