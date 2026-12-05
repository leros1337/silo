import Foundation
import LocalAuthentication

public enum BiometryAvailability: Equatable, Sendable {
    case available
    /// Hardware present, nothing enrolled.
    case notEnrolled
    /// No Face ID / Touch ID hardware (or disabled for the app).
    case notAvailable
    /// Too many failed attempts: biometrics must not be bypassed by the passcode here.
    case lockedOut
}

/// LocalAuthentication, injectable for tests.
public protocol LocalAuthenticationProviding: Sendable {
    func biometryAvailability() -> BiometryAvailability
    func evaluate(_ policy: LAPolicy, reason: String) async throws
}

public struct SystemLocalAuthentication: LocalAuthenticationProviding {
    public init() {}

    public func biometryAvailability() -> BiometryAvailability {
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return .available }
        switch (error as? LAError)?.code {
        case .biometryNotEnrolled: return .notEnrolled
        case .biometryLockout: return .lockedOut
        default: return .notAvailable
        }
    }

    public func evaluate(_ policy: LAPolicy, reason: String) async throws {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "" // no "Enter Password" button on the biometric sheet
        try await ctx.evaluatePolicy(policy, localizedReason: reason)
    }
}

public enum PairingAuthorizationError: Error, Equatable, Sendable {
    case biometryLockedOut
}

/// §5 step 2: pairing needs **biometric** authentication; the passcode alone is
/// accepted only on devices without enrolled biometrics (with a warning).
/// Matches the spirit of Apple's Stolen Device Protection: someone who learned
/// the passcode can't pair their computer.
public enum PairingAuthorization {
    public enum Mode: Equatable, Sendable {
        case biometrics
        case passcodeFallback

        public var warning: String? {
            switch self {
            case .biometrics: nil
            case .passcodeFallback:
                String(localized: "pairing.passcode_only.warning",
                       defaultValue: "This iPhone has no Face ID/Touch ID enrolled; pairing is protected only by the passcode")
            }
        }

        var policy: LAPolicy {
            switch self {
            case .biometrics: .deviceOwnerAuthenticationWithBiometrics
            case .passcodeFallback: .deviceOwnerAuthentication
            }
        }
    }

    /// nil = biometrics locked out: pairing is not possible right now.
    public static func mode(_ la: any LocalAuthenticationProviding) -> Mode? {
        switch la.biometryAvailability() {
        case .available: .biometrics
        case .notEnrolled, .notAvailable: .passcodeFallback
        case .lockedOut: nil
        }
    }

    /// Throws on cancel / failure: the caller must abort and send nothing.
    @discardableResult
    public static func authorize(_ la: any LocalAuthenticationProviding, reason: String) async throws -> Mode {
        guard let mode = mode(la) else { throw PairingAuthorizationError.biometryLockedOut }
        try await la.evaluate(mode.policy, reason: reason)
        return mode
    }
}
