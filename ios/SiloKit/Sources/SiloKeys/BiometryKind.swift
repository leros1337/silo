import LocalAuthentication

/// Which biometric this device has, for UI wording and SF Symbols. App Review
/// runs iPhone-only apps on a Touch ID iPad, so "Face ID" must not be hard-coded.
public enum BiometryKind: Equatable, Sendable {
    case faceID, touchID, opticID, none

    init(_ type: LABiometryType) {
        switch type {
        case .faceID: self = .faceID
        case .touchID: self = .touchID
        case .opticID: self = .opticID
        default: self = .none
        }
    }

    /// The device's biometry, read once (`biometryType` is only set after `canEvaluatePolicy`).
    public static let current: BiometryKind = {
        let ctx = LAContext()
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return BiometryKind(ctx.biometryType)
    }()

    /// Product name (Apple trademark, not localized); generic when none is reported.
    public var name: String {
        switch self {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        case .none: "Face ID / Touch ID"
        }
    }

    public var symbol: String {
        switch self {
        case .faceID: "faceid"
        case .touchID: "touchid"
        case .opticID: "opticid"
        case .none: "lock"
        }
    }
}
