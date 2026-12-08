import Foundation
import SiloKeys
import SiloProtocol
import UserNotifications

/// Notification categories for sign requests. The NSE picks the category from
/// the key's policy:
/// - presence: "Approve" is `.authenticationRequired` (device must be unlocked)
///   and signs in the background, no app launch.
/// - user_presence and biometry: "Approve" is `.authenticationRequired + .foreground`:
///   it opens the app, which asks for Face ID (or the passcode for user_presence).
///   Only presence keys are approvable without opening the app (§4.4).
/// - unknown: request for a key this phone does not have; only "Deny".
public enum SiloNotification {
    public static let categoryPresence = "SILO_SIGN_PRESENCE"
    public static let categoryBiometry = "SILO_SIGN_BIOMETRY"
    public static let categoryUnknown = "SILO_SIGN_UNKNOWN"
    public static let approveAction = "SILO_APPROVE"
    public static let denyAction = "SILO_DENY"
    /// userInfo key the NSE adds with the stored request id.
    public static let requestIDKey = "silo_request_id"
    public static let threadID = "silo"

    public static func category(for policy: KeyPolicy?) -> String {
        switch policy {
        case .presence: categoryPresence
        case .userPresence, .biometry: categoryBiometry
        case nil: categoryUnknown
        }
    }

    /// Category for a described request: invalidated or unknown keys only get "Deny".
    public static func category(for summary: RequestSummary) -> String {
        summary.keyInvalidated ? categoryUnknown : category(for: summary.keyPolicy)
    }

    public static var categories: Set<UNNotificationCategory> {
        let deny = UNNotificationAction(identifier: denyAction, title: String(localized: "Deny"), options: [.destructive])
        let approveBackground = UNNotificationAction(identifier: approveAction, title: String(localized: "Approve"),
                                                     options: [.authenticationRequired])
        let approveForeground = UNNotificationAction(identifier: approveAction, title: String(localized: "Approve with \(BiometryKind.current.name)"),
                                                     options: [.authenticationRequired, .foreground])
        return [
            UNNotificationCategory(identifier: categoryPresence, actions: [approveBackground, deny], intentIdentifiers: []),
            UNNotificationCategory(identifier: categoryBiometry, actions: [approveForeground, deny], intentIdentifiers: []),
            UNNotificationCategory(identifier: categoryUnknown, actions: [deny], intentIdentifiers: []),
        ]
    }
}
