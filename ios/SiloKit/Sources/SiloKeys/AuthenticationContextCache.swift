import Foundation
import LocalAuthentication

/// Optional "reuse Face ID for N minutes": keeps one evaluated `LAContext` in
/// memory (never persisted) and hands it to the Secure Enclave as
/// `authenticationContext`, so `biometryCurrentSet` keys sign without a second
/// prompt while the window is open and the app is alive.
///
/// The context is always evaluated explicitly (async) *before* signing, so
/// CryptoKit never blocks a thread on a Face ID sheet.
@MainActor
public final class AuthenticationContextCache {
    public var reuseWindow: TimeInterval {
        didSet { if reuseWindow <= 0 { invalidate() } }
    }
    private var cached: LAContext?
    private var validUntil = Date.distantPast
    private let now: () -> Date

    public init(reuseWindow: TimeInterval = 0, now: @escaping () -> Date = Date.init) {
        self.reuseWindow = reuseWindow
        self.now = now
    }

    /// Returns an evaluated context, prompting for biometrics if needed.
    public func evaluatedContext(reason: String) async throws -> LAContext {
        if let cached, now() < validUntil { return cached }
        let ctx = LAContext()
        ctx.localizedReason = reason
        ctx.localizedCancelTitle = String(localized: "Cancel")
        try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        if reuseWindow > 0 {
            cached = ctx
            validUntil = now().addingTimeInterval(reuseWindow)
        }
        return ctx
    }

    public func invalidate() {
        cached?.invalidate()
        cached = nil
        validUntil = .distantPast
    }
}
