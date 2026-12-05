import Foundation
import LocalAuthentication

/// Optional "reuse Face ID for N minutes": keeps one evaluated `LAContext` per
/// LocalAuthentication policy in memory (never persisted) and hands it to the
/// Secure Enclave as `authenticationContext`, so `user_presence` and `biometry`
/// keys sign without a second prompt while the window is open and the app is
/// alive. Contexts are per policy: a passcode-evaluated context must never be
/// reused for a strict (`biometryCurrentSet`) key.
///
/// The context is always evaluated explicitly (async) *before* signing, so
/// CryptoKit never blocks a thread on a Face ID sheet.
@MainActor
public final class AuthenticationContextCache {
    public var reuseWindow: TimeInterval {
        didSet { if reuseWindow <= 0 { invalidate() } }
    }
    private var cached: [Int: (context: LAContext, validUntil: Date)] = [:]
    private let now: () -> Date

    public init(reuseWindow: TimeInterval = 0, now: @escaping () -> Date = Date.init) {
        self.reuseWindow = reuseWindow
        self.now = now
    }

    /// Returns a context evaluated for `policy`, prompting if needed
    /// (`.deviceOwnerAuthentication` falls back to the passcode).
    public func evaluatedContext(reason: String, policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics) async throws -> LAContext {
        if let c = cached[policy.rawValue], now() < c.validUntil { return c.context }
        let ctx = LAContext()
        ctx.localizedReason = reason
        ctx.localizedCancelTitle = String(localized: "Cancel")
        try await ctx.evaluatePolicy(policy, localizedReason: reason)
        if reuseWindow > 0 {
            cached[policy.rawValue] = (ctx, now().addingTimeInterval(reuseWindow))
        }
        return ctx
    }

    public func invalidate() {
        for c in cached.values { c.context.invalidate() }
        cached = [:]
    }
}
