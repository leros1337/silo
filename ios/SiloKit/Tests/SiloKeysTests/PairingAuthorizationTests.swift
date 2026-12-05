import Foundation
import LocalAuthentication
import Synchronization
import Testing
@testable import SiloKeys

final class FakeLA: LocalAuthenticationProviding {
    let availability: BiometryAvailability
    let failWith: LAError.Code?
    let evaluated = Mutex<[LAPolicy]>([])
    init(_ availability: BiometryAvailability, failWith: LAError.Code? = nil) {
        self.availability = availability
        self.failWith = failWith
    }
    func biometryAvailability() -> BiometryAvailability { availability }
    func evaluate(_ policy: LAPolicy, reason: String) async throws {
        evaluated.withLock { $0.append(policy) }
        if let failWith { throw LAError(failWith) }
    }
}

@Suite("Pairing authorization (§5 step 2)")
struct PairingAuthorizationTests {
    @Test func biometricsOnlyWhenAvailable() async throws {
        let la = FakeLA(.available)
        #expect(PairingAuthorization.mode(la) == .biometrics)
        #expect(try await PairingAuthorization.authorize(la, reason: "Pair") == .biometrics)
        #expect(la.evaluated.withLock { $0 } == [.deviceOwnerAuthenticationWithBiometrics], "the passcode alone is not accepted")
    }

    @Test(arguments: [BiometryAvailability.notEnrolled, .notAvailable])
    func passcodeFallbackOnlyWithoutBiometrics(availability: BiometryAvailability) async throws {
        let la = FakeLA(availability)
        #expect(PairingAuthorization.mode(la) == .passcodeFallback)
        #expect(PairingAuthorization.Mode.passcodeFallback.warning == "This iPhone has no Face ID/Touch ID enrolled; pairing is protected only by the passcode")
        #expect(try await PairingAuthorization.authorize(la, reason: "Pair") == .passcodeFallback)
        #expect(la.evaluated.withLock { $0 } == [.deviceOwnerAuthentication])
    }

    @Test func lockedOutBiometryDoesNotFallBackToPasscode() async {
        let la = FakeLA(.lockedOut)
        #expect(PairingAuthorization.mode(la) == nil)
        await #expect(throws: PairingAuthorizationError.biometryLockedOut) { try await PairingAuthorization.authorize(la, reason: "Pair") }
        #expect(la.evaluated.withLock { $0 }.isEmpty)
    }

    @Test func cancelOrFailureAborts() async {
        await #expect(throws: (any Error).self) { try await PairingAuthorization.authorize(FakeLA(.available, failWith: .userCancel), reason: "Pair") }
        await #expect(throws: (any Error).self) { try await PairingAuthorization.authorize(FakeLA(.available, failWith: .authenticationFailed), reason: "Pair") }
        // A biometric failure never retries with the passcode.
        let la = FakeLA(.available, failWith: .userFallback)
        await #expect(throws: (any Error).self) { try await PairingAuthorization.authorize(la, reason: "Pair") }
        #expect(la.evaluated.withLock { $0 } == [.deviceOwnerAuthenticationWithBiometrics])
    }
}
