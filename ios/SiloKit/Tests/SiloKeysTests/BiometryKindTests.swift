import LocalAuthentication
import Testing
@testable import SiloKeys

@Suite("Biometry kind (UI wording)")
struct BiometryKindTests {
    @Test func mapsLABiometryType() {
        #expect(BiometryKind(.faceID) == .faceID)
        #expect(BiometryKind(.touchID) == .touchID)
        #expect(BiometryKind(.opticID) == .opticID)
        #expect(BiometryKind(.none) == .none)
    }

    @Test func namesAndSymbols() {
        #expect(BiometryKind.faceID.name == "Face ID")
        #expect(BiometryKind.touchID.name == "Touch ID")
        #expect(BiometryKind.opticID.name == "Optic ID")
        #expect(BiometryKind.faceID.symbol == "faceid")
        #expect(BiometryKind.touchID.symbol == "touchid")
        #expect(BiometryKind.opticID.symbol == "opticid")
    }

    /// None reported (no hardware, or not enrolled yet): generic wording.
    @Test func noneUsesGenericName() {
        #expect(BiometryKind.none.name == "Face ID / Touch ID")
        #expect(BiometryKind.none.symbol == "lock")
    }
}
