// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SiloKit",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "SiloSSH", targets: ["SiloSSH"]),
        .library(name: "SiloProtocol", targets: ["SiloProtocol"]),
        .library(name: "SiloKeys", targets: ["SiloKeys"]),
        .library(name: "SiloCore", targets: ["SiloCore"]),
    ],
    targets: [
        // SSH wire encodings (forked in part from Secretive's SSHProtocolKit, MIT).
        .target(name: "SiloSSH"),
        // Silo v1 wire protocol: b64u, device ids, envelopes, messages, pairing, delivery.
        .target(name: "SiloProtocol", dependencies: ["SiloSSH"]),
        // SSH key store (Secure Enclave / software) and transport identity store.
        .target(name: "SiloKeys", dependencies: ["SiloSSH", "SiloProtocol"]),
        // App + notification-extension shared logic: app-group stores, push handling,
        // request descriptions, response / pairing builders.
        .target(name: "SiloCore", dependencies: ["SiloSSH", "SiloProtocol", "SiloKeys"]),

        .testTarget(name: "SiloSSHTests", dependencies: ["SiloSSH"]),
        .testTarget(name: "SiloProtocolTests", dependencies: ["SiloProtocol", "SiloSSH"]),
        .testTarget(name: "SiloKeysTests", dependencies: ["SiloKeys", "SiloSSH", "SiloProtocol"]),
        .testTarget(name: "SiloCoreTests", dependencies: ["SiloCore", "SiloKeys", "SiloProtocol", "SiloSSH"]),
    ],
    swiftLanguageModes: [.v6]
)
