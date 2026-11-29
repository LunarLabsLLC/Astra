// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "AppleKeystoreSpike",
    platforms: [.macOS(.v14), .iOS(.v18)],
    products: [.library(name: "KeystoreProbe", targets: ["KeystoreProbe"])],
    targets: [
        .target(name: "KeystoreProbe"),
        .testTarget(
            name: "KeystoreProbeTests",
            dependencies: ["KeystoreProbe"],
            resources: [.copy("device-agreement.json")]
        ),
    ],
    swiftLanguageModes: [.v5]
)
