// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AstraKit",
    platforms: [.iOS(.v18)],
    products: [
        .library(name: "AstraKit", targets: ["AstraRoot", "AstraCore", "AstraDesign", "AstraCodes"]),
    ],
    targets: [
        .binaryTarget(name: "AstraFFIRust", path: "Generated/AstraFFIRust.xcframework"),
        .target(name: "AstraFFI", dependencies: ["AstraFFIRust"], path: "Generated/AstraFFI"),
        .target(name: "AstraCore", dependencies: ["AstraFFI"]),
        .target(name: "AstraDesign", dependencies: ["AstraCore", "AstraFFI"]),
        .target(name: "AstraOnboarding", dependencies: ["AstraCore", "AstraDesign", "AstraFFI"]),
        .target(name: "AstraAdd", dependencies: ["AstraCore", "AstraDesign", "AstraFFI"]),
        .target(name: "AstraSync", dependencies: ["AstraCore", "AstraDesign", "AstraAdd", "AstraOnboarding", "AstraFFI"]),
        .target(name: "AstraCodes", dependencies: ["AstraCore", "AstraDesign", "AstraAdd", "AstraSync", "AstraFFI"]),
        .target(name: "AstraSettings", dependencies: ["AstraCore", "AstraDesign", "AstraAdd", "AstraSync", "AstraFFI"]),
        .target(
            name: "AstraRoot",
            dependencies: ["AstraCore", "AstraDesign", "AstraOnboarding", "AstraCodes", "AstraSettings", "AstraSync"]
        ),
        .testTarget(name: "AstraCoreTests", dependencies: ["AstraCore", "AstraFFI"]),
        .testTarget(name: "AstraAddTests", dependencies: ["AstraAdd", "AstraCore", "AstraFFI"]),
        .testTarget(name: "AstraCodesTests", dependencies: ["AstraCodes", "AstraCore"]),
    ],
    swiftLanguageModes: [.v5]
)
