// swift-tools-version:5.9
// FFSPKit: an iOS client for CrownOS's FFSP protocol, wire-compatible with fileshare-linux.
import PackageDescription

let package = Package(
    name: "FFSPKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "FFSPKit", targets: ["FFSPKit"]),
    ],
    targets: [
        .target(
            name: "FFSPKit",
            swiftSettings: [.enableExperimentalFeature("StrictConcurrency")]
        ),
        .testTarget(
            name: "FFSPKitTests",
            dependencies: ["FFSPKit"],
            resources: [.copy("Resources/vectors.txt")]
        ),
    ]
)
