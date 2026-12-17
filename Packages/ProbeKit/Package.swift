// swift-tools-version:5.9
import PackageDescription

// ProbeKit runs the shared Go probe engine from Swift on macOS and iOS.
// Build the core first: scripts/build-xcframework.sh (from the repo root).
let package = Package(
    name: "ProbeKit",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [
        .library(name: "ProbeKit", targets: ["ProbeKit"]),
    ],
    targets: [
        .binaryTarget(name: "ProbeCore", path: "Frameworks/ProbeCore.xcframework"),
        .target(
            name: "ProbeKit",
            dependencies: ["ProbeCore"],
            linkerSettings: [
                .linkedLibrary("resolv"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(name: "ProbeKitTests", dependencies: ["ProbeKit"]),
    ]
)
