// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MacGuardPro",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "MacGuardPro", targets: ["MacGuardPro"]),
        .executable(name: "MacGuardProCLI", targets: ["MacGuardProCLI"]),
        .executable(name: "MacGuardProVerify", targets: ["MacGuardProVerify"]),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "MacGuardPro",
            dependencies: [],
            path: "MacGuardPro",
            resources: [.process("Resources")],
            swiftSettings: [.enableUpcomingFeature("SwiftConcurrency")],
        ),
        .executableTarget(
            name: "MacGuardProCLI",
            dependencies: ["MacGuardPro"],
            path: "MacGuardProCLI",
            swiftSettings: [.enableUpcomingFeature("SwiftConcurrency")],
        ),
        .executableTarget(
            name: "MacGuardProVerify",
            dependencies: ["MacGuardPro"],
            path: "Tests/MacGuardProVerify",
        ),
    ]
)