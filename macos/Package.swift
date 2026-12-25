// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "HedgerowApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "HedgerowCore", targets: ["HedgerowCore"]),
        .executable(name: "HedgerowApp", targets: ["HedgerowApp"])
    ],
    targets: [
        .target(
            name: "HedgerowCore",
            path: "Sources/HedgerowCore"
        ),
        .executableTarget(
            name: "HedgerowApp",
            dependencies: ["HedgerowCore"],
            path: "Sources/HedgerowApp"
        ),
        .testTarget(
            name: "HedgerowCoreTests",
            dependencies: ["HedgerowCore"],
            path: "Tests/HedgerowCoreTests"
        )
    ]
)
