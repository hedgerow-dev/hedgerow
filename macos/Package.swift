// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "HedgerowApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "HedgerowApp", targets: ["HedgerowApp"])
    ],
    targets: [
        .executableTarget(
            name: "HedgerowApp",
            path: "Sources/HedgerowApp"
        )
    ]
)
