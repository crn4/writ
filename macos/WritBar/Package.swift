// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "WritBar",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "WritBar", path: "Sources/WritBar"),
        .testTarget(name: "WritBarTests", dependencies: ["WritBar"], path: "Tests/WritBarTests"),
    ]
)
