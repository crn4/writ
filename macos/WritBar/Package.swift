// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "WritBar",
    platforms: [.macOS(.v15)],
    targets: [
        .executableTarget(name: "WritBar", path: "Sources/WritBar", resources: [.process("Resources")], swiftSettings: [.swiftLanguageMode(.v5)]),
        .testTarget(name: "WritBarTests", dependencies: ["WritBar"], path: "Tests/WritBarTests", swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
