// swift-tools-version: 6.0
// The Swift client of direct-auth (clients/swift): add this repository in Xcode or as
// .package(url: "https://github.com/guillecura/direct-auth", from: "0.1.1").
import PackageDescription

let package = Package(
    name: "DirectAuth",
    platforms: [.iOS(.v16), .macOS(.v13), .tvOS(.v16), .visionOS(.v1)],
    products: [
        .library(name: "DirectAuth", targets: ["DirectAuth"]),
    ],
    targets: [
        .target(name: "DirectAuth", path: "clients/swift/Sources/DirectAuth"),
        .testTarget(name: "DirectAuthTests", dependencies: ["DirectAuth"], path: "clients/swift/Tests/DirectAuthTests"),
    ]
)
