// swift-tools-version:5.9
//
//  Package.swift — test harness for the fork's platform-independent core.
//
//  This package exists so the *exact same source files* that ship inside the
//  AltStore app target (AltStore/ForkKit/**) can be compiled and unit tested on
//  Linux/macOS without Xcode:
//
//      swift test
//
//  It is not a runtime dependency of the app. The Xcode project compiles
//  AltStore/ForkKit/** directly (they are members of the AltStore target), so
//  there is no risk of the tests exercising a copy that differs from the shipped
//  code — scripts/verify-fork-targets.sh asserts that every file listed in this
//  package is also a member of the AltStore target in project.pbxproj.
//

import PackageDescription

let package = Package(
    name: "AltStoreForkKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v11)
    ],
    products: [
        .library(name: "AltStoreForkKit", targets: ["AltStoreForkKit"])
    ],
    targets: [
        .target(
            name: "AltStoreForkKit",
            path: "AltStore/ForkKit"
        ),
        .testTarget(
            name: "AltStoreForkKitTests",
            dependencies: ["AltStoreForkKit"],
            path: "Tests/ForkKitTests"
        )
    ]
)
