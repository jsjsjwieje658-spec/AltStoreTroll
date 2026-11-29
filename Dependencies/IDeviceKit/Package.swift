// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "IDeviceKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v11)
    ],
    products: [
        .library(
            name: "IDevice",
            targets: ["IDevice"]
        )
    ],
    targets: [
        .binaryTarget(
            name: "IDevice",
            url: "https://github.com/SideStore/idevice/releases/download/v0.1.68-ss-3e55c84/idevice-xcframework-v0.1.68-ss-3e55c84.zip",
            checksum: "445702d53942597deb4cdec2c4122d16a3f4ac124ce26cd75b68dab3dad92416"
        )
    ]
)
