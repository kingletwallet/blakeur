// swift-tools-version:6.0
//
// BlakeUR: URKit 15.1.0's UR and fountain code (BSD-2-Clause-Patent, see LICENSE-URKit.md)
// without its BCSwiftDCBOR dependency tree, plus the `crypto-psbt` type. No dependencies.

import PackageDescription

let package = Package(
    name: "BlakeUR",
    platforms: [
        .macOS(.v13),
        .iOS(.v17),
    ],
    products: [
        .library(name: "BlakeUR", targets: ["BlakeUR"]),
    ],
    targets: [
        .target(name: "BlakeUR"),
        .testTarget(name: "BlakeURTests", dependencies: ["BlakeUR"]),
    ]
)
