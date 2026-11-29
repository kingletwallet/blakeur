import Foundation
import Testing
@testable import BlakeUR

/// Reference CBOR made by the exporters' own libraries (blake-bdk/import-qr): SeedSigner's
/// UrXpubQrEncoder for m/84h/0h/0h and a crypto-output for m/49h/0h/0h built with urtypes
/// v1.0.1 the way Shrike builds it (use-info, origin with depth, parent fingerprint, label).
/// The key is the BIP39 test mnemonic "abandon ... about", fingerprint 73c5da0a.
struct CryptoAccountTests {
    static let seedSignerAccount84 = "a2011a73c5da0a0281d90194d9012fa403582102707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b0458204a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc06d90130a301861854f500f500f5021a73c5da0a0303081a7ef32bdb"
    static let shrikeOutput49 = "d90190d90194d9012fa603582102f1f347891b20f7568eae3ec9869fbfb67bcab6f358326f10ecc42356bd55939d0458206eaae365ae0e0a0aab84325cfe7cd76c3b909035f889e7d3f1b847a9a0797ecb05d90131a20100020006d90130a301861831f500f500f5021a73c5da0a0303081a3d05ff75096b546573742077616c6c6574"

    static func hex(_ s: String) -> Data {
        Data(stride(from: 0, to: s.count, by: 2).map {
            UInt8(s[s.index(s.startIndex, offsetBy: $0)..<s.index(s.startIndex, offsetBy: $0 + 2)], radix: 16)!
        })
    }

    static func path(_ purpose: UInt32) -> CryptoKeypath {
        CryptoKeypath(components: [.init(index: purpose, hardened: true), .init(index: 0, hardened: true),
                                   .init(index: 0, hardened: true)],
                      sourceFingerprint: 0x73c5da0a, depth: 3)
    }

    @Test func seedSignerAccountDecodes() throws {
        let account = try UR(type: "crypto-account", cbor: Self.hex(Self.seedSignerAccount84)).cryptoAccount()
        #expect(account.masterFingerprint == 0x73c5da0a)
        #expect(account.outputs.count == 1)
        let output = try #require(account.outputs.first)
        #expect(output.scriptExpressions == [404])
        guard case .hd(let key) = output.key else { Issue.record("not an HD key"); return }
        #expect(key.keyData == Self.hex("02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b"))
        #expect(key.chainCode == Self.hex("4a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc"))
        #expect(key.origin == Self.path(84))
        #expect(key.parentFingerprint == 0x7ef32bdb)
        #expect(!key.isPrivate && !key.isMaster && key.network == nil && key.children == nil)
    }

    @Test func shrikeOutputDecodes() throws {
        let output = try UR(type: "crypto-output", cbor: Self.hex(Self.shrikeOutput49)).cryptoOutput()
        #expect(output.scriptExpressions == [400, 404])
        guard case .hd(let key) = output.key else { Issue.record("not an HD key"); return }
        #expect(key.keyData == Self.hex("02f1f347891b20f7568eae3ec9869fbfb67bcab6f358326f10ecc42356bd55939d"))
        #expect(key.origin == Self.path(49))
        #expect(key.parentFingerprint == 0x3d05ff75)
        #expect(key.coinType == 0 && key.network == 0)
    }

    @Test func wrongTypeIsRefused() {
        #expect(throws: URError.self) {
            try UR(type: "crypto-psbt", cbor: Self.hex(Self.shrikeOutput49)).cryptoOutput()
        }
    }

    /// Hostile or malformed CBOR must be refused, never trap.
    @Test(arguments: [
        "",                                   // nothing
        "d90190",                             // tag without content
        "a2011a73c5da0a",                     // map claims two pairs, has one
        "a1011a73c5da0a",                     // account without outputs
        "a2011a73c5da0a0280",                 // account with no outputs at all
        "a2011a73c5da0a0281d90194d9012fa0",   // HD key without key data
        "bf01ff",                             // indefinite-length map
        "a2011a73c5da0a011a73c5da0a",         // duplicate key
        "a2011a73c5da0a02810000",             // trailing byte after the item
        "a2011a73c5da0a029b7fffffffffffffff", // array of 2^63 items
        "a2011800",                           // non-shortest integer (24 encoded in two bytes as 0)
        "a2011a73c5da0a0281f97e00",           // a float where an output belongs
        "a2016161028100",                     // fingerprint as text
    ])
    func malformedAccountIsRefused(hex: String) {
        #expect(throws: (any Error).self) {
            try UR(type: "crypto-account", cbor: Self.hex(hex)).cryptoAccount()
        }
    }

    @Test func deepNestingIsRefused() {
        let deep = Data(repeating: 0x81, count: 10_000) + Data([0x00])  // [[[...0...]]]
        #expect(throws: (any Error).self) { try CBORValue.decode(deep) }
    }

    @Test func invalidUTF8IsRefused() {
        #expect(throws: (any Error).self) { try CBORValue.decode(Data([0x62, 0xc3, 0x28])) }
    }
}
