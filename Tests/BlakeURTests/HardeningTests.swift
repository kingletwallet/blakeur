//
//  HardeningTests.swift
//
//  BlakeUR: hostile QR input through the path the app uses, URDecoder.receivePart.
//  Every case must be rejected or left incomplete; none may trap or allocate wildly.
//

import Foundation
import Testing
@testable import BlakeUR

/// A multi-part `ur:crypto-psbt` string with an arbitrary, possibly inconsistent header.
private func craftedPart(seqNum: UInt64, seqLen: UInt64, messageLen: UInt64,
                         checksum: UInt64 = 0x1234_5678, data: Data = Data(repeating: 7, count: 10)) -> String {
    let cbor = MiniCBOR.array([
        MiniCBOR.unsigned(seqNum), MiniCBOR.unsigned(seqLen), MiniCBOR.unsigned(messageLen),
        MiniCBOR.unsigned(checksum), MiniCBOR.bytes(data),
    ])
    return "ur:crypto-psbt/\(seqNum)-\(seqLen)/" + Bytewords.encode(cbor, style: .minimal)
}

struct HardeningTests {
    @Test func messageLongerThanItsFragmentsIsRejected() {
        // URKit: joinFragments would removeLast(-990) and trap once the part completes.
        let d = URDecoder()
        #expect(!d.receivePart(craftedPart(seqNum: 1, seqLen: 1, messageLen: 1000)))
        #expect(d.result == nil)
    }

    @Test func messageShorterThanItsFragmentsIsRejected() {
        let d = URDecoder()
        #expect(!d.receivePart(craftedPart(seqNum: 1, seqLen: 3, messageLen: 5)))
        #expect(d.result == nil)
    }

    @Test func hugeSequenceLengthIsRejected() {
        // URKit: Set(0 ..< 2^31 - 1) and a sampler over that many probabilities.
        let d = URDecoder()
        let n = UInt64(Int32.max)
        #expect(!d.receivePart(craftedPart(seqNum: 1, seqLen: n, messageLen: n * 10)))
        #expect(d.result == nil)
    }

    @Test func outOfRangeHeaderValuesAreRejected() {
        // URKit: UInt32(n) and Int(n) trap on these.
        let d = URDecoder()
        #expect(!d.receivePart(craftedPart(seqNum: 1, seqLen: 1, messageLen: 10, checksum: 1 << 40)))
        #expect(!d.receivePart(craftedPart(seqNum: 1 << 40, seqLen: 1, messageLen: 10)))
        #expect(!d.receivePart(craftedPart(seqNum: 1, seqLen: 1, messageLen: UInt64.max)))
        #expect(d.result == nil)
    }

    @Test func zeroSequenceValuesAreRejected() {
        // Direct to the fountain decoder: seqLen 0 trips RandomSampler's precondition in URKit.
        let f = FountainDecoder()
        let part = FountainEncoder.Part(seqNum: 5, seqLen: 0, messageLen: 10, checksum: 1, data: Data(count: 10))
        #expect(!f.receivePart(part))
        let part0 = FountainEncoder.Part(seqNum: 0, seqLen: 1, messageLen: 10, checksum: 1, data: Data(count: 10))
        #expect(!f.receivePart(part0))
    }

    @Test func malformedCBORIsRejected() {
        #expect(throws: MiniCBORError.nonCanonical) { try MiniCBOR.decodeBytes(Data([0x58, 0x01, 0xaa])) }
        #expect(throws: MiniCBORError.trailingBytes) { try MiniCBOR.decodeBytes(Data([0x41, 0xaa, 0x00])) }
        #expect(throws: MiniCBORError.truncated) { try MiniCBOR.decodeBytes(Data([0x5b] + [UInt8](repeating: 0xff, count: 8))) }
        #expect(throws: MiniCBORError.unsupportedAdditionalInfo) { try MiniCBOR.decodeBytes(Data([0x5f, 0x41, 0xaa, 0xff])) }
        #expect(throws: MiniCBORError.unexpectedType) { try MiniCBOR.decodeBytes(Data([0xd9, 0x01, 0x36, 0x41, 0xaa])) }
    }

    @Test func cryptoPSBTAccessorChecksTypeAndShape() throws {
        let psbt = Data("psbt\u{ff}".utf8) + Data(repeating: 1, count: 20)
        let ur = try UR.cryptoPSBT(psbt)
        #expect(try ur.cryptoPSBTData() == psbt)
        #expect(throws: URError.self) { try UR(type: "psbt", bytes: psbt).cryptoPSBTData() }
        #expect(throws: URError.self) { try UR(type: "crypto-psbt", cbor: MiniCBOR.unsigned(5)).cryptoPSBTData() }
    }

    @Test func randomPartsNeverTrap() {
        // Random bodies with a valid scheme, type and sequence: they must be ignored.
        var x: UInt64 = 0xfeed_beef_dead_cafe
        func next() -> UInt64 { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x }
        for i in 0..<20_000 {
            let len = Int(next() % 120)
            let body = Bytewords.encode(Data((0..<len).map { _ in UInt8(truncatingIfNeeded: next()) }), style: .minimal)
            let d = URDecoder()
            d.receivePart("ur:crypto-psbt/\(i % 7 + 1)-\(i % 5 + 1)/" + body)
            d.receivePart("ur:crypto-psbt/" + body)
        }
    }
}
