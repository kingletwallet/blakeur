//
//  MiniCBOR.swift
//
//  Replaces URKit's dependency on BCSwiftDCBOR with the three CBOR items UR actually
//  needs: unsigned integers (major type 0), byte strings (2) and arrays (4).
//
//  Encoding always uses the shortest form, which is what DCBOR and SeedSigner's
//  cbor_lite produce. Decoding is strict, because its input comes from a camera:
//  definite lengths only, shortest form required, every length checked against the
//  bytes actually remaining, and nothing may follow the top-level item.
//

import Foundation

public enum MiniCBORError: LocalizedError, Equatable {
    case truncated
    case unexpectedType
    case nonCanonical
    case unsupportedAdditionalInfo
    case trailingBytes
    case tooLarge

    public var errorDescription: String? {
        switch self {
        case .truncated: return "CBOR: input ends early."
        case .unexpectedType: return "CBOR: unexpected item type."
        case .nonCanonical: return "CBOR: length or value not in shortest form."
        case .unsupportedAdditionalInfo: return "CBOR: indefinite or reserved length."
        case .trailingBytes: return "CBOR: bytes after the item."
        case .tooLarge: return "CBOR: value out of range."
        }
    }
}

enum MiniCBOR {
    static let unsignedType: UInt8 = 0
    static let bytesType: UInt8 = 2
    static let arrayType: UInt8 = 4

    // MARK: Encoding

    static func header(_ major: UInt8, _ value: UInt64) -> Data {
        let m = major << 5
        switch value {
        case 0..<24:
            return Data([m | UInt8(value)])
        case 24...0xff:
            return Data([m | 24, UInt8(value)])
        case 0x100...0xffff:
            return Data([m | 25]) + bigEndian(value, count: 2)
        case 0x1_0000...0xffff_ffff:
            return Data([m | 26]) + bigEndian(value, count: 4)
        default:
            return Data([m | 27]) + bigEndian(value, count: 8)
        }
    }

    private static func bigEndian(_ value: UInt64, count: Int) -> Data {
        Data((0..<count).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) })
    }

    static func unsigned(_ value: UInt64) -> Data { header(unsignedType, value) }

    static func bytes(_ data: Data) -> Data { header(bytesType, UInt64(data.count)) + data }

    static func array(_ encodedItems: [Data]) -> Data {
        encodedItems.reduce(header(arrayType, UInt64(encodedItems.count)), +)
    }

    // MARK: Decoding

    /// Reads items from `data` front to back.
    struct Reader {
        private let data: [UInt8]
        private var pos = 0

        init(_ data: Data) { self.data = [UInt8](data) }

        var isAtEnd: Bool { pos == data.count }

        /// Reads a header of the given major type and returns its argument.
        mutating func readHeader(major: UInt8) throws -> UInt64 {
            guard pos < data.count else { throw MiniCBORError.truncated }
            let initial = data[pos]
            pos += 1
            guard initial >> 5 == major else { throw MiniCBORError.unexpectedType }
            let info = initial & 0x1f
            let value: UInt64
            let minimum: UInt64
            switch info {
            case 0..<24:
                return UInt64(info)
            case 24:
                value = try readBigEndian(count: 1); minimum = 24
            case 25:
                value = try readBigEndian(count: 2); minimum = 0x100
            case 26:
                value = try readBigEndian(count: 4); minimum = 0x1_0000
            case 27:
                value = try readBigEndian(count: 8); minimum = 0x1_0000_0000
            default:
                throw MiniCBORError.unsupportedAdditionalInfo
            }
            guard value >= minimum else { throw MiniCBORError.nonCanonical }
            return value
        }

        private mutating func readBigEndian(count: Int) throws -> UInt64 {
            guard data.count - pos >= count else { throw MiniCBORError.truncated }
            var value: UInt64 = 0
            for _ in 0..<count {
                value = value << 8 | UInt64(data[pos])
                pos += 1
            }
            return value
        }

        mutating func readUnsigned() throws -> UInt64 { try readHeader(major: MiniCBOR.unsignedType) }

        mutating func readBytes() throws -> Data {
            let len = try readHeader(major: MiniCBOR.bytesType)
            // Compare before converting, so a huge length cannot overflow or allocate.
            guard len <= UInt64(data.count - pos) else { throw MiniCBORError.truncated }
            let n = Int(len)
            defer { pos += n }
            return Data(data[pos..<pos + n])
        }

        mutating func readArrayCount() throws -> UInt64 { try readHeader(major: MiniCBOR.arrayType) }

        func requireEnd() throws {
            guard isAtEnd else { throw MiniCBORError.trailingBytes }
        }
    }

    /// Decodes a CBOR item that must be exactly one byte string.
    static func decodeBytes(_ cbor: Data) throws -> Data {
        var r = Reader(cbor)
        let bytes = try r.readBytes()
        try r.requireEnd()
        return bytes
    }
}
