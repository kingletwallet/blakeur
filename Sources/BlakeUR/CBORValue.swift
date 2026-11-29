//
//  CBORValue.swift
//
//  A strict decoder for the CBOR subset the account types need: unsigned and negative
//  integers, byte and text strings, arrays, maps, tags, booleans and null. Like
//  MiniCBOR it reads hostile camera input, so it rejects instead of trapping:
//  definite lengths only, shortest-form arguments, lengths checked against the bytes
//  remaining, bounded nesting, unique map keys, valid UTF-8, nothing after the item.
//  Floats, undefined and other simple values are refused.
//

import Foundation

public indirect enum CBORValue: Equatable, Sendable {
    case unsigned(UInt64)
    case negative(UInt64)  // the value is -1 - n
    case bytes(Data)
    case text(String)
    case array([CBORValue])
    case map([CBORPair])
    case tagged(UInt64, CBORValue)
    case bool(Bool)
    case null

    /// Nesting deeper than this is refused; the account types need five levels.
    public static let maxDepth = 24

    public static func decode(_ data: Data) throws -> CBORValue {
        var reader = Reader(data)
        let value = try reader.read(depth: 0)
        guard reader.isAtEnd else { throw MiniCBORError.trailingBytes }
        return value
    }

    /// The value under `key` in a map with unsigned keys, or nil.
    public subscript(key: UInt64) -> CBORValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.key == .unsigned(key) }?.value
    }

    private struct Reader {
        private let data: [UInt8]
        private var pos = 0

        init(_ data: Data) { self.data = [UInt8](data) }

        var isAtEnd: Bool { pos == data.count }
        var remaining: Int { data.count - pos }

        mutating func read(depth: Int) throws -> CBORValue {
            guard depth <= CBORValue.maxDepth else { throw MiniCBORError.tooLarge }
            guard pos < data.count else { throw MiniCBORError.truncated }
            let initial = data[pos]
            let major = initial >> 5
            if major == 7 {
                pos += 1
                switch initial & 0x1f {
                case 20: return .bool(false)
                case 21: return .bool(true)
                case 22: return .null
                default: throw MiniCBORError.unexpectedType
                }
            }
            let argument = try readArgument()
            switch major {
            case 0:
                return .unsigned(argument)
            case 1:
                return .negative(argument)
            case 2:
                return .bytes(Data(try take(argument)))
            case 3:
                // String(bytes:encoding:) returns nil for invalid UTF-8 instead of repairing it.
                guard let s = String(bytes: try take(argument), encoding: .utf8) else {
                    throw MiniCBORError.unexpectedType
                }
                return .text(s)
            case 4:
                // Every item takes at least one byte, so a count beyond what is left is false.
                guard argument <= UInt64(remaining) else { throw MiniCBORError.truncated }
                var items: [CBORValue] = []
                for _ in 0..<argument { items.append(try read(depth: depth + 1)) }
                return .array(items)
            case 5:
                guard argument <= UInt64(remaining / 2) else { throw MiniCBORError.truncated }
                var pairs: [CBORPair] = []
                for _ in 0..<argument {
                    let key = try read(depth: depth + 1)
                    guard !pairs.contains(where: { $0.key == key }) else { throw MiniCBORError.nonCanonical }
                    pairs.append(CBORPair(key: key, value: try read(depth: depth + 1)))
                }
                return .map(pairs)
            case 6:
                return .tagged(argument, try read(depth: depth + 1))
            default:
                throw MiniCBORError.unexpectedType
            }
        }

        /// The header's argument in shortest form; indefinite lengths are refused.
        private mutating func readArgument() throws -> UInt64 {
            let info = data[pos] & 0x1f
            pos += 1
            let count: Int, minimum: UInt64
            switch info {
            case 0..<24: return UInt64(info)
            case 24: count = 1; minimum = 24
            case 25: count = 2; minimum = 0x100
            case 26: count = 4; minimum = 0x1_0000
            case 27: count = 8; minimum = 0x1_0000_0000
            default: throw MiniCBORError.unsupportedAdditionalInfo
            }
            var value: UInt64 = 0
            for byte in try take(UInt64(count)) { value = value << 8 | UInt64(byte) }
            guard value >= minimum else { throw MiniCBORError.nonCanonical }
            return value
        }

        private mutating func take(_ length: UInt64) throws -> ArraySlice<UInt8> {
            // Compare before converting, so a huge length cannot overflow or allocate.
            guard length <= UInt64(remaining) else { throw MiniCBORError.truncated }
            let n = Int(length)
            defer { pos += n }
            return data[pos..<pos + n]
        }
    }
}

public struct CBORPair: Equatable, Sendable {
    public let key: CBORValue
    public let value: CBORValue
}
