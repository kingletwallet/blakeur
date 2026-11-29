//
//  UR.swift
//
//  Copyright © 2020 by Blockchain Commons, LLC
//  Licensed under the "BSD-2-Clause Plus Patent License"
//

import Foundation

public enum URError: LocalizedError {
    case invalidType
    case unexpectedType
    case invalidCBOR
    
    public var errorDescription: String? {
        switch self {
        case .invalidType:
            return "Invalid UR type."
        case .unexpectedType:
            return "Unexpected UR type."
        case .invalidCBOR:
            return "Invalid CBOR."
        }
    }
}

public struct UR: Equatable, CustomStringConvertible {
    public let type: String
    /// BlakeUR: the encoded CBOR bytes, not a DCBOR value. Interpreting them is up to the
    /// type-specific accessor (see `cryptoPSBT`).
    public let cbor: Data

    public init(type: String, cbor: Data) throws {
        guard type.isURType else { throw URError.invalidType }
        self.type = type
        self.cbor = cbor
    }

    /// A UR whose payload is a single CBOR byte string (e.g. "bytes", "crypto-psbt").
    public init(type: String, bytes: Data) throws {
        try self.init(type: type, cbor: MiniCBOR.bytes(bytes))
    }

    public init(urString: String) throws {
        self = try URDecoder.decode(urString)
    }
}

public extension UR {
    var string: String {
        UREncoder.encode(self)
    }
    
    var qrString: String {
        string.uppercased()
    }
    
    var qrData: Data {
        qrString.data(using: .utf8)!
    }
    
    var description: String {
        string
    }

    func checkType(_ type: String) throws {
        guard self.type == type else {
            throw URError.unexpectedType
        }
    }
    
    func checkTypes(_ types: [String]) throws {
        guard types.contains(self.type) else {
            throw URError.unexpectedType
        }
    }
}
