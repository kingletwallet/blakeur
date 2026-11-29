//
//  CryptoAccount.swift
//
//  The wallet export types `crypto-output` (BCR-2020-010) and `crypto-account`
//  (BCR-2020-015) with their `crypto-hdkey` (303), `crypto-keypath` (304) and
//  `crypto-coin-info` (305). Shrike's "Output Descriptor" QR is a crypto-output
//  (SettingsController.getUROutputDescriptor); SeedSigner's "Export Xpub" QR is a
//  crypto-account (UrXpubQrEncoder). Only the structure is decoded here; whether a key
//  is acceptable for a wallet is the caller's decision.
//

import Foundation

public struct CryptoKeypath: Equatable, Sendable {
    public struct Component: Equatable, Sendable {
        /// nil for a wildcard (`*`).
        public let index: UInt32?
        public let hardened: Bool
    }
    public let components: [Component]
    public let sourceFingerprint: UInt32?
    public let depth: UInt64?
}

public struct CryptoHDKey: Equatable, Sendable {
    public let isMaster: Bool
    public let isPrivate: Bool
    public let keyData: Data
    public let chainCode: Data?
    /// From `use-info`: coin type (0 = bitcoin) and network (0 = mainnet, 1 = testnet).
    public let coinType: UInt64?
    public let network: UInt64?
    public let origin: CryptoKeypath?
    public let children: CryptoKeypath?
    public let parentFingerprint: UInt32?
}

public struct CryptoOutput: Equatable, Sendable {
    public enum Key: Equatable, Sendable {
        case hd(CryptoHDKey)
        /// An EC key, a multi-key or anything else: not a single HD key.
        case other(tag: UInt64?)
    }
    /// Script expression tags from the outside in, e.g. [400, 404] for sh(wpkh(...)).
    public let scriptExpressions: [UInt64]
    public let key: Key
}

public struct CryptoAccount: Equatable, Sendable {
    public let masterFingerprint: UInt32
    public let outputs: [CryptoOutput]
}

public extension UR {
    static let cryptoOutputType = "crypto-output"
    static let cryptoAccountType = "crypto-account"

    func cryptoOutput() throws -> CryptoOutput {
        try checkType(UR.cryptoOutputType)
        return try AccountParser.output(try CBORValue.decode(cbor))
    }

    func cryptoAccount() throws -> CryptoAccount {
        try checkType(UR.cryptoAccountType)
        let value = try CBORValue.decode(cbor)
        guard case .map = value,
              let fingerprint = try AccountParser.uint32(value[1]),
              case .array(let items)? = value[2], !items.isEmpty
        else { throw URError.invalidCBOR }
        return CryptoAccount(masterFingerprint: fingerprint, outputs: try items.map(AccountParser.output))
    }
}

private enum AccountParser {
    static let outputTag: UInt64 = 308, hdKeyTag: UInt64 = 303, keypathTag: UInt64 = 304, coinInfoTag: UInt64 = 305
    /// Script expressions of BCR-2020-010 (sh, wsh, pk, pkh, wpkh, combo, multi, sortedmulti,
    /// raw, tr, cosigner) and addr.
    static let scriptTags: Set<UInt64> = [307, 400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410]

    /// A crypto-output: script expression tags around a key. SeedSigner and urtypes write
    /// the outputs of an account without the 308 tag; it is accepted either way.
    static func output(_ value: CBORValue) throws -> CryptoOutput {
        var item = value
        if case .tagged(outputTag, let inner) = item { item = inner }
        var expressions: [UInt64] = []
        while case .tagged(let tag, let inner) = item, scriptTags.contains(tag) {
            expressions.append(tag)
            item = inner
        }
        guard !expressions.isEmpty else { throw URError.invalidCBOR }
        switch item {
        case .tagged(hdKeyTag, let map):
            return CryptoOutput(scriptExpressions: expressions, key: .hd(try hdKey(map)))
        case .tagged(let tag, _):
            return CryptoOutput(scriptExpressions: expressions, key: .other(tag: tag))
        case .map:
            // Untagged key or multi-key: not a plain HD key.
            return CryptoOutput(scriptExpressions: expressions, key: .other(tag: nil))
        default:
            throw URError.invalidCBOR
        }
    }

    static func hdKey(_ value: CBORValue) throws -> CryptoHDKey {
        guard case .map(let pairs) = value,
              pairs.allSatisfy({ if case .unsigned(1...10) = $0.key { true } else { false } }),
              case .bytes(let keyData)? = value[3]
        else { throw URError.invalidCBOR }
        let isMaster = try bool(value[1])
        let isPrivate = try bool(value[2])
        let chainCode: Data?
        switch value[4] {
        case nil: chainCode = nil
        case .bytes(let d)?: chainCode = d
        default: throw URError.invalidCBOR
        }
        var coinType: UInt64?, network: UInt64?
        if let info = value[5] {
            guard case .tagged(coinInfoTag, let map) = info, case .map = map else { throw URError.invalidCBOR }
            coinType = try unsigned(map[1])
            network = try unsigned(map[2])
        }
        if let name = value[9] { guard case .text = name else { throw URError.invalidCBOR } }
        if let note = value[10] { guard case .text = note else { throw URError.invalidCBOR } }
        return CryptoHDKey(isMaster: isMaster, isPrivate: isPrivate, keyData: keyData, chainCode: chainCode,
                           coinType: coinType, network: network,
                           origin: try value[6].map(keypath), children: try value[7].map(keypath),
                           parentFingerprint: try uint32(value[8]))
    }

    /// `{1: [index, hardened, ...], 2: source fingerprint, 3: depth}`; an index of `[]` is
    /// a wildcard.
    static func keypath(_ value: CBORValue) throws -> CryptoKeypath {
        guard case .tagged(keypathTag, let map) = value, case .map = map,
              case .array(let flat)? = map[1], flat.count % 2 == 0
        else { throw URError.invalidCBOR }
        var components: [CryptoKeypath.Component] = []
        for i in stride(from: 0, to: flat.count, by: 2) {
            guard case .bool(let hardened) = flat[i + 1] else { throw URError.invalidCBOR }
            switch flat[i] {
            case .unsigned(let n) where n < 0x8000_0000:
                components.append(.init(index: UInt32(n), hardened: hardened))
            case .array([]):
                components.append(.init(index: nil, hardened: hardened))
            default:
                throw URError.invalidCBOR
            }
        }
        return CryptoKeypath(components: components, sourceFingerprint: try uint32(map[2]),
                             depth: try unsigned(map[3]))
    }

    static func bool(_ value: CBORValue?) throws -> Bool {
        switch value {
        case nil: false
        case .bool(let b)?: b
        default: throw URError.invalidCBOR
        }
    }

    static func unsigned(_ value: CBORValue?) throws -> UInt64? {
        switch value {
        case nil: nil
        case .unsigned(let n)?: n
        default: throw URError.invalidCBOR
        }
    }

    static func uint32(_ value: CBORValue?) throws -> UInt32? {
        guard let n = try unsigned(value) else { return nil }
        guard n <= UInt64(UInt32.max) else { throw URError.invalidCBOR }
        return UInt32(n)
    }
}
