//
//  CryptoPSBT.swift
//
//  The `crypto-psbt` UR type (BCR-2020-006): a CBOR byte string holding the PSBT.
//
//  SeedSigner (privkeyio v0.8.7-unified-sighash.6) recognizes PSBTs with
//  `^UR:CRYPTO-PSBT/` and exports a signed PSBT only as `crypto-psbt`
//  (models/decode_qr.py, encode_qr.py UrPsbtQrEncoder), so this is the only type
//  accepted here; the later BCR name `psbt` is deliberately not.
//

import Foundation

public extension UR {
    static let cryptoPSBTType = "crypto-psbt"

    /// Wraps a serialized PSBT for display as `ur:crypto-psbt`.
    static func cryptoPSBT(_ psbt: Data) throws -> UR {
        try UR(type: cryptoPSBTType, bytes: psbt)
    }

    /// The PSBT bytes of a scanned `ur:crypto-psbt`. Throws for any other type, and for
    /// CBOR that is not exactly one byte string.
    func cryptoPSBTData() throws -> Data {
        try checkType(UR.cryptoPSBTType)
        do {
            return try MiniCBOR.decodeBytes(cbor)
        } catch {
            throw URError.invalidCBOR
        }
    }
}
