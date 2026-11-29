# BlakeUR: what came from URKit and what changed

Source: BlockchainCommons/URKit tag 15.1.0, commit c0a447560768e2552cf85a586dea8cfc26162891,
BSD-2-Clause-Patent (LICENSE-URKit.md). The first commit in this repository is the verbatim
copy; `git diff <first commit> -- Sources Tests` shows every change.

Copied: Bytewords, Utils, FountainUtils, RandomSampler, Xoshiro256, FountainEncoder,
FountainDecoder, UR, UREncoder, URDecoder, URUtils, and the tests BytewordsTests,
FountainCodesTests, URTests, TestUtils. Not copied: Bytemojis, Exports, URCodable/
UREncodable/URDecodable (DCBOR protocols).

Changes:
- BCSwiftDCBOR removed (its tree adds ~8 packages, two without a license file).
  MiniCBOR.swift encodes/decodes the three CBOR items UR needs; strict on decode.
  `UR.cbor` is the encoded bytes (`Data`) instead of a DCBOR value.
- `FountainEncoder.Part(cbor:)` range-checks every header value; URKit's `UInt32(n)`
  and `Int(n)` trap on out-of-range input.
- `FountainDecoder.validatePart` rejects seqNum 0 and a first part whose seqLen,
  messageLen and fragment length are out of bounds or inconsistent. In URKit, seqLen 0
  trips a precondition, messageLen beyond the fragments traps in joinFragments, and a
  huge seqLen allocates a set that large: a hostile QR code crashes the app.
- `URDecoder`: no `try!`; CBOR validation moves to the type accessor.
- CryptoPSBT.swift: `crypto-psbt` only, which is what SeedSigner reads and writes.
- Tests: `testCBOR` checks the fields via MiniCBOR instead of DCBOR's diagnostic();
  HardeningTests.swift is new.

Unchanged and identical to SeedSigner's Python port: a message shorter than the 10 byte
minimum fragment length cannot be encoded (URKit traps on `1...0`, SeedSigner asserts).
A PSBT is always longer.
