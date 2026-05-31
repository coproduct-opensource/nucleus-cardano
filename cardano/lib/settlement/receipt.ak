//// Canonical clearing-receipt encoding for the Nucleus Cardano settlement
//// engine.
////
//// This module reconstructs the EXACT 108-byte message that the off-chain
//// clearer signs with Ed25519. The layout MUST stay byte-for-byte identical
//// to the Rust encoder in `crates/nucleus-cardano-offchain/src/receipt.rs`.
//// A golden vector cross-checks both sides (see `receipt.test.ak` and the
//// Rust `parity` test).
////
//// Wire layout (fixed-width big-endian concatenation, total = 108 bytes):
////
////   [0..4)    DOMAIN_TAG       4B   ASCII "NCS1" = 0x4E 0x43 0x53 0x31
////   [4..36)   auction_id_hash  32B  blake2b_256(auction_id_utf8)
////   [36..65)  winner           29B  Shelley addr header byte + 28B pkh
////   [65..81)  clearing_price    16B  u128 lovelace, big-endian
////   [81..89)  nonce             8B   u64, big-endian
////   [89..91)  fee_bps           2B   u16, big-endian
////
//// Fixed-width framing (rather than CBOR) is deliberate: it is trivially
//// reproducible on both sides with no canonical-form ambiguity (map ordering,
//// minimal-int rules, tag handling) to disagree on.

use aiken/primitive/bytearray

/// Domain separation tag: ASCII "NCS1" (Nucleus Cardano Settlement v1).
/// Prefixing the signed message with a constant domain tag guarantees a
/// signature produced here can never be replayed as any other Ed25519
/// message elsewhere in the system.
pub const domain_tag: ByteArray = #"4e435331"

/// The clearing receipt as it travels in the redeemer. `winner` is the
/// 29-byte canonical credential form (1 header byte + 28-byte payment
/// key-hash) — exactly the bytes the validator binds against the datum.
pub type ClearingReceipt {
  auction_id_hash: ByteArray,
  winner: ByteArray,
  clearing_price: Int,
  nonce: Int,
}

/// Rebuild the canonical 108-byte signed message from a receipt plus the
/// compile-time `fee_bps` parameter. `fee_bps` is folded into the signed
/// bytes so a malicious batcher cannot re-point a valid receipt at a
/// different fee schedule.
///
/// Width helpers come from stdlib `bytearray.from_int_big_endian(value, size)`
/// which is itself fixed-width big-endian — matching Rust's `to_be_bytes`.
pub fn encode_receipt(receipt: ClearingReceipt, fee_bps: Int) -> ByteArray {
  domain_tag
    |> bytearray.concat(receipt.auction_id_hash)
    |> bytearray.concat(receipt.winner)
    |> bytearray.concat(
        bytearray.from_int_big_endian(receipt.clearing_price, 16),
      )
    |> bytearray.concat(bytearray.from_int_big_endian(receipt.nonce, 8))
    |> bytearray.concat(bytearray.from_int_big_endian(fee_bps, 2))
}
