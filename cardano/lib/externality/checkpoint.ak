//// Canonical externality-checkpoint encoding for the Nucleus Cardano
//// externality ledger.
////
//// This module reconstructs the EXACT 116-byte message that the off-chain
//// oracle signs with Ed25519. The layout MUST stay byte-for-byte identical to
//// the Rust encoder in `crates/nucleus-cardano-offchain/src/externality.rs`.
//// A golden vector cross-checks both sides (see `checkpoint.test.ak` and the
//// Rust `externality_parity` test).
////
//// Wire layout (fixed-width big-endian concatenation, total = 116 bytes):
////
////   [0..4)     DOMAIN_TAG      4B   ASCII "NEX1" = 0x4E 0x45 0x58 0x31
////   [4..36)    agent_id_hash   32B  blake2b_256(agent_id_utf8)
////   [36..52)   delta           16B  i128 signed, two's-complement big-endian
////   [52..68)   new_cumulative   16B  u128 big-endian (micro-units)
////   [68..76)   new_nonce       8B   u64 big-endian (strictly monotone)
////   [76..108)  claims_root     32B  blake2b_256 merkle root of claims batch
////   [108..116) tax_amount      8B   u64 big-endian lovelace (Pigouvian tax)
////
//// Fixed-width framing (rather than CBOR) is deliberate: it is trivially
//// reproducible on both sides with no canonical-form ambiguity (map ordering,
//// minimal-int rules, tag handling) to disagree on.

use aiken/primitive/bytearray

/// Domain separation tag: ASCII "NEX1" (Nucleus EXternality v1). DISTINCT from
/// settlement's "NCS1" = #"4e435331": an externality signature can never be
/// replayed as a settlement receipt and vice-versa.
pub const domain_tag: ByteArray = #"4e455831"

/// The 116-byte canonical message length.
pub const checkpoint_len: Int = 116

/// The oracle-attested externality checkpoint as it travels in the redeemer.
///
/// `delta` is the signed change in cumulative externality (micro-units). It is
/// 16-byte / i128-wide on the wire for forward-compat, but the validator
/// additionally requires `delta >= 0` in v1.
pub type ExternalityCheckpoint {
  agent_id_hash: ByteArray,
  delta: Int,
  new_cumulative: Int,
  new_nonce: Int,
  claims_root: ByteArray,
  tax_amount: Int,
}

/// Rebuild the canonical 116-byte signed message from a checkpoint.
///
/// Width helpers come from stdlib `bytearray.from_int_big_endian(value, size)`
/// which is fixed-width big-endian. For `delta`, a NEGATIVE value is encoded
/// over the 2^128 modular representation (two's-complement big-endian) so it
/// matches Rust's `i128::to_be_bytes()`. We map a negative delta into its
/// non-negative 2^128 residue before encoding; non-negative deltas pass
/// through unchanged. (In v1 the validator constrains `delta >= 0`, but the
/// encoder stays faithful to the i128 wire contract for forward-compat and
/// parity.)
pub fn encode_checkpoint(c: ExternalityCheckpoint) -> ByteArray {
  let delta_u = if c.delta < 0 {
    // 2^128 + delta — the unsigned residue Rust's to_be_bytes produces.
    pow2_128 + c.delta
  } else {
    c.delta
  }
  domain_tag
    |> bytearray.concat(c.agent_id_hash)
    |> bytearray.concat(bytearray.from_int_big_endian(delta_u, 16))
    |> bytearray.concat(bytearray.from_int_big_endian(c.new_cumulative, 16))
    |> bytearray.concat(bytearray.from_int_big_endian(c.new_nonce, 8))
    |> bytearray.concat(c.claims_root)
    |> bytearray.concat(bytearray.from_int_big_endian(c.tax_amount, 8))
}

/// 2^128, the modular base for the signed-delta two's-complement encoding.
pub const pow2_128: Int = 340282366920938463463374607431768211456
