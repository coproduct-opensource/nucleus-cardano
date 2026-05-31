//// Tests for the canonical checkpoint encoder, including the CROSS-LANGUAGE
//// GOLDEN VECTOR that proves byte-for-byte parity with the Rust encoder in
//// `crates/nucleus-cardano-offchain/src/externality.rs`.

use aiken/crypto.{verify_ed25519_signature}
use aiken/primitive/bytearray
use externality/checkpoint.{
  ExternalityCheckpoint, domain_tag, encode_checkpoint, pow2_128,
}

// ---------------------------------------------------------------------------
// Golden fixture — identical fields to the Rust `golden_checkpoint()`.
// Frozen values emitted by the Rust encoder/signer (RFC-8032 seed).
// ---------------------------------------------------------------------------

// blake2b_256("agent-2026-05-31-alpha")
const golden_agent_id_hash: ByteArray =
  #"a6bc6f32bb8811180a0c84e69c4d4d76aa4237c7caa23c303468eac5bb092588"

const golden_delta: Int = 1500000000

const golden_new_cumulative: Int = 4500000000

const golden_new_nonce: Int = 72623859790382856

const golden_claims_root: ByteArray =
  #"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"

const golden_tax_amount: Int = 250000000

fn golden_checkpoint() -> ExternalityCheckpoint {
  ExternalityCheckpoint {
    agent_id_hash: golden_agent_id_hash,
    delta: golden_delta,
    new_cumulative: golden_new_cumulative,
    new_nonce: golden_new_nonce,
    claims_root: golden_claims_root,
    tax_amount: golden_tax_amount,
  }
}

// The exact 116-byte message the Rust side prints as GOLDEN_MSG.
const golden_msg: ByteArray =
  #"4e455831a6bc6f32bb8811180a0c84e69c4d4d76aa4237c7caa23c303468eac5bb09258800000000000000000000000059682f000000000000000000000000010c388d000102030405060708cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd000000000ee6b280"

// GOLDEN_VKEY / GOLDEN_SIG from the Rust oracle signer (ed25519-dalek, R||S).
const golden_vkey: ByteArray =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const golden_sig: ByteArray =
  #"ed0a230f956adfc335b28c0b477b2ec2906b281b6a3e9ab3a40d41a2d4919e2ea28cb2cf2d05e53583659d3065c23d03c554f3be42a77fb992daee7f372cd802"

// ---------------------------------------------------------------------------
// Encoding tests
// ---------------------------------------------------------------------------

test domain_tag_is_nex1() {
  domain_tag == #"4e455831"
}

test domain_tag_distinct_from_settlement() {
  domain_tag != #"4e435331"
}

test checkpoint_is_116_bytes() {
  bytearray.length(encode_checkpoint(golden_checkpoint())) == 116
}

/// THE GOLDEN VECTOR: the bytes this Aiken module builds must equal the bytes
/// the Rust encoder built. If either side's layout drifts, this fails here AND
/// in the Rust `checkpoint_bytes_match_aiken_golden` test.
test golden_checkpoint_bytes_match() {
  encode_checkpoint(golden_checkpoint()) == golden_msg
}

/// Sign-in-Rust / verify-in-Aiken: the signature the Rust oracle produced over
/// the golden message verifies on-chain against the Rust verifying key.
test golden_signature_verifies() {
  verify_ed25519_signature(golden_vkey, golden_msg, golden_sig)
}

/// And it verifies when the message is REBUILT here rather than hardcoded —
/// closing the loop end-to-end.
test golden_signature_verifies_rebuilt() {
  verify_ed25519_signature(
    golden_vkey,
    encode_checkpoint(golden_checkpoint()),
    golden_sig,
  )
}

/// Tampering with any signed field breaks the signature.
test golden_signature_rejects_tampered_cumulative() fail {
  let tampered = ExternalityCheckpoint {
    ..golden_checkpoint(),
    new_cumulative: golden_new_cumulative + 1,
  }
  verify_ed25519_signature(golden_vkey, encode_checkpoint(tampered), golden_sig)
}

/// A negative delta encodes as two's-complement big-endian over 2^128 — the
/// parity-critical case for the signed field. delta = -1 -> 16 * 0xFF.
test negative_delta_is_twos_complement() {
  let c = ExternalityCheckpoint { ..golden_checkpoint(), delta: -1 }
  let bytes = encode_checkpoint(c)
  // delta occupies [36..52).
  bytearray.slice(bytes, 36, 51) == #"ffffffffffffffffffffffffffffffff"
}

/// pow2_128 sanity: 2^128 has exactly 16 bytes when big-endian encoded as
/// (2^128 - 1).
test pow2_128_is_correct() {
  bytearray.from_int_big_endian(pow2_128 - 1, 16) == #"ffffffffffffffffffffffffffffffff"
}
