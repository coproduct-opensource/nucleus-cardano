//// Tests for the canonical receipt encoder, including the CROSS-LANGUAGE
//// GOLDEN VECTOR that proves byte-for-byte parity with the Rust encoder in
//// `crates/nucleus-cardano-offchain/src/receipt.rs`.

use aiken/crypto.{verify_ed25519_signature}
use aiken/primitive/bytearray
use settlement/receipt.{ClearingReceipt, domain_tag, encode_receipt}

// ---------------------------------------------------------------------------
// Golden fixture — identical fields to the Rust `golden_receipt()` /
// `fixture()`. Frozen values emitted by the Rust encoder/signer.
// ---------------------------------------------------------------------------

// blake2b_256("auction-2026-05-31-alpha")
const golden_auction_id_hash: ByteArray =
  #"096a2b295f2ce95c88d2cea3ffcd313866ba0a1f13f660f1f04679c0c0f262e7"

// 29-byte winner: header 0x61 + 28 * 0xAB
const golden_winner: ByteArray =
  #"61abababababababababababababababababababababababababababab"

const golden_price: Int = 1500000000

const golden_nonce: Int = 72623859790382856

const golden_fee_bps: Int = 250

fn golden_receipt() -> ClearingReceipt {
  ClearingReceipt {
    auction_id_hash: golden_auction_id_hash,
    winner: golden_winner,
    clearing_price: golden_price,
    nonce: golden_nonce,
  }
}

// The exact 91-byte message the Rust side prints as GOLDEN_MSG.
const golden_msg: ByteArray =
  #"4e435331096a2b295f2ce95c88d2cea3ffcd313866ba0a1f13f660f1f04679c0c0f262e761abababababababababababababababababababababababababababab00000000000000000000000059682f00010203040506070800fa"

// GOLDEN_VKEY / GOLDEN_SIG from the Rust signer (ed25519-dalek, raw R||S).
const golden_vkey: ByteArray =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const golden_sig: ByteArray =
  #"f71a08748c7ab5ed91a5fc42139cc0f64c26009d0e2c0400d0a8797db80d67aae31a27a4171628a61cfca5fff26a88a5becaaa9e1052870de358fd31b51aaa00"

// ---------------------------------------------------------------------------
// Encoding tests
// ---------------------------------------------------------------------------

test domain_tag_is_ncs1() {
  domain_tag == #"4e435331"
}

test receipt_is_91_bytes() {
  bytearray.length(encode_receipt(golden_receipt(), golden_fee_bps)) == 91
}

/// THE GOLDEN VECTOR: the bytes this Aiken module builds must equal the bytes
/// the Rust encoder built. If either side's layout drifts, this fails here
/// AND in the Rust `golden_receipt_hex` test.
test golden_receipt_bytes_match() {
  encode_receipt(golden_receipt(), golden_fee_bps) == golden_msg
}

/// Sign-in-Rust / verify-in-Aiken: the signature the Rust signer produced over
/// the golden message verifies on-chain against the Rust verifying key.
test golden_signature_verifies() {
  verify_ed25519_signature(golden_vkey, golden_msg, golden_sig)
}

/// And it verifies when the message is REBUILT here rather than hardcoded —
/// closing the loop end-to-end.
test golden_signature_verifies_rebuilt() {
  verify_ed25519_signature(
    golden_vkey,
    encode_receipt(golden_receipt(), golden_fee_bps),
    golden_sig,
  )
}

/// Tampering with fee_bps (which is folded into the signed bytes) breaks the
/// signature — proves the fee schedule is bound into the message.
test golden_signature_rejects_wrong_fee() fail {
  verify_ed25519_signature(
    golden_vkey,
    encode_receipt(golden_receipt(), golden_fee_bps + 1),
    golden_sig,
  )
}
