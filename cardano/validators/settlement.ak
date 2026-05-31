//// Nucleus Cardano settlement engine — escrow-clearing SPEND validator
//// (Plutus V3 / Conway).
////
//// An auction's winning bid is locked in an escrow UTXO at this script. The
//// off-chain clearer (a known Ed25519 key, baked in as a compile-time
//// parameter) signs a canonical ClearingReceipt. To spend the escrow, a
//// batcher presents that receipt + signature in the redeemer. The validator:
////
////   0. SINGLE-SCRIPT-INPUT — resolves the spent input via `own_ref` and
////                    requires it is the ONLY input at this script address.
////                    Without this, N escrows could be cleared by ONE shared
////                    set of seller/fee/refund outputs (double-satisfaction,
////                    Vacuumlabs Cardano Vulnerabilities #1/#2). The 1:1
////                    escrow:tx relationship makes the global output scan only
////                    able to satisfy THIS escrow's obligations.
////   1. SIGNATURE   — rebuilds the canonical signed bytes and verifies the
////                    Ed25519 signature against `clearer_vkey`.
////   2. BIND-TO-UTXO — receipt (auction_id_hash, winner, nonce) must equal the
////                    escrow datum's committed values (replay defense).
////   3. DEADLINE    — the tx validity-range upper bound must be finite AND
////                    <= the datum deadline (no open-ended upper bound).
////   4. FEE         — an output to `platform_addr` of >= floor(price*fee_bps/
////                    10000) MUST exist (tx is invalid without it).
////   5. PAYOUT      — an output to the seller of >= (price - fee) MUST exist.
////   6. CONSERVATION — price <= the REAL locked input value (NOT the datum's
////                    `escrow_amount`, which an attacker could forge — see
////                    Vacuumlabs #3 "Trust No UTxO"); the datum's declared
////                    escrow_amount must equal the locked value; and the
////                    unspent remainder (locked - price) is refunded to the
////                    bidder.
////
//// The decentralization hook is `clearer_vkey`: today it is a single trusted
//// clearer, but the same parameterization admits a future bonded/challengeable
//// clearer set without changing the on-chain payout logic.

use aiken/collection/list
use aiken/crypto.{Signature, VerificationKey, verify_ed25519_signature}
use aiken/interval.{Finite, IntervalBound}
use aiken/primitive/bytearray
use cardano/address.{Address, VerificationKey as VkCredential}
use cardano/assets.{lovelace_of}
use cardano/transaction.{Input, Output, OutputReference, Transaction, find_input}
use settlement/receipt.{ClearingReceipt, encode_receipt}

/// Escrow datum, committed when the auction's winning bid is locked.
pub type EscrowDatum {
  /// blake2b_256 of the auction id (32 bytes).
  auction_id_hash: ByteArray,
  /// Where the seller proceeds (price - fee) must be paid.
  seller: Address,
  /// Winner credential, 29-byte form. MUST equal `redeemer.receipt.winner`.
  bidder: ByteArray,
  /// Lovelace locked in this escrow.
  escrow_amount: Int,
  /// Settlement deadline, POSIXTime in milliseconds.
  deadline: Int,
  /// u64 nonce committed at escrow creation. MUST equal the receipt nonce.
  nonce: Int,
}

/// Spend redeemer: the signed clearing receipt plus its 64-byte Ed25519
/// signature (raw R || S).
pub type Redeemer {
  receipt: ClearingReceipt,
  signature: Signature,
}

/// Find any output paying at least `min_lovelace` to `addr`.
fn paid_at_least(self: Transaction, addr: Address, min_lovelace: Int) -> Bool {
  list_any_output(self.outputs, addr, min_lovelace)
}

fn list_any_output(
  outputs: List<Output>,
  addr: Address,
  min_lovelace: Int,
) -> Bool {
  when outputs is {
    [] -> False
    [o, ..rest] ->
      if o.address == addr && lovelace_of(o.value) >= min_lovelace {
        True
      } else {
        list_any_output(rest, addr, min_lovelace)
      }
  }
}

/// True iff the validity-range upper bound is FINITE and <= `deadline`.
/// An open-ended (PositiveInfinity) upper bound is rejected — otherwise a
/// batcher could clear an escrow arbitrarily far past its deadline.
fn within_deadline(self: Transaction, deadline: Int) -> Bool {
  let IntervalBound { bound_type, .. } = self.validity_range.upper_bound
  when bound_type is {
    Finite(upper) -> upper <= deadline
    _ -> False
  }
}

validator settlement(
  clearer_vkey: VerificationKey,
  platform_addr: Address,
  fee_bps: Int,
) {
  spend(
    datum: Option<EscrowDatum>,
    redeemer: Redeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(d) = datum
    let r = redeemer.receipt

    // 0. SINGLE-SCRIPT-INPUT — bind every payout obligation to the SPECIFIC
    //    escrow being spent. Resolve our own input, then require it is the
    //    ONLY input at this script address in the tx. Without this, two (or N)
    //    escrows sharing the same seller / the same `platform_addr` could be
    //    cleared by ONE shared set of outputs — the classic double-satisfaction
    //    class (Vacuumlabs Cardano Vulnerabilities #1/#2): each spend
    //    invocation independently scans the SAME outputs and each is satisfied
    //    by the single seller/fee/refund output, paying the platform once for N
    //    settlements. Requiring exactly one script input forces a 1:1 escrow:tx
    //    relationship, so the global output scan can only ever satisfy this one
    //    escrow's obligations.
    expect Some(own_input) = find_input(self.inputs, own_ref)
    let own_addr = own_input.output.address
    let single_script_input =
      when list.filter(self.inputs, fn(i) { i.output.address == own_addr }) is {
        [_only] -> True
        _ -> False
      }

    // CONSERVATION is derived from the REAL locked value of the spent input,
    // NOT the attacker-authorable `escrow_amount` datum field (Vacuumlabs #3,
    // "Trust No UTxO"): a forged datum claiming a small escrow_amount cannot
    // shrink the refund obligation, and surplus lovelace cannot leak out an
    // unconstrained change output.
    let locked = lovelace_of(own_input.output.value)

    // Parameter sanity: stdlib VerificationKey/Signature are unconstrained
    // ByteArray aliases, so enforce the lengths ourselves.
    let params_ok = bytearray.length(clearer_vkey) == 32 && bytearray.length(
      redeemer.signature,
    ) == 64 && fee_bps >= 0 && fee_bps <= 10000

    // 1. SIGNATURE over the canonical receipt bytes (fee_bps folded in).
    let msg = encode_receipt(r, fee_bps)
    let sig_ok = verify_ed25519_signature(clearer_vkey, msg, redeemer.signature)

    // 2. BIND-TO-UTXO — the signed receipt must be for THIS escrow.
    let bound_ok = r.auction_id_hash == d.auction_id_hash && r.winner == d.bidder && r.nonce == d.nonce

    // 3. DEADLINE — finite upper bound, <= datum deadline.
    let deadline_ok = within_deadline(self, d.deadline)

    // 4 + 5. FEE (enforced) + SELLER PAYOUT. Floor division matches the Rust
    // `fee_lovelace` helper exactly.
    let fee = r.clearing_price * fee_bps / 10000
    let seller_pay = r.clearing_price - fee
    let fee_ok = paid_at_least(self, platform_addr, fee)
    let seller_ok = paid_at_least(self, d.seller, seller_pay)

    // 6. CONSERVATION — cannot pay out more than escrowed; the unspent
    // remainder is the loser refund obligation, returned to the bidder side.
    // `locked` is the REAL lovelace in the spent input (not the datum's
    // `escrow_amount`), so an over-funded forged datum cannot let surplus leak
    // out an unconstrained change output. We also require the datum's declared
    // `escrow_amount` equals what is actually locked, rejecting any escrow
    // whose datum desynced from its value.
    let escrow_amount_ok = d.escrow_amount == locked
    let refund = locked - r.clearing_price
    let conservation_ok = r.clearing_price >= 0 && r.clearing_price <= locked
    // Refund recipient is the bidder credential (single-escrow-per-auction
    // model: the delta returns to whoever funded the escrow). A zero refund
    // needs no dedicated output.
    let refund_ok = if refund > 0 {
      any_output_to_credential(self.outputs, d.bidder, refund)
    } else {
      True
    }

    params_ok && single_script_input && sig_ok && bound_ok && deadline_ok && fee_ok && seller_ok && escrow_amount_ok && conservation_ok && refund_ok
  }

  else(_ctx) {
    fail
  }
}

/// True iff some output's payment credential is a VerificationKey hash equal
/// to the 28-byte payment key-hash of `winner_cred` (the 29-byte credential
/// form is `header_byte || pkh`) AND it carries at least `min_lovelace`.
fn any_output_to_credential(
  outputs: List<Output>,
  winner_cred: ByteArray,
  min_lovelace: Int,
) -> Bool {
  // Drop the 1-byte Shelley header to get the 28-byte payment key-hash.
  let pkh = bytearray.slice(winner_cred, 1, 28)
  when outputs is {
    [] -> False
    [o, ..rest] ->
      if output_pays_pkh(o, pkh) && lovelace_of(o.value) >= min_lovelace {
        True
      } else {
        any_output_to_credential(rest, winner_cred, min_lovelace)
      }
  }
}

fn output_pays_pkh(o: Output, pkh: ByteArray) -> Bool {
  when o.address.payment_credential is {
    VkCredential(vkh) -> vkh == pkh
    _ -> False
  }
}
