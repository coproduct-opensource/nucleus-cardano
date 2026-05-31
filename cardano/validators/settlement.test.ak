//// Mocktail-driven tests for the settlement spend validator.
////
//// Happy path proves a valid receipt clears the escrow; each guard has a
//// dedicated `fail` test proving the validator rejects when the invariant is
//// violated (bad signature, missing/short platform fee, wrong seller payout,
//// replayed nonce, winner mismatch, past deadline, open-ended validity,
//// over-spend). Property tests sweep random price and assert the fee/seller
//// arithmetic the validator enforces (and which the off-chain builder mirrors).

use aiken/fuzz
use aiken/primitive/bytearray
use cardano/address.{Address, VerificationKey as VkCredential}
use cardano/assets.{from_lovelace}
use cardano/transaction.{OutputReference, Transaction}
use mocktail.{complete, invalid_hereafter, mocktail_tx, tx_in, tx_out}
use settlement.{EscrowDatum, Redeemer}
use settlement/receipt.{ClearingReceipt}

// ── Golden key material (from the Rust signer; see receipt.test.ak) ────────

const clearer_vkey: ByteArray =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const golden_sig: ByteArray =
  #"f71a08748c7ab5ed91a5fc42139cc0f64c26009d0e2c0400d0a8797db80d67aae31a27a4171628a61cfca5fff26a88a5becaaa9e1052870de358fd31b51aaa00"

const auction_id_hash: ByteArray =
  #"096a2b295f2ce95c88d2cea3ffcd313866ba0a1f13f660f1f04679c0c0f262e7"

// 29-byte winner credential: header 0x61 + 28 * 0xAB.
const winner_cred: ByteArray =
  #"61abababababababababababababababababababababababababababab"

// The 28-byte payment key-hash (winner_cred without the 1-byte header).
const winner_pkh: ByteArray =
  #"abababababababababababababababababababababababababababab"

const fee_bps: Int = 250

const price: Int = 1500000000

const nonce: Int = 72623859790382856

const escrow_amount: Int = 2000000000

const deadline: Int = 2000000000

// Derived payouts (must match the validator's floor arithmetic).
// fee = price * 250 / 10000
const fee: Int = 37500000

// seller_pay = price - fee
const seller_pay: Int = 1462500000

// refund = escrow_amount - price
const refund: Int = 500000000

// ── Address fixtures ───────────────────────────────────────────────────────

const seller_pkh: ByteArray =
  #"11111111111111111111111111111111111111111111111111111111"

const platform_pkh: ByteArray =
  #"22222222222222222222222222222222222222222222222222222222"

// The escrow script address (the address of the spent input). The validator
// reads it from the resolved own-input and requires it is the ONLY script
// input in the tx.
const script_pkh: ByteArray =
  #"55555555555555555555555555555555555555555555555555555555"

fn addr(pkh: ByteArray) -> Address {
  Address { payment_credential: VkCredential(pkh), stake_credential: None }
}

fn script_addr() -> Address {
  addr(script_pkh)
}

fn seller_addr() -> Address {
  addr(seller_pkh)
}

fn platform_addr() -> Address {
  addr(platform_pkh)
}

fn winner_addr() -> Address {
  addr(winner_pkh)
}

// ── Datum / redeemer builders ──────────────────────────────────────────────

fn good_datum() -> EscrowDatum {
  EscrowDatum {
    auction_id_hash,
    seller: seller_addr(),
    bidder: winner_cred,
    escrow_amount,
    deadline,
    nonce,
  }
}

fn good_receipt() -> ClearingReceipt {
  ClearingReceipt {
    auction_id_hash,
    winner: winner_cred,
    clearing_price: price,
    nonce,
  }
}

fn good_redeemer() -> Redeemer {
  Redeemer { receipt: good_receipt(), signature: golden_sig }
}

fn own_ref() -> OutputReference {
  OutputReference { transaction_id: #"00", output_index: 0 }
}

// ── Transaction builder (vodka mocktail) ─────────────────────────────────

/// Build a tx that SPENDS the escrow script input (carrying `locked`
/// lovelace at `own_ref`) and pays seller / platform / refund the given
/// amounts with a finite validity-range upper bound at `ttl`.
fn build_tx(
  seller_amt: Int,
  platform_amt: Int,
  refund_amt: Int,
  include_platform: Bool,
  include_refund: Bool,
  ttl: Int,
) -> Transaction {
  build_tx_locked(
    escrow_amount,
    seller_amt,
    platform_amt,
    refund_amt,
    include_platform,
    include_refund,
    ttl,
  )
}

/// Same as `build_tx` but with an explicit `locked` value on the spent escrow
/// input — exercises the conservation-against-real-value guard.
fn build_tx_locked(
  locked: Int,
  seller_amt: Int,
  platform_amt: Int,
  refund_amt: Int,
  include_platform: Bool,
  include_refund: Bool,
  ttl: Int,
) -> Transaction {
  mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(locked), script_addr())
    |> tx_out(True, seller_addr(), from_lovelace(seller_amt))
    |> tx_out(include_platform, platform_addr(), from_lovelace(platform_amt))
    |> tx_out(include_refund, winner_addr(), from_lovelace(refund_amt))
    |> invalid_hereafter(True, ttl)
    |> complete()
}

fn good_tx() -> Transaction {
  build_tx(seller_pay, fee, refund, True, True, deadline)
}

fn run(datum: EscrowDatum, redeemer: Redeemer, tx: Transaction) -> Bool {
  settlement.settlement.spend(
    clearer_vkey,
    platform_addr(),
    fee_bps,
    Some(datum),
    redeemer,
    own_ref(),
    tx,
  )
}

// ── Happy path ─────────────────────────────────────────────────────────────

test happy_path() {
  run(good_datum(), good_redeemer(), good_tx())
}

// ttl strictly before the deadline still passes (upper bound <= deadline).
test happy_path_early_ttl() {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay, fee, refund, True, True, deadline - 1),
  )
}

// ── Guards ───────────────────────────────────────────────────────────────

// Bad signature: flip the last byte. verify_ed25519_signature returns False.
test bad_signature() fail {
  let r = Redeemer { receipt: good_receipt(), signature: tamper(golden_sig) }
  run(good_datum(), r, good_tx())
}

// Missing platform fee output entirely.
test missing_fee_output() fail {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay, fee, refund, False, True, deadline),
  )
}

// Short platform fee output (1 lovelace under the required fee).
test short_fee_output() fail {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay, fee - 1, refund, True, True, deadline),
  )
}

// Seller underpaid.
test wrong_seller_payout() fail {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay - 1, fee, refund, True, True, deadline),
  )
}

// Missing loser refund output.
test missing_refund_output() fail {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay, fee, refund, True, False, deadline),
  )
}

// Replay: datum nonce differs from the signed receipt nonce.
test replayed_nonce() fail {
  let d = EscrowDatum { ..good_datum(), nonce: nonce + 1 }
  run(d, good_redeemer(), good_tx())
}

// Wrong winner bound in datum.
test winner_mismatch() fail {
  let d = EscrowDatum {
    ..good_datum(),
    bidder: #"61cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
  }
  run(d, good_redeemer(), good_tx())
}

// Deadline exceeded: ttl after the datum deadline.
test past_deadline() fail {
  run(
    good_datum(),
    good_redeemer(),
    build_tx(seller_pay, fee, refund, True, True, deadline + 1),
  )
}

// Open-ended (infinite) upper bound is rejected: no invalid_hereafter call,
// so the mocktail validity-range upper bound stays PositiveInfinity.
test open_ended_validity() fail {
  let tx = mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(escrow_amount), script_addr())
    |> tx_out(True, seller_addr(), from_lovelace(seller_pay))
    |> tx_out(True, platform_addr(), from_lovelace(fee))
    |> tx_out(True, winner_addr(), from_lovelace(refund))
    |> complete()
  run(good_datum(), good_redeemer(), tx)
}

// Over-spend: clearing_price exceeds the REAL locked value. The locked input
// holds (price - 1); the datum's escrow_amount matches it, so this isolates
// the conservation-against-real-value guard.
test overspend() fail {
  let d = EscrowDatum { ..good_datum(), escrow_amount: price - 1 }
  run(
    d,
    good_redeemer(),
    build_tx_locked(price - 1, seller_pay, fee, refund, True, True, deadline),
  )
}

// ── Guard 0: SINGLE-SCRIPT-INPUT (double-satisfaction) ─────────────────────

// REGRESSION (audit critical #1): two escrow UTXOs at the SAME script address
// are spent in ONE tx. Under the old global-output-scan validator, each spend
// invocation independently found the single seller/fee/refund output set and
// returned True, letting an attacker clear N escrows while paying out once.
// The single-script-input guard now rejects ANY tx with >1 input at the script
// address. (The validator runs per-input; we assert that the per-input check
// here, with two script inputs present, fails.)
test double_satisfaction_two_escrows_rejected() fail {
  let tx = mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(escrow_amount), script_addr())
    |> tx_in(True, #"01", 0, from_lovelace(escrow_amount), script_addr())
    |> tx_out(True, seller_addr(), from_lovelace(seller_pay))
    |> tx_out(True, platform_addr(), from_lovelace(fee))
    |> tx_out(True, winner_addr(), from_lovelace(refund))
    |> invalid_hereafter(True, deadline)
    |> complete()
  run(good_datum(), good_redeemer(), tx)
}

// A second, UNRELATED pub-key input (not at the script address) is fine: the
// single-script-input rule only counts inputs at OUR script address, so a
// batcher can still supply fee/collateral inputs from its own wallet.
test extra_non_script_input_allowed() {
  let tx = mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(escrow_amount), script_addr())
    |> tx_in(True, #"02", 0, from_lovelace(10000000), platform_addr())
    |> tx_out(True, seller_addr(), from_lovelace(seller_pay))
    |> tx_out(True, platform_addr(), from_lovelace(fee))
    |> tx_out(True, winner_addr(), from_lovelace(refund))
    |> invalid_hereafter(True, deadline)
    |> complete()
  run(good_datum(), good_redeemer(), tx)
}

// REGRESSION (audit critical #2, Vector B — value desync): a forged datum
// claims escrow_amount = price (refund would be 0) but the input REALLY holds
// 2x the price. Under the old validator the surplus could leak out an
// unconstrained change output. Conservation now reads the REAL locked value
// AND requires escrow_amount == locked, so the desynced datum is rejected.
test forged_datum_undervalues_escrow_rejected() fail {
  let d = EscrowDatum { ..good_datum(), escrow_amount: price }
  run(
    d,
    good_redeemer(),
    build_tx_locked(price * 2, seller_pay, fee, refund, True, True, deadline),
  )
}

// REGRESSION (audit critical #2): even with a HONEST refund output, if the
// declared escrow_amount disagrees with the real locked value the tx is
// rejected — the datum cannot lie about how much is escrowed.
test datum_escrow_amount_must_match_locked() fail {
  // datum says escrow_amount, but only (escrow_amount - 1) is really locked.
  run(
    good_datum(),
    good_redeemer(),
    build_tx_locked(
      escrow_amount - 1,
      seller_pay,
      fee,
      refund - 1,
      True,
      True,
      deadline,
    ),
  )
}

// ── Helpers ────────────────────────────────────────────────────────────────

// Flip the last byte of a 64-byte signature to invalidate it.
fn tamper(sig: ByteArray) -> ByteArray {
  bytearray.concat(bytearray.take(sig, 63), #"ff")
}

// ── Property tests ─────────────────────────────────────────────────────────

// fee = price * fee_bps / 10000 (integer floor) and seller_pay = price - fee
// must always reconstruct price with both parts non-negative, for any price.
// This is exactly the arithmetic the off-chain builder must match.
test prop_fee_split_conserves(pp via fuzz.int_between(0, 100000000000)) {
  let f = pp * fee_bps / 10000
  let s = pp - f
  f + s == pp && f >= 0 && s >= 0
}

// Higher fee_bps never yields a smaller fee (monotonicity), for any price.
test prop_fee_monotone(pp via fuzz.int_between(0, 100000000000)) {
  let lo = pp * 100 / 10000
  let hi = pp * 1000 / 10000
  lo <= hi
}
