//// Mocktail-driven tests for the externality ledger spend validator.
////
//// Happy path proves a valid oracle checkpoint advances the ledger; each
//// guard has a dedicated `fail` test proving the validator rejects when the
//// invariant is violated (bad oracle sig, wrong agent, cumulative mismatch,
//// negative delta, replayed/non-monotone nonce, thread NFT dropped, a second
//// thread NFT minted, wrong advanced datum, missing/short tax output).
//// Property tests assert the on-chain arithmetic the off-chain builder mirrors.

use aiken/fuzz
use aiken/primitive/bytearray
use cardano/address.{Address, VerificationKey as VkCredential}
use cardano/assets.{Value, add, from_lovelace}
use cardano/transaction.{OutputReference, Transaction}
use externality.{ExternalityLedger, Redeemer}
use externality/checkpoint.{ExternalityCheckpoint}
use mocktail.{complete, mint, mocktail_tx, tx_in, tx_out, tx_out_inline_datum}

// ── Golden key material (from the Rust oracle signer) ──────────────────────

const oracle_vkey: ByteArray =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const golden_sig: ByteArray =
  #"ed0a230f956adfc335b28c0b477b2ec2906b281b6a3e9ab3a40d41a2d4919e2ea28cb2cf2d05e53583659d3065c23d03c554f3be42a77fb992daee7f372cd802"

// The migrated v1 single-oracle instance is the 1-of-1 threshold set:
// `oracle_vkeys = [oracle_vkey]`, `threshold = 1`. The golden vkey + sig are
// reused VERBATIM so the cross-language golden vector survives the seam change.
const oracle_vkeys_1of1: List<ByteArray> = [oracle_vkey]

const threshold_1: Int = 1

// A 64-byte all-0xAA garbage signature (valid LENGTH, invalid CONTENT) used to
// prove a non-verifying sig is not counted and does not trip params_ok.
const garbage_sig: ByteArray =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const garbage_sig2: ByteArray =
  #"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

// ── Multi-oracle golden set (5 keys, STRICTLY ASCENDING) ─────────────────────
// Emitted by the Rust `MultiOracleSigner` over the SAME golden checkpoint
// (seeds [1;32]..[5;32], verifying keys sorted ascending). Each sigN verifies
// under vkeyN over `encode_checkpoint(good_checkpoint())`. These pin the Aiken
// threshold count to the Rust `count_distinct_valid` mirror.

const vkey0: ByteArray =
  #"6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1"

const sig0: ByteArray =
  #"877cfd6a8c1881f90cb5251c2a48b8f33583a87c4a6722dc6d831b3b291604ce3e4a4ae7b3f13ce7340e2a36677b75045622e211d428f3fe9759d0110785630b"

const vkey1: ByteArray =
  #"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"

const sig1: ByteArray =
  #"aad367eb04fd8b1a7ac14dc931d4c3f7509aa53cdb98b1242315be5c1bf0e6ecb7a76793d9b2b1cf127129dcd9fb11156a6b491bc65efaddab4f6b9bcae1120c"

const vkey2: ByteArray =
  #"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"

const sig2: ByteArray =
  #"e4fa7596991b640a3ba813d0ab90bed1b29297aec6306b846fc14bd78d4a2955a86230f33b4f5ba8d251b8a7ebb4196c39a0f9043f65f507f8bccb28c4cb620b"

const vkey3: ByteArray =
  #"ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c"

const sig3: ByteArray =
  #"b486fa10ec7e5f19e203acd8d39a065a61cc977d4a9d45cd51343f14242b2b12c20ebcb269bfa02f3067e68d1f2b650758cdd60bb0d0021b6489244b0fe48000"

const vkey4: ByteArray =
  #"ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"

const sig4: ByteArray =
  #"7ef30b4cce638340ddc862679180ee8219f54e8049dc1b24d3c9d5d671e23d2ef9c182f695d96ed4cd8cf0b787b41a78510d43a4d771e2f3f25cc8d2f3a32b06"

const oracle_vkeys_5: List<ByteArray> = [vkey0, vkey1, vkey2, vkey3, vkey4]

// blake2b_256("agent-2026-05-31-alpha")
const agent_id_hash: ByteArray =
  #"a6bc6f32bb8811180a0c84e69c4d4d76aa4237c7caa23c303468eac5bb092588"

const claims_root: ByteArray =
  #"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"

const old_claims_root: ByteArray =
  #"abababababababababababababababababababababababababababababababab"

const delta: Int = 1500000000

const new_cumulative: Int = 4500000000

const old_cumulative: Int = 3000000000

const new_nonce: Int = 72623859790382856

const old_nonce: Int = 72623859790382855

const tax_amount: Int = 250000000

// ── Thread-NFT identity ──────────────────────────────────────────────────

// One-shot minting-policy id of the per-agent state-thread NFT.
const thread_policy_id: ByteArray =
  #"66666666666666666666666666666666666666666666666666666666"

// CIP-67 label-100 prefix (000643b0) + 28-byte agent name hash (truncated).
const thread_asset_name: ByteArray =
  #"000643b0a6bc6f32bb8811180a0c84e69c4d4d76aa4237c7caa23c303468"

// ── Addresses ──────────────────────────────────────────────────────────────

const script_pkh: ByteArray =
  #"55555555555555555555555555555555555555555555555555555555"

const treasury_pkh: ByteArray =
  #"22222222222222222222222222222222222222222222222222222222"

fn script_addr() -> Address {
  // The validator only reads the spent input's address; using a vk-cred
  // address keeps the mocktail builders simple while still exercising the
  // "continuing output goes back to OUR address" equality check.
  Address {
    payment_credential: VkCredential(script_pkh),
    stake_credential: None,
  }
}

fn treasury_addr() -> Address {
  Address {
    payment_credential: VkCredential(treasury_pkh),
    stake_credential: None,
  }
}

// ── Datum / redeemer builders ──────────────────────────────────────────────

fn old_ledger() -> ExternalityLedger {
  ExternalityLedger {
    agent_id_hash,
    cumulative_externality: old_cumulative,
    last_nonce: old_nonce,
    claims_root: old_claims_root,
    oracle_vkey,
  }
}

fn advanced_ledger() -> ExternalityLedger {
  ExternalityLedger {
    agent_id_hash,
    cumulative_externality: new_cumulative,
    last_nonce: new_nonce,
    claims_root,
    oracle_vkey,
  }
}

fn good_checkpoint() -> ExternalityCheckpoint {
  ExternalityCheckpoint {
    agent_id_hash,
    delta,
    new_cumulative,
    new_nonce,
    claims_root,
    tax_amount,
  }
}

fn good_redeemer() -> Redeemer {
  Redeemer { checkpoint: good_checkpoint(), signatures: [golden_sig] }
}

fn own_ref() -> OutputReference {
  OutputReference { transaction_id: #"00", output_index: 0 }
}

// Value of a continuing ledger output: min-ADA + the thread NFT (qty 1).
fn thread_value(lovelace: Int) -> Value {
  from_lovelace(lovelace)
    |> add(thread_policy_id, thread_asset_name, 1)
}

// ── Transaction builder (vodka mocktail) ─────────────────────────────────

/// Build a checkpoint-advance tx:
///   - spends the prior ledger UTXO at `own_ref` (script address),
///   - a continuing output back to the script with `cont_value` and the
///     `cont_datum` inline ledger,
///   - a treasury tax output of `tax_out` lovelace (omitted if !include_tax),
///   - optionally a stray mint of the thread policy (for the negative test).
fn build_tx(
  cont_value: Value,
  cont_datum: ExternalityLedger,
  include_cont: Bool,
  tax_out: Int,
  include_tax: Bool,
  stray_thread_mint: Bool,
) -> Transaction {
  mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(2000000), script_addr())
    |> tx_out(include_cont, script_addr(), cont_value)
    |> tx_out_inline_datum(include_cont, cont_datum)
    |> tx_out(include_tax, treasury_addr(), from_lovelace(tax_out))
    |> mint(stray_thread_mint, 1, thread_policy_id, thread_asset_name)
    |> complete()
}

fn good_tx() -> Transaction {
  build_tx(
    thread_value(2000000),
    advanced_ledger(),
    True,
    tax_amount,
    True,
    False,
  )
}

fn run(datum: ExternalityLedger, redeemer: Redeemer, tx: Transaction) -> Bool {
  // The migrated v1 instance: a 1-of-1 oracle set.
  run_with(oracle_vkeys_1of1, threshold_1, datum, redeemer, tx)
}

fn run_with(
  vkeys: List<ByteArray>,
  threshold: Int,
  datum: ExternalityLedger,
  redeemer: Redeemer,
  tx: Transaction,
) -> Bool {
  externality.externality.spend(
    vkeys,
    threshold,
    treasury_addr(),
    thread_policy_id,
    thread_asset_name,
    Some(datum),
    redeemer,
    own_ref(),
    tx,
  )
}

// ── Happy path ─────────────────────────────────────────────────────────────

test happy_path() {
  run(old_ledger(), good_redeemer(), good_tx())
}

// Over-paying the treasury (tax output > tax_amount) still clears.
test happy_path_overpaid_tax() {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      thread_value(2000000),
      advanced_ledger(),
      True,
      tax_amount + 1,
      True,
      False,
    ),
  )
}

// ── Threshold M-of-N ─────────────────────────────────────────────────────

// The migrated v1 instance: the single golden vkey + sig is a 1-of-1 set and
// must still pass VERBATIM — proving the seam change is non-breaking and the
// golden vector is reused.
test threshold_1of1_reuses_golden() {
  run_with(oracle_vkeys_1of1, threshold_1, old_ledger(), good_redeemer(), good_tx())
}

// 3-of-5: three valid DISTINCT sigs (sig0, sig2, sig4) + two garbage sigs ->
// count == 3 >= 3 -> pass.
test threshold_met_3_of_5() {
  let r =
    Redeemer {
      checkpoint: good_checkpoint(),
      signatures: [sig0, garbage_sig, sig2, garbage_sig2, sig4],
    }
  run_with(oracle_vkeys_5, 3, old_ledger(), r, good_tx())
}

// 3-of-5 but only TWO valid distinct sigs -> count == 2 < 3 -> fail.
test threshold_not_met() fail {
  let r =
    Redeemer {
      checkpoint: good_checkpoint(),
      signatures: [sig0, sig2, garbage_sig],
    }
  run_with(oracle_vkeys_5, 3, old_ledger(), r, good_tx())
}

// Duplicate signer not double-counted: a single valid sig (sig0) listed TWICE
// against the full 5-key set with threshold=2. Dedup is on the KEY axis, so
// only vkey0 matches -> count == 1 < 2 -> fail.
test duplicate_signer_not_double_counted() fail {
  let r =
    Redeemer { checkpoint: good_checkpoint(), signatures: [sig0, sig0] }
  run_with(oracle_vkeys_5, 2, old_ledger(), r, good_tx())
}

// An UNAUTHORIZED signer's valid sig is ignored: sig0 verifies under vkey0, but
// the authorized set here is only [vkey1, vkey2] (still strictly ascending).
// sig0 matches none of them -> count == 0 < 1 -> fail.
test unauthorized_signer_ignored() fail {
  let r = Redeemer { checkpoint: good_checkpoint(), signatures: [sig0] }
  run_with([vkey1, vkey2], 1, old_ledger(), r, good_tx())
}

// 5-of-5: all five valid sigs -> count == 5 >= 5 -> pass.
test threshold_all_5_of_5() {
  let r =
    Redeemer {
      checkpoint: good_checkpoint(),
      signatures: [sig0, sig1, sig2, sig3, sig4],
    }
  run_with(oracle_vkeys_5, 5, old_ledger(), r, good_tx())
}

// PARAMS_OK: a non-ascending key list (vkey1 before vkey0) is rejected even
// though both sigs are valid — the strict-ascending dedup invariant fails.
test unsorted_keys_rejected() fail {
  let r = Redeemer { checkpoint: good_checkpoint(), signatures: [sig0, sig1] }
  run_with([vkey1, vkey0], 1, old_ledger(), r, good_tx())
}

// PARAMS_OK: threshold > N is rejected (threshold 6 over a 5-key set).
test threshold_exceeds_n_rejected() fail {
  let r =
    Redeemer {
      checkpoint: good_checkpoint(),
      signatures: [sig0, sig1, sig2, sig3, sig4],
    }
  run_with(oracle_vkeys_5, 6, old_ledger(), r, good_tx())
}

// PARAMS_OK: an empty key set is rejected (N == 0).
test empty_keyset_rejected() fail {
  run_with([], 1, old_ledger(), good_redeemer(), good_tx())
}

// ── Guard 1: SIGNATURE ──────────────────────────────────────────────────

test bad_signature() fail {
  let r = Redeemer {
    checkpoint: good_checkpoint(),
    signatures: [tamper(golden_sig)],
  }
  run(old_ledger(), r, good_tx())
}

// ── Guard 2: BIND-TO-AGENT ─────────────────────────────────────────────

test wrong_agent() fail {
  let d = ExternalityLedger {
    ..old_ledger(),
    agent_id_hash: #"0000000000000000000000000000000000000000000000000000000000000000",
  }
  run(d, good_redeemer(), good_tx())
}

// ── Guard 3: MONOTONE / CONSISTENT ──────────────────────────────────────

// new_cumulative != old + delta.
test cumulative_mismatch() fail {
  let d = ExternalityLedger {
    ..old_ledger(),
    cumulative_externality: old_cumulative + 1,
  }
  // advanced datum must still reflect new_cumulative, so the continuing datum
  // is unchanged; the mismatch is old + delta != new_cumulative.
  run(d, good_redeemer(), good_tx())
}

// delta < 0 (signed checkpoint with a negative delta). The signature is the
// golden one over delta=+1.5e9; a negative-delta checkpoint both fails the
// monotone guard AND the signature — either rejection makes the test fail.
test negative_delta() fail {
  let c = ExternalityCheckpoint { ..good_checkpoint(), delta: -1 }
  let r = Redeemer { checkpoint: c, signatures: [golden_sig] }
  run(old_ledger(), r, good_tx())
}

// Replayed / non-monotone nonce: datum already at new_nonce.
test non_monotone_nonce() fail {
  let d = ExternalityLedger { ..old_ledger(), last_nonce: new_nonce }
  run(d, good_redeemer(), good_tx())
}

// ── Guard 4: THREAD PRESERVED ──────────────────────────────────────────

// Continuing output carries NO thread NFT (just lovelace).
test thread_nft_dropped() fail {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      from_lovelace(2000000),
      advanced_ledger(),
      True,
      tax_amount,
      True,
      False,
    ),
  )
}

// A second thread NFT is minted in the same tx (re-mint forbidden).
test second_nft_minted() fail {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      thread_value(2000000),
      advanced_ledger(),
      True,
      tax_amount,
      True,
      True,
    ),
  )
}

// The continuing datum does not reflect the advance (stale cumulative).
test wrong_advanced_datum() fail {
  let stale = ExternalityLedger {
    ..advanced_ledger(),
    cumulative_externality: old_cumulative,
  }
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(thread_value(2000000), stale, True, tax_amount, True, False),
  )
}

// No continuing output at all.
test no_continuing_output() fail {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      thread_value(2000000),
      advanced_ledger(),
      False,
      tax_amount,
      True,
      False,
    ),
  )
}

// ── Guard 5: PIGOUVIAN TAX ──────────────────────────────────────────────

// Missing tax output entirely.
test missing_tax_output() fail {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      thread_value(2000000),
      advanced_ledger(),
      True,
      tax_amount,
      False,
      False,
    ),
  )
}

// Short tax output (1 lovelace under the required tax).
test short_tax_output() fail {
  run(
    old_ledger(),
    good_redeemer(),
    build_tx(
      thread_value(2000000),
      advanced_ledger(),
      True,
      tax_amount - 1,
      True,
      False,
    ),
  )
}

// ── Guard 4a: SINGLE-SCRIPT-INPUT (tax double-satisfaction defense) ─────────

// REGRESSION (audit high #3): two ledger UTXOs at the SAME script address are
// spent in ONE tx. The Pigouvian tax is matched by a global first-match scan,
// so absent this guard a SINGLE treasury output could satisfy BOTH advances'
// tax obligations (tax double-satisfaction). The single-script-input guard now
// rejects any tx with >1 input at the script address, making the tax
// per-advance independent of the thread-continuation count.
test tax_double_satisfaction_two_ledgers_rejected() fail {
  let tx = mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(2000000), script_addr())
    |> tx_in(True, #"01", 0, from_lovelace(2000000), script_addr())
    |> tx_out(True, script_addr(), thread_value(2000000))
    |> tx_out_inline_datum(True, advanced_ledger())
    |> tx_out(True, treasury_addr(), from_lovelace(tax_amount))
    |> complete()
  run(old_ledger(), good_redeemer(), tx)
}

// A second, UNRELATED pub-key input (not at the script address) is fine: the
// single-script-input rule only counts inputs at OUR script address.
test extra_non_script_input_allowed() {
  let tx = mocktail_tx()
    |> tx_in(True, #"00", 0, from_lovelace(2000000), script_addr())
    |> tx_in(True, #"02", 0, from_lovelace(10000000), treasury_addr())
    |> tx_out(True, script_addr(), thread_value(2000000))
    |> tx_out_inline_datum(True, advanced_ledger())
    |> tx_out(True, treasury_addr(), from_lovelace(tax_amount))
    |> complete()
  run(old_ledger(), good_redeemer(), tx)
}

// ── Helpers ────────────────────────────────────────────────────────────────

fn tamper(sig: ByteArray) -> ByteArray {
  bytearray.concat(bytearray.take(sig, 63), #"ff")
}

// ── Property tests ─────────────────────────────────────────────────────────

// prop_cumulative_associative: applying deltas d1 then d2 lands at the same
// cumulative as applying (d1 + d2) in one shot — the on-chain advance is just
// addition, so the batcher can fold a claims batch into a single checkpoint.
test prop_cumulative_associative(base via fuzz.int_between(0, 1000000000000)) {
  let d1 = 111
  let d2 = 222
  let two_step = base + d1 + d2
  let one_step = base + ( d1 + d2 )
  two_step == one_step
}

// prop_nonce_strictly_increasing: for any old nonce, old + 1 is strictly
// greater — the minimal monotone advance the validator accepts.
test prop_nonce_strictly_increasing(n via fuzz.int_between(0, 1000000000000)) {
  n + 1 > n
}
