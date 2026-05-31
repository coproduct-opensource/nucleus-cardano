//// Nucleus Cardano externality ledger — CIP-68 state-thread UPDATE validator
//// (Plutus V3 / Conway).
////
//// Each agent owns a CIP-68 state-thread reference NFT locked at this script.
//// The UTXO carrying that NFT is, by definition, the agent's canonical
//// externality ledger. An off-chain ORACLE SET (N known Ed25519 keys, baked in
//// as a compile-time parameter) each signs the canonical ExternalityCheckpoint
//// that attests the agent's NEW cumulative externality + the Pigouvian tax
//// owed. To advance the ledger, a batcher presents that checkpoint + a LIST of
//// signatures in the redeemer. The validator advances the thread ONLY IF ALL
//// hold:
////
////   0. PARAMS_OK    — every oracle_vkey is 32B, the key list is non-empty and
////                     STRICTLY ascending (the dedup invariant), threshold is
////                     in [1, N], and every redeemer signature is 64B.
////   1. THRESHOLD    — `attested(oracle_vkeys, threshold, msg, sigs)` counts
////                     the DISTINCT authorized keys that have at least one valid
////                     Ed25519 sig over the canonical 116-byte checkpoint bytes
////                     and requires that count >= threshold. The 1-of-1 set is
////                     the migrated single-oracle v1 instance. The seam still
////                     upgrades to an Orcfax reference-input FactStatement.
////   2. BIND-TO-AGENT — checkpoint.agent_id_hash == datum.agent_id_hash.
////   3. MONOTONE/CONSISTENT — new_cumulative == old + delta AND delta >= 0 AND
////                     new_nonce > old.last_nonce AND new_cumulative >= old.
////   4. THREAD PRESERVED — exactly one continuing output to this script,
////                     carrying the SAME thread NFT (qty 1) with the advanced
////                     ledger as inline datum; and NO mint of the thread
////                     policy (NFT moved, never re-minted/burned).
////   5. PIGOUVIAN TAX — an output to `treasury_addr` of >= tax_amount MUST
////                     exist; the on-chain "retirement" of the externality
////                     debt. tax_amount >= 0.
////
//// The decentralization hook is the `attested` seam: today a threshold M-of-N
//// over a bonded multi-attestor set (>=1 source), upgradeable to include an
//// Orcfax reference-input FactStatement as one of the M attestations WITHOUT
//// touching guards 2-5 — `attested` is that seam. The canonical signed message
//// + the ExternalityLedger datum are UNCHANGED, so the cross-language golden
//// vector survives the single-key -> threshold migration verbatim.

use aiken/collection/list
use aiken/crypto.{Signature, VerificationKey, verify_ed25519_signature}
use aiken/primitive/bytearray
use cardano/address.{Address}
use cardano/assets.{PolicyId, lovelace_of, policies, quantity_of}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction, find_input,
}
use externality/checkpoint.{ExternalityCheckpoint, encode_checkpoint}

/// The per-agent externality ledger — laid out CIP-68-compatibly as the
/// reference-NFT datum's metadata payload (the CIP-68 wrapper carries
/// version=1 / extra=Void around these fields).
pub type ExternalityLedger {
  /// Immutable across the thread's life.
  agent_id_hash: ByteArray,
  /// Micro-units, monotone non-decreasing.
  cumulative_externality: Int,
  /// Strictly increasing.
  last_nonce: Int,
  /// Merkle root of underlying claims at this state.
  claims_root: ByteArray,
  /// Recorded for auditability; the ENFORCED key is the compile-time param
  /// (this datum copy is advisory).
  oracle_vkey: ByteArray,
}

/// Spend redeemer: the oracle-signed checkpoint plus a LIST of 64-byte Ed25519
/// signatures (each raw R || S). The list need not be full N — only `threshold`
/// valid signatures from DISTINCT authorized keys are required.
pub type Redeemer {
  checkpoint: ExternalityCheckpoint,
  signatures: List<Signature>,
}

/// The threshold M-of-N attestation seam. Counts the DISTINCT authorized keys
/// (`oracle_vkeys`) that have AT LEAST ONE valid Ed25519 signature in the
/// redeemer over the one shared canonical 116-byte checkpoint `msg`, and
/// requires that count be `>= threshold`.
///
/// DEDUP CORRECTNESS: dedup is on the KEY axis, not the signature axis. We
/// iterate the authorized key set — which `params_ok` proves is strictly
/// ascending, hence has no repeats — and each key contributes 0 or 1. So a
/// single signer cannot inflate the count by submitting the same signature
/// twice (Ed25519 is deterministic; a replayed/captured sig still maps to
/// exactly one authorized key), and a duplicate key in params (forbidden by the
/// strict-ascending check) cannot double-count. This mirrors the canonical
/// Aiken `has_enough_signers` ascending walk, but swaps `list.has(
/// extra_signatories, member)` for `list.any(sigs, verify(member, msg, _))`
/// because Nucleus oracles sign a DETACHED off-chain message, not the tx body.
///
/// UPGRADE PATH (non-breaking, signed message + datum UNCHANGED): one of the M
/// attestations may later be an Orcfax reference-input FactStatement, trusting
/// FS-token presence + feed_id prefix + created_at-in-validity-range rather than
/// re-verifying the publisher signature on-chain (see externality/orcfax.ak).
fn attested(
  oracle_vkeys: List<VerificationKey>,
  threshold: Int,
  checkpoint_bytes: ByteArray,
  signatures: List<Signature>,
) -> Bool {
  let count =
    list.foldl(
      oracle_vkeys,
      0,
      fn(vk, acc) {
        if list.any(
          signatures,
          fn(sig) { verify_ed25519_signature(vk, checkpoint_bytes, sig) },
        ) {
          acc + 1
        } else {
          acc
        }
      },
    )
  count >= threshold
}

/// True iff `keys` is non-empty, every key is 32B, and the list is STRICTLY
/// ascending by `bytearray.compare` (the no-duplicate-key invariant the dedup
/// in `attested` relies on). O(N) single pass.
fn vkeys_ok(keys: List<VerificationKey>) -> Bool {
  when keys is {
    [] -> False
    [only] -> bytearray.length(only) == 32
    [a, b, ..rest] ->
      bytearray.length(a) == 32 && bytearray.compare(a, b) == Less && vkeys_ok(
        [b, ..rest],
      )
  }
}

/// True iff every signature in the list is exactly 64 bytes.
fn sigs_ok(sigs: List<Signature>) -> Bool {
  list.all(sigs, fn(s) { bytearray.length(s) == 64 })
}

/// Find any output paying at least `min_lovelace` to `addr`. Reused verbatim
/// from the settlement engine's `paid_at_least`.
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

/// Collect the outputs paying back to `script_addr` that carry exactly one
/// thread NFT. The thread invariant requires EXACTLY ONE such output.
fn thread_continuations(
  outputs: List<Output>,
  script_addr: Address,
  policy: PolicyId,
  asset_name: ByteArray,
) -> List<Output> {
  when outputs is {
    [] -> []
    [o, ..rest] -> {
      let tail = thread_continuations(rest, script_addr, policy, asset_name)
      if o.address == script_addr && quantity_of(o.value, policy, asset_name) == 1 {
        [o, ..tail]
      } else {
        tail
      }
    }
  }
}

/// Decode the advanced ledger from a continuing output's inline datum and
/// check it equals the expected advance.
fn continuing_datum_ok(out: Output, expected: ExternalityLedger) -> Bool {
  when out.datum is {
    InlineDatum(d) -> {
      expect advanced: ExternalityLedger = d
      advanced == expected
    }
    _ -> False
  }
}

validator externality(
  oracle_vkeys: List<VerificationKey>,
  threshold: Int,
  treasury_addr: Address,
  thread_policy_id: PolicyId,
  thread_asset_name: ByteArray,
) {
  spend(
    datum: Option<ExternalityLedger>,
    redeemer: Redeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(old) = datum
    let c = redeemer.checkpoint

    // 0. PARAMS_OK — stdlib aliases are unconstrained, so enforce: the key set
    //    is non-empty / all-32B / strictly-ascending (the dedup invariant),
    //    threshold is in [1, N], and every redeemer signature is 64B.
    let n = list.length(oracle_vkeys)
    let params_ok = vkeys_ok(oracle_vkeys) && threshold >= 1 && threshold <= n && sigs_ok(
      redeemer.signatures,
    )

    // 1. THRESHOLD over the canonical checkpoint bytes (the `attested` seam):
    //    >= threshold DISTINCT authorized keys with a valid sig over `msg`.
    let msg = encode_checkpoint(c)
    let sig_ok = attested(oracle_vkeys, threshold, msg, redeemer.signatures)

    // 2. BIND-TO-AGENT — no cross-agent replay.
    let agent_ok = c.agent_id_hash == old.agent_id_hash

    // 3. MONOTONE / CONSISTENT — no history rewrite. delta >= 0 enforces
    //    retirable-debt-only-grows in v1 (the i128-wide field is forward-
    //    compat for downward corrections in a later version).
    let monotone_ok = c.delta >= 0 && c.new_cumulative == old.cumulative_externality + c.delta && c.new_nonce > old.last_nonce && c.new_cumulative >= old.cumulative_externality

    // 4. THREAD PRESERVED — resolve OUR script address from the spent input,
    //    require exactly one continuing output carrying the thread NFT with
    //    the advanced ledger as inline datum, and NO re-mint/burn of the
    //    thread policy.
    expect Some(own_input) = find_input(self.inputs, own_ref)
    let script_addr = own_input.output.address

    // 4a. SINGLE-SCRIPT-INPUT — bind the Pigouvian-tax obligation (and every
    //     per-advance obligation) to the SPECIFIC ledger UTXO being advanced.
    //     Today the tax output is matched globally (`paid_at_least` first-match
    //     scan), so it is only the single-continuation `_ -> False` branch that
    //     prevents N agents' advances in one tx from sharing a SINGLE treasury
    //     output (tax double-satisfaction). Requiring exactly one input at this
    //     script address makes the tax independently per-advance, so any future
    //     relaxation of the single-continuation rule (e.g. batching agents)
    //     cannot silently reintroduce the double-count. Defense-in-depth.
    let single_script_input =
      when list.filter(self.inputs, fn(i) { i.output.address == script_addr }) is {
        [_only] -> True
        _ -> False
      }
    let expected_ledger = ExternalityLedger {
      agent_id_hash: old.agent_id_hash,
      cumulative_externality: c.new_cumulative,
      last_nonce: c.new_nonce,
      claims_root: c.claims_root,
      oracle_vkey: old.oracle_vkey,
    }
    let continuations = thread_continuations(
      self.outputs,
      script_addr,
      thread_policy_id,
      thread_asset_name,
    )
    let no_thread_mint = !list_has_policy(policies(self.mint), thread_policy_id)
    let thread_ok = when continuations is {
      [only] -> continuing_datum_ok(only, expected_ledger) && no_thread_mint
      _ -> False
    }

    // 5. PIGOUVIAN TAX — the externality retirement. tax_amount >= 0 and an
    //    output to the treasury of >= tax_amount must exist.
    let tax_ok = c.tax_amount >= 0 && paid_at_least(
      self,
      treasury_addr,
      c.tax_amount,
    )

    params_ok && single_script_input && sig_ok && agent_ok && monotone_ok && thread_ok && tax_ok
  }

  else(_ctx) {
    fail
  }
}

/// True iff `policy` appears in the list of minted policies.
fn list_has_policy(ps: List<PolicyId>, policy: PolicyId) -> Bool {
  when ps is {
    [] -> False
    [p, ..rest] ->
      if p == policy {
        True
      } else {
        list_has_policy(rest, policy)
      }
  }
}
