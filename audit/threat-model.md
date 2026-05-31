# Nucleus Cardano — Threat Model

Scope: the on-chain settlement + externality validators and the off-chain
signer/batcher. See [`README.md`](README.md) for the full document index.

## 1. Assets

| Asset | Where it lives | What protects it |
| --- | --- | --- |
| **Escrowed bid lovelace** | A UTXO at the `settlement` script. | The spend validator: only a clearer-signed receipt bound to this escrow's datum can release it, and only into the exact seller/fee/refund split. |
| **Platform fee revenue** | An output to the compile-time `platform_addr`. | `fee_ok`: an output of `>= floor(price*fee_bps/10000)` to `platform_addr` must exist, AND the single-script-input rule prevents one fee output from settling N escrows. |
| **Per-agent externality ledger state** | A UTXO carrying the one-shot thread NFT at the `externality` script. | The thread-NFT continuation invariant (exactly one continuing output carrying the NFT, no re-mint) + monotone nonce. |
| **Pigouvian tax (treasury revenue)** | An output to the compile-time `treasury_addr`. | `tax_ok` + single-script-input (so the tax is per-advance, not shared across batched advances). |
| **Clearer / oracle signing keys** | Off-chain (HSM/keystore; out of on-chain scope). | Key custody is an operational control; on-chain we only trust the *public* keys baked in as compile-time params. |

## 2. Trust boundaries

```
   off-chain (trusted to SIGN, not to be honest beyond the signature)
   ┌───────────────────────────────────────────────┐
   │ clearer / oracle set  ──signs──▶ ClearingReceipt / ExternalityCheckpoint
   │ batcher (UNTRUSTED)   ──builds─▶ Conway tx (presents receipt + sig)
   └───────────────────────────────────────────────┘
                              │  redeemer
                              ▼
   on-chain (trustless; the validator is the only authority)
   ┌───────────────────────────────────────────────┐
   │ settlement.spend / externality.spend           │
   │  - verifies the detached Ed25519 signature      │
   │  - binds the receipt/checkpoint to THIS UTXO    │
   │  - enforces the payout / conservation / tax split│
   └───────────────────────────────────────────────┘
```

- The **batcher is fully untrusted.** It chooses inputs, outputs, validity
  range, and redeemer freely. Every guarantee must hold against an adversarial
  batcher.
- The **clearer/oracle is trusted only to the extent of its signature**: it
  authorizes a *price* (settlement) or a *cumulative + tax* (externality). It
  cannot move funds anywhere other than the validator-enforced split, and a
  captured signature must not be replayable onto a different UTXO (see §3, the
  in-tx replay vector, now blocked by single-script-input).
- The **ledger / eUTXO model is trusted** per its documented semantics. We do
  **not** trust datums on unauthenticated UTXOs (see "Trust No UTxO" below).

## 3. Attacker model and remediated findings

The attacker is a batcher (or anyone able to submit a tx) who has observed all
on-chain data, including past signatures (Ed25519 sigs are public and
deterministic once on-chain), and may park arbitrary UTXOs with attacker-chosen
datums at either script address.

### Remediated (this audit pass)

| ID | Class | Status | Fix |
| --- | --- | --- | --- |
| C1 | **Double-satisfaction** (settlement): one fee/seller/refund output set clears N escrows in one tx. | **Fixed** | Single-script-input rule: resolve own input via `find_input(own_ref)`, require it is the *only* input at the script address. Forces 1:1 escrow:tx. |
| C2 | **Trust-no-UTxO / value desync** (settlement): conservation checked against the attacker-authorable `escrow_amount` datum field, real input value never read. | **Fixed** | Conservation derived from the REAL locked value `lovelace_of(own_input.output.value)`; the datum's declared `escrow_amount` must equal the locked value; refund computed on the real value, so surplus cannot leak out a change output. |
| H3 | **Tax double-satisfaction** (externality): one treasury output satisfies the tax for multiple batched advances. | **Fixed (defense-in-depth)** | Single-script-input rule mirrored into the externality validator, so the tax obligation is per-advance independent of the single-continuation rule that previously gated it. |
| H4 (in-tx replay) | A captured receipt clears two escrows that share the same datum identity within one tx. | **Fixed** | Same single-script-input rule: two script inputs in one tx are rejected, so a duplicated-identity escrow cannot be co-spent against one signature. |

### Residual / accepted (recorded, NOT silently dropped)

| ID | Item | Why deferred | Mitigation in place |
| --- | --- | --- | --- |
| H4 (cross-tx) | The signed message commits to logical identity (`auction_id_hash`/`agent_id_hash` + nonce), **not** to the `OutputReference`. A signature is therefore replayable onto any *future* UTXO that re-uses the same identity + nonce. | Binding `own_ref` into the signed bytes is a **breaking wire-format change**: it would invalidate the cross-language golden vector and the entire signed-message contract shared with `nucleus-cardano-offchain`. Out of safe scope for a green-keeping pass. | Replay defense rests on (a) the datum nonce/`auction_id` binding, (b) the strictly-increasing on-chain nonce (externality), and (c) the single-script-input rule blocking *in-tx* co-spend. The residual requires the escrow-creation path to also guarantee nonce-uniqueness. **Recommended v2:** fold `own_ref` (or a creation-time-unique salt) into the signed bytes, OR gate each escrow with a one-shot auth/thread NFT (settlement currently has none). |
| A-NFT | Settlement escrow has **no auth/thread NFT** proving "this is THE escrow for this auction". | Minting-policy + escrow-creation-path change; larger than this pass. The single-script-input + real-value conservation closes the *exploitable* vectors (C1/C2/H4-in-tx) without it. | Single-script-input + `escrow_amount == locked` make a forged/duplicate escrow non-profitable to co-spend. |

## 4. Out-of-scope assumptions

- Off-chain key custody (HSM/keystore) is an operational control.
- The Cardano ledger enforces value conservation across the tx (inputs ≥
  outputs + fee); the validators add the *distribution* constraints on top.
- Plutus-V3 / Conway semantics and the Aiken stdlib `verify_ed25519_signature`
  primitive are trusted as correct.
