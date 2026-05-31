# Nucleus — Verifiable Agentic Commerce on Cardano

**Machine-checked truthful auctions + trustless on-chain externality internalization.**

This repository is the open, *readable* proof layer behind the live demo at
**https://nucleus-conduit.fly.dev** — the Aiken validators and the Lean 4 theorems that make
the claims verifiable, plus the adversarial-audit package. It is published so you don't have to
take our word for any of it: read the code, run the proofs, verify a receipt yourself.

> Scope: this is the **verifiable-clearing + on-chain-settlement** proof layer. The mechanism is
> proven in Lean; the on-chain enforcement is in Aiken; the off-chain platform/runtime is a
> separate concern and is intentionally **not** here.

---

## The idea

Agent-to-agent commerce needs more than a payment rail. It needs a **clearing mechanism you can
trust without trusting the operator**. Nucleus is:

- **Lean-proven truthful clearing.** The auction is a VCG mechanism with a Pigouvian
  externality charge. Truthfulness, the second-price identity, and welfare/budget properties are
  **machine-checked in Lean 4** (`formal/Nucleus/Auctions/`) — no `sorry` in the auction theorems.
- **Trustless on-chain externality internalization.** Each agent has a CIP-68 state-thread ledger
  whose cumulative externality only advances under a **threshold (M-of-N) oracle-signed
  checkpoint**, and whose Pigouvian tax is **retired to a public-goods treasury via a
  validator-enforced output** — the transaction simply cannot settle without paying it. This is a
  natural fit for Cardano's eUTXO determinism and Project-Catalyst-style public-goods ethos.
- **Settlement-agnostic, non-custodial.** Funds escrow at a validator script; the protocol takes a
  fee via an enforced output and never custodies. The clearing authority signs *receipts*, not
  funds.

## The proof (this repo)

| Artifact | Where | What it proves |
|---|---|---|
| **Aiken settlement validator** | `cardano/validators/settlement.ak` | verifies the Ed25519-signed clearing receipt, enforces seller payout + **protocol fee** + refunds, single-script-input (no double-satisfaction), conservation from the **real locked input value** |
| **Aiken externality validator** | `cardano/validators/externality.ak` | CIP-68 state-thread tally, **threshold M-of-N** oracle attestation (distinct-signer dedup), monotone advance, **enforced Pigouvian tax → treasury** |
| **Lean theorems** | `formal/Nucleus/Auctions/*.lean` | `IntegerVcgTruthful` (dominant-strategy truthful, price = max of others' bids), `VcgPigouTruthful`, `PigouvianVcg(MultiDim/Sequential)`, `BudgetConservation` — **machine-checked, 0 `sorry`** |
| **Lean ↔ Rust extraction** | `formal/extracted/` | the production integer kernel translated to Lean via Charon→Aeneas (parity-pinned) |
| **Adversarial audit** | `audit/` | threat model, stated invariants, coverage map — incl. the **2 critical bugs (double-satisfaction, trust-no-UTxO) we found and fixed** before any mainnet funds |
| **Compiled blueprint** | `cardano/plutus.json` | the actual on-chain code + script hashes |

### Verify it yourself

```sh
# On-chain validators (install Aiken via aikup):
cd cardano && aiken check     # runs the validator unit + property tests
aiken build                   # reproduces plutus.json

# The Lean theorems (mathlib-free; lake fetches the toolchain):
cd formal && lake build       # builds the Nucleus theorem library

# Or just open the live demo and click "Verify this receipt" — the Ed25519 + BLAKE3
# check runs entirely in your browser against the published key, zero server trust:
#   https://nucleus-conduit.fly.dev
```

## Honest status

- The on-chain validators are **adversarially audited internally** (see `audit/`) — a real
  third-party Plutus audit is a recommended next step before mainnet; the audit package is the
  entry point for one.
- Settlement is wired for **testnet (Base Sepolia for the EVM path; Cardano preprod for this)**;
  mainnet is gated on operator keys + legal review.
- Documented pre-mainnet hardening: bind the spent `OutputReference` into the signed message
  (cross-tx replay), and a per-escrow auth/thread NFT. Tracked in `audit/`.
- `formal/Nucleus/AnalyzerCorrectness.lean` carries one intentional `sorry` (analyzer
  *completeness*, a documented future-work claim) — the **auction theorems do not**.

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
