# Nucleus Cardano — Audit-Readiness Package

This directory is the entry point for a third-party Plutus / cryptography
auditor reviewing the Nucleus on-chain layer. It pins down **what the code
claims to guarantee** and **where each claim is tested or proven**, so the
auditor can start from a stated specification rather than reverse-engineering
intent from validator bytecode.

| Document | Purpose |
| --- | --- |
| [`threat-model.md`](threat-model.md) | Assets, trust boundaries, attacker model, and the adversarial findings already remediated. |
| [`invariants.md`](invariants.md) | The stated invariants each validator + the off-chain signer guarantees, with the precise on-chain/off-chain enforcement point for each. |
| [`coverage-map.md`](coverage-map.md) | Invariant → test/proof matrix: which Aiken `test` and which Rust `#[test]` covers each invariant. |

## Scope

In scope (this package):

- `cardano/validators/settlement.ak` — escrow-clearing spend validator (Plutus V3 / Conway).
- `cardano/validators/externality.ak` — CIP-68 state-thread externality-ledger spend validator.
- `cardano/lib/settlement/receipt.ak` + `crates/nucleus-cardano-offchain/src/receipt.rs` — the canonical signed-receipt wire format (cross-language parity).
- `cardano/lib/externality/checkpoint.ak` + `crates/nucleus-cardano-offchain/src/externality.rs` — the canonical signed-checkpoint wire format.
- `crates/nucleus-cardano-offchain/` — the off-chain batcher / signer.

Out of scope: the Lean economic proofs (`formal/`), the auction hub, billing,
and identity layers. Those are covered by their own gates (`lean.yml`,
`pigou.yml`, `stride.yml`).

## How to reproduce the on-chain test suite

```sh
# Install the pinned Aiken toolchain (matches cardano/aiken.toml `compiler`).
curl -sSfL https://install.aiken-lang.org | bash
aikup install v1.1.22

cd cardano
aiken check    # type-check + the full mocktail test suite (incl. regressions)
aiken build    # compile the parameterized Plutus-V3 blueprint -> plutus.json
```

CI runs exactly this in [`.github/workflows/cardano.yml`](../../.github/workflows/cardano.yml),
so the on-chain suite gates every PR.

## Trust-but-verify note on signatures

Both validators verify **detached** Ed25519 signatures over a fixed-width,
domain-separated message (not the tx body). The signed bytes are reconstructed
independently on each side; a golden cross-language vector (`*.test.ak`
golden tests + the Rust `parity` / `externality_parity` tests) is the contract
that keeps the two encoders byte-for-byte identical. Any drift flips CI red.
