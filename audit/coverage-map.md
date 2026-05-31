# Nucleus Cardano — Invariant Coverage Map

Every stated invariant in [`invariants.md`](invariants.md) maps to at least one
executable test. On-chain invariants are covered by Aiken mocktail `test`s
(run by `aiken check`); off-chain/parity invariants by Rust `#[test]`s
(`cargo test -p nucleus-cardano-offchain`). Both run in CI
(`.github/workflows/cardano.yml` and the Rust workflows), so any regression
flips a checkmark.

Aiken test module keys: `S.test` = `cardano/validators/settlement.test.ak`,
`E.test` = `cardano/validators/externality.test.ak`,
`R.test` = `cardano/lib/settlement/receipt.test.ak`,
`C.test` = `cardano/lib/externality/checkpoint.test.ak`.

Rust test files: `parity.rs` / `externality_parity.rs` (under `tests/`),
`builder.rs` / `externality.rs` (in-crate `#[cfg(test)]`).

## Settlement

| Invariant | Positive (happy) | Negative (rejects) |
| --- | --- | --- |
| **S0 single-script-input** | `S.test::extra_non_script_input_allowed` (a non-script input is fine) | `S.test::double_satisfaction_two_escrows_rejected` ← **C1 regression** |
| **S1 receipt-authentic** | `S.test::happy_path`, `R.test::golden_signature_verifies` | `S.test::bad_signature` |
| **S2 bind-to-UTXO** | `S.test::happy_path` | `S.test::replayed_nonce`, `S.test::winner_mismatch` |
| **S3 deadline-bounded** | `S.test::happy_path_early_ttl` | `S.test::past_deadline`, `S.test::open_ended_validity` |
| **S4 fee-always-enforced** | `S.test::happy_path` | `S.test::missing_fee_output`, `S.test::short_fee_output`, `R.test::golden_signature_rejects_wrong_fee` |
| **S5 seller-paid** | `S.test::happy_path` | `S.test::wrong_seller_payout` |
| **S6 value-conserving** | `S.test::happy_path` | `S.test::overspend`, `S.test::missing_refund_output`, `S.test::forged_datum_undervalues_escrow_rejected` ← **C2 regression**, `S.test::datum_escrow_amount_must_match_locked` ← **C2 regression** |
| **S7 param-sane** | covered by `happy_path` (valid params) | (param-length guards are length asserts; exercised via the golden 32B/64B fixtures) |

## Externality

| Invariant | Positive (happy) | Negative (rejects) |
| --- | --- | --- |
| **E0 single-script-input** | `E.test::extra_non_script_input_allowed` | `E.test::tax_double_satisfaction_two_ledgers_rejected` ← **H3 regression** |
| **E1 threshold M-of-N** | `E.test::threshold_1of1_reuses_golden`, `threshold_met_3_of_5`, `threshold_all_5_of_5` | `E.test::threshold_not_met`, `duplicate_signer_not_double_counted`, `unauthorized_signer_ignored`, `bad_signature` |
| **E2 bind-to-agent** | `E.test::happy_path` | `E.test::wrong_agent` |
| **E3 monotone/consistent** | `E.test::happy_path`, `prop_cumulative_associative`, `prop_nonce_strictly_increasing` | `E.test::cumulative_mismatch`, `negative_delta`, `non_monotone_nonce` |
| **E4 thread-preserved** | `E.test::happy_path` | `E.test::thread_nft_dropped`, `second_nft_minted`, `wrong_advanced_datum`, `no_continuing_output` |
| **E5 tax-enforced** | `E.test::happy_path`, `happy_path_overpaid_tax` | `E.test::missing_tax_output`, `short_tax_output` |
| **E6 param-sane** | `E.test::threshold_all_5_of_5` | `E.test::unsorted_keys_rejected`, `threshold_exceeds_n_rejected`, `empty_keyset_rejected` |

## Wire format / off-chain signer

| Invariant | Test |
| --- | --- |
| **W1 receipt parity** | `parity.rs::receipt_bytes_match_aiken_golden` + `R.test::golden_receipt_bytes_match`, `R.test::receipt_is_91_bytes` |
| **W2 checkpoint parity** | `externality_parity.rs::checkpoint_bytes_match_aiken_golden` + `C.test::golden_checkpoint_bytes_match`, `C.test::checkpoint_is_116_bytes`, `C.test::negative_delta_is_twos_complement` |
| **W3 domain separation** | `C.test::domain_tag_distinct_from_settlement`, `C.test::domain_tag_is_nex1`, `R.test::domain_tag_is_ncs1` |
| **W4 fee arithmetic parity** | `builder.rs::outputs_match_enforced_split` + `S.test::prop_fee_split_conserves`, `S.test::prop_fee_monotone` |
| **W5 redeemer shape** | `builder.rs::redeemer_plutusdata_shape`, `externality_parity.rs::redeemer_plutusdata_round_trips` |
| **W6 builder refuses overspend** | `builder.rs::overspend_is_rejected`, `builder.rs::zero_refund_omits_refund_output` |
| **W7 threshold count parity** | `externality_parity.rs::threshold_3of5_counts_distinct`, `threshold_1of1_matches_golden` |

## Regression tests added by this audit pass

| Finding | Test |
| --- | --- |
| C1 (settlement double-satisfaction) | `S.test::double_satisfaction_two_escrows_rejected` |
| C2 (trust-no-UTxO / value desync) | `S.test::forged_datum_undervalues_escrow_rejected`, `S.test::datum_escrow_amount_must_match_locked` |
| H3 (tax double-satisfaction) | `E.test::tax_double_satisfaction_two_ledgers_rejected` |
| H4 (in-tx signature replay) | covered by `S.test::double_satisfaction_two_escrows_rejected` (two same-identity escrows cannot be co-spent) |
| (guardrail) batcher may still add own inputs | `S.test::extra_non_script_input_allowed`, `E.test::extra_non_script_input_allowed` |
