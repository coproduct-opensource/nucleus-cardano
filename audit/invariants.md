# Nucleus Cardano — Stated Invariants

The guarantees each validator and the off-chain signer claim to enforce, with
the precise enforcement point. An auditor should be able to read each invariant
and find exactly the line(s) of code that uphold it. The coverage matrix in
[`coverage-map.md`](coverage-map.md) maps each ID to its test/proof.

## Settlement validator (`cardano/validators/settlement.ak`)

| ID | Invariant | Enforced by |
| --- | --- | --- |
| **S0 · single-script-input** | At most ONE input at the escrow script address may be spent per tx; otherwise the tx is rejected. This is what makes every other obligation per-escrow (defeats double-satisfaction). | `find_input(self.inputs, own_ref)` resolves the own input; `list.filter(... address == own_addr)` must be exactly `[_only]`. |
| **S1 · receipt-authentic** | The escrow releases only if a valid Ed25519 signature over the canonical receipt bytes verifies under the compile-time `clearer_vkey`. | `verify_ed25519_signature(clearer_vkey, encode_receipt(r, fee_bps), sig)`. |
| **S2 · bind-to-UTXO** | The signed receipt's `(auction_id_hash, winner, nonce)` must equal the escrow datum's committed values (replay defense within an identity). | `bound_ok = r.auction_id_hash == d.auction_id_hash && r.winner == d.bidder && r.nonce == d.nonce`. |
| **S3 · deadline-bounded** | The tx validity-range upper bound must be FINITE and `<= deadline`; an open-ended upper bound is rejected. | `within_deadline`: `Finite(upper) -> upper <= deadline`, all other bound types `-> False`. |
| **S4 · fee-always-enforced** | An output of `>= floor(price*fee_bps/10000)` to `platform_addr` must exist. `fee_bps` is folded into the *signed* bytes, so a batcher cannot re-point a receipt at a different fee schedule. | `fee_ok = paid_at_least(self, platform_addr, fee)` where `fee = price*fee_bps/10000`; `fee_bps` is in `encode_receipt`. |
| **S5 · seller-paid** | An output of `>= price - fee` to the datum's `seller` must exist. | `seller_ok = paid_at_least(self, d.seller, price - fee)`. |
| **S6 · value-conserving** | `0 <= price <= locked`, where `locked` is the REAL lovelace in the spent input (NOT the datum field); the datum's declared `escrow_amount` must equal `locked`; the remainder `locked - price` is refunded to the bidder credential. | `locked = lovelace_of(own_input.output.value)`; `escrow_amount_ok = d.escrow_amount == locked`; `conservation_ok = price >= 0 && price <= locked`; `refund_ok` pays `locked - price` to the bidder pkh when positive. |
| **S7 · param-sane** | `clearer_vkey` is 32B, signature is 64B, `0 <= fee_bps <= 10000`. | `params_ok`. |

## Externality validator (`cardano/validators/externality.ak`)

| ID | Invariant | Enforced by |
| --- | --- | --- |
| **E0 · single-script-input** | At most ONE input at the ledger script address per tx — makes the Pigouvian tax per-advance (defense against tax double-satisfaction). | `list.filter(... address == script_addr)` must be `[_only]`. |
| **E1 · threshold M-of-N authentic** | At least `threshold` DISTINCT authorized oracle keys must each have a valid Ed25519 sig over the canonical checkpoint bytes. Dedup is on the KEY axis (the authorized set is strictly ascending, so no key double-counts; a replayed sig still maps to one key). | `attested(oracle_vkeys, threshold, encode_checkpoint(c), sigs)`. |
| **E2 · bind-to-agent** | `checkpoint.agent_id_hash == datum.agent_id_hash` (no cross-agent replay). | `agent_ok`. |
| **E3 · monotone/consistent** | `delta >= 0`, `new_cumulative == old + delta`, `new_nonce > old.last_nonce`, `new_cumulative >= old` (no history rewrite, strictly increasing nonce). | `monotone_ok`. |
| **E4 · thread-preserved** | Exactly one continuing output to the script carrying the thread NFT (qty 1) with the correctly-advanced ledger as inline datum, and NO mint/burn of the thread policy. | `thread_continuations` must be `[only]`; `continuing_datum_ok`; `no_thread_mint`. |
| **E5 · tax-enforced (amount-bound)** | `tax_amount >= 0` and an output of `>= tax_amount` to `treasury_addr` must exist; combined with E0 the tax is independently owed per advance. | `tax_ok = c.tax_amount >= 0 && paid_at_least(self, treasury_addr, c.tax_amount)`. |
| **E6 · param-sane** | Oracle key set non-empty, all 32B, strictly ascending; `1 <= threshold <= N`; every redeemer sig is 64B. | `params_ok = vkeys_ok(...) && threshold in [1,N] && sigs_ok(...)`. |

## Off-chain signer / wire format (`crates/nucleus-cardano-offchain/`)

| ID | Invariant | Enforced by |
| --- | --- | --- |
| **W1 · receipt parity** | The Rust receipt encoder produces byte-for-byte the same message the Aiken `encode_receipt` reconstructs (domain-tagged, fixed-width). | Golden vector: Rust `parity::receipt_bytes_match_aiken_golden` + Aiken `golden_receipt_bytes_match`. |
| **W2 · checkpoint parity** | Same byte-for-byte parity for the externality checkpoint (incl. the i128 two's-complement delta encoding). | Rust `externality_parity::checkpoint_bytes_match_aiken_golden` + Aiken `golden_checkpoint_bytes_match`. |
| **W3 · domain separation** | Settlement (`NCS1`) and externality (`NEX1`) domain tags are distinct, so a signature in one context can never be replayed in the other. | `domain_tag` consts; Aiken `domain_tag_distinct_from_settlement`. |
| **W4 · fee arithmetic parity** | The off-chain `fee_lovelace` floor division equals the on-chain `price*fee_bps/10000`. | Rust `builder::outputs_match_enforced_split` + Aiken `prop_fee_split_conserves`. |
| **W5 · redeemer shape** | The off-chain redeemer CBOR decodes to the exact PlutusData constructor tree the validator expects. | Rust `builder::redeemer_plutusdata_shape`. |
| **W6 · builder refuses overspend** | The builder rejects `price > escrow` before assembling a tx (mirrors S6). | Rust `builder::overspend_is_rejected`. |
| **W7 · threshold count parity** | The Rust `count_distinct_valid` mirror agrees with the on-chain `attested` count for the golden 5-key set. | Rust `externality::threshold_3of5_counts_distinct`. |
