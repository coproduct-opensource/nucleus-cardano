# nucleus-cardano settlement engine (on-chain)

Plutus V3 / Conway escrow-clearing **spend** validator for the Nucleus auction
settlement engine. This is the on-chain half; the off-chain batcher lives in
`crates/nucleus-cardano-offchain`.

This is a **second-track research engine**. The EVM / x402 path remains the
primary demo settlement track.

## What it does

An auction's winning bid is locked in an escrow UTXO at this script. The
off-chain clearer (a known Ed25519 key, baked in as a compile-time parameter)
signs a canonical `ClearingReceipt`. To spend the escrow, a batcher presents
that receipt + signature in the redeemer. The validator enforces, all in one
spend:

1. **Signature** — rebuilds the canonical signed bytes (see below) and verifies
   the Ed25519 signature against the `clearer_vkey` parameter.
2. **Bind-to-UTXO** — receipt `(auction_id_hash, winner, nonce)` must equal the
   escrow datum's committed values (replay defense).
3. **Deadline** — the tx validity-range upper bound must be **finite** and
   `<= datum.deadline` (open-ended upper bounds are rejected).
4. **Fee (enforced)** — an output to `platform_addr` of
   `>= floor(price * fee_bps / 10000)` MUST exist; the tx is invalid without it.
5. **Seller payout** — an output to the seller of `>= price - fee` MUST exist.
6. **Conservation** — `price <= escrow_amount`, and the unspent remainder
   (`escrow_amount - price`) is refunded to the bidder side.

## Canonical signed message (91 bytes)

Fixed-width big-endian concatenation — reproduced byte-for-byte by the Rust
encoder. (The spec prose said "108 bytes"; its authoritative offset table sums
to 91 — `4+32+29+16+8+2` — which is what both sides use. The golden-vector
parity test is the real guarantee.)

```
[0..4)    DOMAIN_TAG       4B   ASCII "NCS1"
[4..36)   auction_id_hash  32B  blake2b_256(auction_id_utf8)
[36..65)  winner           29B  Shelley addr header + 28B payment key-hash
[65..81)  clearing_price   16B  u128 lovelace, big-endian
[81..89)  nonce            8B   u64, big-endian
[89..91)  fee_bps          2B   u16, big-endian
```

`fee_bps` is folded into the signed bytes so a batcher cannot re-point a valid
receipt at a different fee schedule.

## Decentralization hook

`clearer_vkey` is a compile-time parameter. Today it is a single trusted
clearer; the same parameterization admits a future bonded / challengeable
clearer set without changing the on-chain payout logic.

## Toolchain

- Aiken `v1.1.22` (Plutus V3 / Conway).
- `aiken-lang/stdlib v2.2.0`, `sidan-lab/vodka 0.1.23` (mocktail/cocktail test
  helpers), `aiken-lang/fuzz v2.2.0` (property tests). stdlib is pinned to v2.x
  to match vodka 0.1.23's advertised compatibility.

## Build & test

```sh
aiken check     # 20 tests: happy path + per-guard `fail` tests + golden vector + props
aiken build     # emits plutus.json blueprint
```

## Cross-language parity

`lib/settlement/receipt.test.ak` pins the exact golden message hex, verifying
key, and signature produced by the Rust signer
(`crates/nucleus-cardano-offchain`). The Rust side re-asserts the same literals
in `tests/parity.rs`. Sign-in-Rust / verify-in-Aiken is proven end to end.
