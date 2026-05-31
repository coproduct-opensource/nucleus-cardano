//// Orcfax FactStatement reference-input attestation — DESIGN-ONLY SCAFFOLD.
////
//// STATUS: this module is NOT wired into the `externality` validator in v1. It
//// is the documented SECONDARY-oracle seam: an Orcfax FactStatement consumed
//// as a reference input can later become one of the M attestations in the
//// threshold set (it cannot REPLACE the signed checkpoint, because Orcfax
//// publishes generic market feeds like CER/ADA-USD — there is no Orcfax feed
//// that attests an agent's bespoke cumulative externality + Pigouvian tax).
//// So Orcfax can only ever supply an INPUT (e.g. an ADA/USD rate to denominate
//// the tax), never the checkpoint itself.
////
//// GOING LIVE REQUIRES (do NOT enable until all hold):
////   (a) the real network FSP (Fact Statement Pointer) minting-policy id —
////       Preview `0690081bc113f74e04640ea78a87d88abbd2f18831c44c4064524230`,
////       Mainnet `8793893b5dda6a513ba63c80e9d7b2d4f108060c11979bfc7d863ff0`;
////   (b) a deployed batcher that pulls the live FS reference input into the tx;
////   (c) an integration test against a REAL Preview-network FS UTXO before any
////       mainnet use.
//// Until then this is design-only and the unit tests below use SYNTHETIC
//// structure-fixtures (NOT live Orcfax statements) to pin the parse/guard
//// shape.
////
//// CONSUME SEMANTICS (primary source: docs.orcfax.io/consume + the Orcfax
//// "Time and Truth in an eUTXO World" design post):
////   1. FS-TOKEN PRESENCE — an FS input carries a token whose policy id is the
////      FSP script hash and whose asset name is the EMPTY bytearray. Anyone can
////      park a UTXO with an arbitrary datum at the FS address, so the FS-token
////      check is what makes the statement trustworthy; never skip it.
////   2. PARSE DATUM — `Datum { statement: Statement, context }` where
////      `Statement { feed_id, created_at, body }`; for CER/price feeds `body`
////      is a `Rational { num, denom }`. `created_at` is POSIX MILLISECONDS.
////   3. FEED_ID PREFIX (not equality) — require `feed_id` STARTS WITH the
////      expected bytes INCLUDING the trailing `/` (e.g. `CER/ADA-USD/`), so the
////      match is version-agnostic and cannot accidentally match a longer name.
////   4. CREATED_AT IN VALIDITY RANGE — Orcfax delegates freshness to the
////      consumer; pin a SHORT tx validity range (~1h) and assert the FS
////      `created_at` falls inside `self.validity_range` so a stale statement
////      cannot be replayed.
////
//// CHARLI3 ALT: Charli3's On-Demand-Validation pull oracle is structurally
//// analogous (NFT-gated reference UTXO + inline datum + freshness check), so
//// this scaffold generalizes to a `feed_attests` trait; neither fits as the
//// PRIMARY attestor for a bespoke externality quantity.

use aiken/collection/dict
use aiken/interval.{contains}
use aiken/primitive/bytearray
use cardano/assets.{PolicyId, quantity_of, tokens}
use cardano/transaction.{InlineDatum, Input, Output, ValidityRange}

/// A rational number as Orcfax encodes a CER/price-feed `body`.
pub type Rational {
  num: Int,
  denom: Int,
}

/// The Orcfax `Statement` payload (the price-feed specialization: `body` is a
/// `Rational`). `created_at` is POSIX milliseconds.
pub type Statement {
  feed_id: ByteArray,
  created_at: Int,
  body: Rational,
}

/// Minimal Orcfax FactStatement datum (the `context` field is opaque to us and
/// omitted from the parse — we only need the statement). The on-chain decode is
/// `expect`-driven, so a malformed datum simply fails to match and yields None.
pub type OrcfaxDatum {
  statement: Statement,
}

/// The Orcfax FS asset name is the EMPTY bytearray.
pub const fs_asset_name: ByteArray = #""

/// Returns `Some(body)` iff SOME reference input is a trustworthy, fresh Orcfax
/// FactStatement for the expected feed:
///   (1) it carries the FS token (policy == `fsp_policy`, asset name empty),
///   (3) its `feed_id` starts with `expected_feed_prefix` (prefix-with-trailing
///       -slash, version-agnostic),
///   (4) its `created_at` is inside `validity_range` (freshness).
/// Else `None`. This is the pure `attested`-style seam an upgraded validator
/// would fold into the threshold count as one M-set member.
pub fn orcfax_attests(
  reference_inputs: List<Input>,
  fsp_policy: PolicyId,
  expected_feed_prefix: ByteArray,
  validity_range: ValidityRange,
) -> Option<Rational> {
  when reference_inputs is {
    [] -> None
    [ref, ..rest] ->
      when
        fs_statement(ref.output, fsp_policy, expected_feed_prefix, validity_range)
      is {
        Some(body) -> Some(body)
        None ->
          orcfax_attests(
            rest,
            fsp_policy,
            expected_feed_prefix,
            validity_range,
          )
      }
  }
}

/// Validate a single output as a fresh FS for the expected feed, returning its
/// `body` rational on success.
fn fs_statement(
  out: Output,
  fsp_policy: PolicyId,
  expected_feed_prefix: ByteArray,
  validity_range: ValidityRange,
) -> Option<Rational> {
  // (1) FS-TOKEN PRESENCE — the empty-name token under the FSP policy, qty >= 1.
  if quantity_of(out.value, fsp_policy, fs_asset_name) >= 1 {
    when out.datum is {
      InlineDatum(d) -> {
        expect parsed: OrcfaxDatum = d
        let s = parsed.statement
        // (3) FEED_ID PREFIX — version-agnostic, trailing-slash-anchored.
        let prefix_ok =
          bytearray.take(s.feed_id, bytearray.length(expected_feed_prefix)) == expected_feed_prefix
        // (4) CREATED_AT IN VALIDITY RANGE — freshness (created_at is ms).
        let fresh = contains(validity_range, s.created_at)
        if prefix_ok && fresh {
          Some(s.body)
        } else {
          None
        }
      }
      _ -> None
    }
  } else {
    None
  }
}

/// Count the distinct FS tokens held in an output's value under `fsp_policy`
/// (diagnostic helper; an honest FS UTXO holds exactly one empty-name token).
pub fn fs_token_count(out: Output, fsp_policy: PolicyId) -> Int {
  dict.size(tokens(out.value, fsp_policy))
}
