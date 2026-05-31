//// Unit tests for the Orcfax FactStatement reference-input scaffold.
////
//// IMPORTANT: every datum below is a SYNTHETIC structure-fixture — it is
//// structurally exact (FS token + Datum/Statement/Rational shape) but is NOT a
//// live Orcfax FactStatement. Per the no-fake-data rule, these pin the
//// parse/guard SHAPE only; going live requires the real network FSP policy id
//// and an integration test against a real Preview FS UTXO (see module header).

use aiken/interval.{between}
use cardano/address.{Address, VerificationKey as VkCredential}
use cardano/assets.{add, from_lovelace}
use cardano/transaction.{InlineDatum, Input, NoDatum, Output, OutputReference}
use externality/orcfax.{
  OrcfaxDatum, Rational, Statement, fs_asset_name, orcfax_attests,
}

// The Preview FSP minting-policy id (from docs.orcfax.io/consume). Used here as
// the EXPECTED policy in the synthetic fixtures; NOT a live commitment.
const fsp_policy_preview: ByteArray =
  #"0690081bc113f74e04640ea78a87d88abbd2f18831c44c4064524230"

const wrong_policy: ByteArray =
  #"99999999999999999999999999999999999999999999999999999999"

// "CER/ADA-USD/" as ASCII bytes — the version-agnostic, trailing-slash-anchored
// feed prefix.
const feed_prefix_ada_usd: ByteArray = #"4345522f4144412d5553442f"

// A full versioned feed_id "CER/ADA-USD/3" (the trailing "33" = ASCII '3').
const feed_id_ada_usd_v3: ByteArray = #"4345522f4144412d5553442f33"

// A DIFFERENT feed "CER/BTC-USD/1" — must NOT match the ADA-USD prefix.
const feed_id_btc_usd: ByteArray = #"4345522f4254432d5553442f31"

fn ref_addr() -> Address {
  Address {
    payment_credential: VkCredential(
      #"55555555555555555555555555555555555555555555555555555555",
    ),
    stake_credential: None,
  }
}

// Build an FS reference input: an output holding the FS token (empty name)
// under `policy` plus an inline OrcfaxDatum with the given feed_id/created_at.
fn fs_input(
  policy: ByteArray,
  feed_id: ByteArray,
  created_at: Int,
) -> Input {
  let datum =
    OrcfaxDatum {
      statement: Statement {
        feed_id,
        created_at,
        body: Rational { num: 4242, denom: 10000 },
      },
    }
  Input {
    output_reference: OutputReference {
      transaction_id: #"00",
      output_index: 0,
    },
    output: Output {
      address: ref_addr(),
      value: from_lovelace(2000000)
        |> add(policy, fs_asset_name, 1),
      datum: InlineDatum(datum),
      reference_script: None,
    },
  }
}

// A non-FS reference input (no FS token, no datum) — noise the scan must skip.
fn noise_input() -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"01",
      output_index: 0,
    },
    output: Output {
      address: ref_addr(),
      value: from_lovelace(2000000),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

// A validity range [1000, 5000) — `created_at` in ms must fall inside.
fn good_range() {
  between(1000, 5000)
}

// Valid FS token + good feed + fresh created_at -> Some(body).
test orcfax_valid_returns_some() {
  let refs = [noise_input(), fs_input(fsp_policy_preview, feed_id_ada_usd_v3, 3000)]
  orcfax_attests(refs, fsp_policy_preview, feed_prefix_ada_usd, good_range()) == Some(
    Rational { num: 4242, denom: 10000 },
  )
}

// Wrong FS policy (token under a non-FSP policy) -> None (not trustworthy).
test orcfax_wrong_policy_returns_none() {
  let refs = [fs_input(wrong_policy, feed_id_ada_usd_v3, 3000)]
  orcfax_attests(refs, fsp_policy_preview, feed_prefix_ada_usd, good_range()) == None
}

// Right policy but WRONG feed (BTC-USD does not match the ADA-USD prefix).
test orcfax_wrong_feed_returns_none() {
  let refs = [fs_input(fsp_policy_preview, feed_id_btc_usd, 3000)]
  orcfax_attests(refs, fsp_policy_preview, feed_prefix_ada_usd, good_range()) == None
}

// STALE created_at (outside the validity range) -> None (replay defense).
test orcfax_stale_returns_none() {
  let refs = [fs_input(fsp_policy_preview, feed_id_ada_usd_v3, 9000)]
  orcfax_attests(refs, fsp_policy_preview, feed_prefix_ada_usd, good_range()) == None
}

// No reference inputs at all -> None.
test orcfax_empty_returns_none() {
  orcfax_attests([], fsp_policy_preview, feed_prefix_ada_usd, good_range()) == None
}
