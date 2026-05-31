/-
  Nucleus / HolyGrail / Redactor Projection

  **STATUS: PROVED (Phase 1c, 2026-05-25).** The holy-grail demo's
  redactor agent is now a typed projection whose output type rules
  out confidential payloads. This file is the load-bearing Lean
  companion to `crates/nucleus-sdk/src/document.rs::Document::redact`.

  This file's bytes are the wire contract for the redactor agent's
  `VerifierAttestation.lean_spec_hash`: the agent crate's `build.rs`
  reads the SHA-256 and embeds it in every emitted edge. The hash
  advances when this file advances — trust-service clients (and
  the demo's browser verifier) can confirm a chain was emitted
  under the proven projection theorem.

  # The theorem

  Every string in the redacted view came from a `Public` section
  in the input document. Formally (using list-membership instead
  of indexed access for portability across Lean core versions):

      ∀ (doc : Document) (s : String),
        s ∈ (redact doc).sections →
        Section.Public s ∈ doc.sections

  This is the structural-projection guarantee the holy-grail demo's
  IFC claim rests on. A skeptic constructing an adversarial
  `Document` whose `Confidential _` payload survives into the
  redacted view falsifies this theorem — which Rust's type system
  AND Lean's structural induction independently rule out.

  # Scope honesty

  This theorem proves ONE thing: the projection function correctly
  drops `Confidential` variants by enum pattern-match. It does NOT
  prove:
  - **Classifier correctness**: if the classifier mislabels a
    confidential sentence as `Public _`, the projection passes it
    through. That's a classifier failure (mis-labelled input), not
    a projection failure.
  - **Side-channel resistance**: the projection's runtime is
    O(n) in the input length without early-exit, but tighter
    side-channel bounds are not asserted.
  - **Cryptographic commitment**: Phase 1d adds Merkle-tree
    selective-disclosure proofs that revealed sections came from
    the originally-signed document. This theorem is just the
    structural piece.

  See the agent crate's module docstring for the full guarantee
  matrix and how each piece composes.

  # Proof style

  Pure structural induction over `List Section`. No `Mathlib`
  dependency. No `sorry`. Mirrors the style of
  `Nucleus.Auctions.BudgetConservation` and `Nucleus.AnalyzerCorrectness`
  (the two prior load-bearing theorems in this directory).
-/

namespace Nucleus.HolyGrail.RedactorProjection

/-- A typed section of a document. Mirrors the Rust enum
    `nucleus_sdk::document::Section` byte-for-byte at the wire level:
    `{"label": "Public", "text": "..."}` / `{"label": "Confidential", "text": "..."}`. -/
inductive Section : Type where
  | Public (text : String) : Section
  | Confidential (text : String) : Section
  deriving Repr, DecidableEq

/-- A document is a sequence of typed sections. -/
structure Document where
  sections : List Section
  deriving Repr

/-- The redacted view: only the strings from `Public` sections survive.
    `PublicView` has no inhabitant of `Confidential _` — the type
    rules it out. This is the load-bearing structural guarantee. -/
structure PublicView where
  sections : List String
  deriving Repr

/-- The typed-projection function. Walks the input list; emits the
    text of every `Public` variant; drops every `Confidential`
    variant. Pure structural fold. -/
def redact : Document → PublicView
  | ⟨sections⟩ => ⟨List.filterMap
      (fun s => match s with
        | Section.Public t => some t
        | Section.Confidential _ => none)
      sections⟩

/-- **The structural-projection theorem.** Every string in the
    redacted view came from a `Public` section in the input
    document. (Membership formulation — portable across Lean core
    versions without depending on the now-deprecated `List.get?`.)

    Proof: structural induction on the section list. The empty case
    is trivial (the output is empty; any membership claim is
    vacuous). The cons case splits on the head variant:

    - **Public case**: the head's text appears at the head of the
      output. Either `s` equals that text (then `Section.Public s`
      is the head of the input list) or `s` is in the tail's
      filter-map (then by IH `Section.Public s` is in the tail,
      hence in the cons'd list).
    - **Confidential case**: the head is dropped; the output equals
      the tail's filter-map. By IH `Section.Public s` is in the
      tail, hence in the cons'd list. -/
theorem redact_strings_came_from_public_sections :
    ∀ (doc : Document) (s : String),
      s ∈ (redact doc).sections →
        Section.Public s ∈ doc.sections := by
  intro doc s h
  -- Unfold redact, then apply the canonical membership lemma for
  -- filterMap: `b ∈ filterMap f l ↔ ∃ a ∈ l, f a = some b`.
  simp only [redact] at h
  rw [List.mem_filterMap] at h
  obtain ⟨a, a_in_doc, fa_eq⟩ := h
  -- Case-split on which variant `a` is. Public(t) yields `f a = some t`;
  -- equating with `some s` gives `t = s`, so `a = Section.Public s`,
  -- which is the witness we need. Confidential collapses `f a = none`
  -- against `some s` — contradiction.
  cases a with
  | Public t =>
      simp at fa_eq
      subst fa_eq
      exact a_in_doc
  | Confidential _ =>
      simp at fa_eq

/-- Convenience: the redacted view's length equals the number of
    `Public` variants in the input. Mirrors the Rust agent's
    `n_public` count.

    Proof: structural induction on the section list, splitting on
    the head's variant. -/
theorem redact_length_eq_public_count :
    ∀ (doc : Document),
      (redact doc).sections.length =
        (doc.sections.filter (fun s =>
          match s with
          | Section.Public _ => true
          | Section.Confidential _ => false)).length := by
  intro ⟨sections⟩
  induction sections with
  | nil => simp [redact, List.filterMap]
  | cons head tail ih =>
      cases head with
      | Public t =>
          simp [redact, List.filterMap, List.filter]
          simp [redact] at ih
          omega
      | Confidential t =>
          simp [redact, List.filterMap, List.filter]
          simp [redact] at ih
          exact ih

end Nucleus.HolyGrail.RedactorProjection
