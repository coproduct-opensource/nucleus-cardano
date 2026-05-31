/-
  Nucleus / HolyGrail / Redactor Downcast

  **STATUS: PROVED (Phase 3a, 2026-05-25).** The chain-flow theorem
  the holy-grail demo's IFC claim ultimately rests on:

      In any chain of legal hops, if the final label is strictly less
      restrictive than the initial label, the chain must contain at
      least one declassifier hop.

  Companion to the gateway's Phase-2a `check_agent_ifc` enforcement
  in `crates/nucleus-gateway/src/gateway.rs`, which permits
  `accepts > output` asymmetry ONLY when the agent has registered
  with `declassifier = true`. This theorem proves that's the only
  way to lower the chain's effective confidentiality.

  # Prior art (sibling repo `../nucleus`)

  - `crates/portcullis-core/lean/DeclassifyProofs.lean` proves
    `lower_conf_cannot_increase` (the rule itself doesn't escalate).
    This file proves the DUAL: chains without declassifiers cannot
    drop confidentiality.

  # Proof style

  Structural induction over the hop list, threading the running
  label through `chain_output` + `all_legal`. No `Mathlib`, no
  `sorry`. Pure `Nat.le` arithmetic via `omega`.
-/

import Nucleus.HolyGrail.LabelLattice

namespace Nucleus.HolyGrail.RedactorDowncast

open Nucleus.HolyGrail.LabelLattice (ConfLevel rank)

/-- A single chain hop's CONTRIBUTION: the label it emits at its
    output + whether it carries the declassifier flag. The hop's
    INPUT label is implicit — it's the previous hop's output, or
    (for the first hop) the chain's `initial`. -/
structure Hop where
  output_label : ConfLevel
  is_declassifier : Bool
  deriving Repr

/-- The chain's running effective output. `initial` is the chain's
    upstream label; each hop's `output_label` becomes the input of
    the next. -/
def chain_output : List Hop → ConfLevel → ConfLevel
  | [], initial => initial
  | h :: rest, _ => chain_output rest h.output_label

/-- A single-step legality check — the gateway's
    `check_agent_ifc` rule transcribed: a hop either declassifies
    (carries the flag) OR doesn't lower the label
    (`rank input ≤ rank output`). -/
def legal_step (input output : ConfLevel) (is_decl : Bool) : Prop :=
  is_decl = true ∨ rank input ≤ rank output

/-- A chain is *all-legal* starting from `initial` iff every hop's
    legality check holds, threading the label forward. -/
def all_legal : ConfLevel → List Hop → Prop
  | _, [] => True
  | initial, h :: rest =>
      legal_step initial h.output_label h.is_declassifier ∧
      all_legal h.output_label rest

/-- A chain contains a declassifier iff at least one hop's flag is set. -/
def has_declassifier : List Hop → Prop
  | [] => False
  | h :: rest => h.is_declassifier = true ∨ has_declassifier rest

/-- **The downcast theorem.** If a chain of legal hops produces a
    final label strictly less restrictive than `initial`, the chain
    must contain at least one declassifier hop.

    Proof: induction on the chain, threading the running label
    through. The empty case is contradictory (output = initial).
    The cons case splits on the head's declassifier flag (true ⟹
    done; false ⟹ no-downgrade by legality, so the strict drop
    must come from somewhere in the tail; IH closes). -/
theorem downcast_requires_declassifier :
    ∀ (initial : ConfLevel) (chain : List Hop),
      all_legal initial chain →
      rank (chain_output chain initial) < rank initial →
      has_declassifier chain := by
  intro initial chain h_legal h_lower
  induction chain generalizing initial with
  | nil =>
      -- chain_output [] initial = initial → rank initial < rank initial: impossible.
      simp [chain_output] at h_lower
  | cons head rest ih =>
      -- Unfold the head hop's contribution.
      simp [chain_output] at h_lower
      simp [all_legal] at h_legal
      obtain ⟨head_legal, rest_legal⟩ := h_legal
      simp [legal_step] at head_legal
      simp [has_declassifier]
      by_cases h_decl : head.is_declassifier = true
      · -- Head is a declassifier — done.
        exact Or.inl h_decl
      · -- Head is NOT a declassifier. Then by `head_legal`:
        --   head.is_declassifier = true ∨ rank initial ≤ rank head.output_label
        -- The left disjunct contradicts h_decl, so the right holds:
        --   rank initial ≤ rank head.output_label
        right
        have no_drop : rank initial ≤ rank head.output_label := by
          cases head_legal with
          | inl is_decl => exact absurd is_decl h_decl
          | inr h => exact h
        -- We have:
        --   no_drop : rank initial ≤ rank head.output_label
        --   h_lower : rank (chain_output rest head.output_label) < rank initial
        -- By transitivity:
        --   rank (chain_output rest head.output_label) < rank head.output_label.
        -- Apply IH to the tail starting from head.output_label.
        apply ih head.output_label rest_legal
        omega

/-- Convenience corollary: a chain that ends at `Public` from a
    `Secret` start must contain a declassifier. This is the demo's
    exact claim — no secret-to-public flow without a recorded redactor. -/
theorem secret_to_public_requires_declassifier
    (chain : List Hop) :
    all_legal ConfLevel.Secret chain →
    chain_output chain ConfLevel.Secret = ConfLevel.Public →
    has_declassifier chain := by
  intro h_legal h_eq
  apply downcast_requires_declassifier ConfLevel.Secret chain h_legal
  rw [h_eq]
  decide

/-- Honesty corollary (the contrapositive, restated): a chain with
    NO declassifier hops is monotone-non-decreasing — the output
    rank is at least the initial rank.

    Proof by trichotomy via `Nat.lt_or_ge`: either the output is
    strictly below initial (→ downcast theorem yields a declassifier
    → contradiction) or it's at least initial (the goal). -/
theorem no_declassifier_implies_monotone
    (initial : ConfLevel) (chain : List Hop) :
    all_legal initial chain →
    ¬ has_declassifier chain →
    rank initial ≤ rank (chain_output chain initial) := by
  intro h_legal h_no_decl
  match Nat.lt_or_ge (rank (chain_output chain initial)) (rank initial) with
  | Or.inl h_lt =>
      -- Strict drop ⟹ downcast theorem yields a declassifier ⟹ contradiction.
      exact absurd
        (downcast_requires_declassifier initial chain h_legal h_lt)
        h_no_decl
  | Or.inr h_ge => exact h_ge

end Nucleus.HolyGrail.RedactorDowncast
