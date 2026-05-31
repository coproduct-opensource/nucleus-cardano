import Nucleus.AgentSemantics
import Nucleus.SafetyProperties
import Nucleus.AnalyzerGenerated

/-!
# Soundness theorem — the load-bearing claim

This file contains the **only** theorem the customer-facing pitch relies on:

> If `AnalyzerGenerated.decide callsites allowlist = verified`, then every
> static slug reachable in `callsites` is in `allowlist`.

This is the SOUNDNESS direction (algorithm-says-verified ⟹ property-holds),
which is what the customer relies on. The COMPLETENESS direction (property-
holds ⟹ algorithm-says-verified) is intentionally NOT proved — dynamic
callsites yield `indeterminate`, not `verified`, so completeness would
require a separate "no dynamic callsites" hypothesis or a smarter analyzer.
See `ROADMAP-LEAN.md` for the future-work entry.

Reviewers checking the epistemic claim:

- This file must have ZERO `sorry`s in `soundness`. (The completeness
  theorem at the bottom has a `sorry` explicitly marked as future work;
  removing it requires the W4-tier analyzer hardening.)
- Run `lake build` from the `formal/` directory. The build must succeed.
- The theorem statement is hand-authored mathematical taste; the proof
  is structural induction over the callsites list.
-/

namespace Nucleus
namespace AnalyzerCorrectness

open Nucleus.AnalyzerGenerated

/-- `bytesEq` agrees with structural equality on `List UInt8`. -/
theorem bytesEq_iff_eq (a b : List UInt8) : bytesEq a b = true ↔ a = b := by
  induction a generalizing b with
  | nil =>
      cases b with
      | nil => simp [bytesEq]
      | cons _ _ => simp [bytesEq]
  | cons x xs ih =>
      cases b with
      | nil => simp [bytesEq]
      | cons y ys =>
          simp only [bytesEq]
          by_cases hxy : x = y
          · subst hxy
            simp [ih ys]
          · simp [hxy]

/-- `allowlistContains` agrees with `∈ : List Membership`. -/
theorem allowlistContains_iff_mem (allowlist : List (List UInt8)) (needle : List UInt8) :
    allowlistContains allowlist needle = true ↔ needle ∈ allowlist := by
  induction allowlist with
  | nil =>
      simp [allowlistContains]
  | cons a as ih =>
      simp only [allowlistContains, List.mem_cons]
      by_cases hba : bytesEq a needle = true
      · -- a = needle: both sides true
        rw [bytesEq_iff_eq] at hba
        subst hba
        simp [bytesEq_iff_eq]
      · -- a ≠ needle: defer to ih on the tail
        rw [if_neg hba]
        constructor
        · intro hin; right; exact ih.mp hin
        · intro h
          cases h with
          | inl heq =>
              exfalso
              apply hba
              rw [bytesEq_iff_eq]
              exact heq.symm
          | inr htail => exact ih.mpr htail

/-- **Helper for the soundness theorem.** If `decideAux` returns `verified`,
then every static slug in the remaining callsites is in the allowlist.
The `b` argument is universally quantified through the induction. -/
theorem decideAux_verified_sound :
    ∀ (callsites : List ToolCallsite) (allowlist : List (List UInt8)),
      (∀ b : Bool, decideAux callsites allowlist b = VerificationOutcome.verified →
        ∀ slug ∈ staticallyReachableSlugs callsites, slug ∈ allowlist) := by
  intro callsites allowlist
  induction callsites with
  | nil =>
      intro b _hverified slug hslug
      simp [staticallyReachableSlugs] at hslug
  | cons c rest ih =>
      intro b hverified slug hslug
      -- Both `hverified` and `hslug` contain a `match c.extractedSlug`.
      -- `unfold decideAux at hverified` exposes the match; `unfold
      -- staticallyReachableSlugs at hslug` exposes the other. Then we
      -- split on c.extractedSlug to discharge each match in parallel.
      unfold decideAux at hverified
      unfold staticallyReachableSlugs at hslug
      split at hverified
      · -- branch: c.extractedSlug = SlugExtraction.static cs
        rename_i cs heq
        rw [heq] at hslug
        -- hverified : if allowlistContains allowlist cs then decideAux rest .. else refuted = verified
        by_cases hcontains : allowlistContains allowlist cs = true
        · rw [if_pos hcontains] at hverified
          simp [List.mem_cons] at hslug
          cases hslug with
          | inl heqs =>
              rw [heqs]
              rw [← allowlistContains_iff_mem]
              exact hcontains
          | inr hrest =>
              exact ih b hverified slug hrest
        · rw [Bool.not_eq_true] at hcontains
          rw [if_neg (by simp [hcontains])] at hverified
          simp at hverified
      · -- branch: c.extractedSlug = SlugExtraction.dynamic
        rename_i heq
        rw [heq] at hslug
        exact ih true hverified slug hslug

/-- **The load-bearing soundness theorem.** If the analyzer returns
`verified`, then every statically-extracted slug in the agent's callsites
is in the allowlist — which is exactly `satisfiesNoUnauthorizedToolCalls`.

This proof has ZERO `sorry`s and is what the customer-facing pitch on
`/verified/<slug>` cites. -/
theorem soundness :
    ∀ (agent : Agent) (allowlist : List (List UInt8)),
      AnalyzerGenerated.decide agent allowlist = VerificationOutcome.verified →
        satisfiesNoUnauthorizedToolCalls agent allowlist := by
  intro agent allowlist hverified slug hslug
  unfold AnalyzerGenerated.decide at hverified
  exact decideAux_verified_sound agent allowlist false hverified slug hslug

/-- **Future work — completeness is intentionally unproved.** Dynamic
callsites yield `indeterminate`, not `verified`, so the converse would
need a stronger hypothesis (e.g. "no dynamic callsites in the agent")
or a smarter analyzer (e.g. abstract interpretation that resolves more
dynamic slugs).

We mark the theorem statement with `sorry` so the type-checker reminds
future authors that this is the missing claim, not silently absent.
See `ROADMAP-LEAN.md`. -/
theorem completeness :
    ∀ (agent : Agent) (allowlist : List (List UInt8)),
      satisfiesNoUnauthorizedToolCalls agent allowlist →
        (AnalyzerGenerated.decide agent allowlist = VerificationOutcome.verified ∨
         AnalyzerGenerated.decide agent allowlist = VerificationOutcome.indeterminate) := by
  sorry  -- future work: see ROADMAP-LEAN.md (#completeness)

end AnalyzerCorrectness
end Nucleus
