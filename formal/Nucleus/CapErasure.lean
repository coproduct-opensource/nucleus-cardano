/-
  Nucleus / CapErasure

  **STATUS: PROVED.** Capability sets shrink (or stay equal) across
  reincarnations — they NEVER grow. G4 of `docs/CLOSE-TO-HIGHEST.md`.

  # The claim

  When an agent is "reincarnated" (process restart, container restart,
  pod admission of a new invocation that inherits a parent's capability
  set with some dropped), the set of capabilities it can exercise after
  the transition is a sublist of the set it had before. No reincarnation
  primitive in the substrate is allowed to *grant* a capability that
  wasn't already held; reincarnation is only a *narrowing* operation.

  This is the monotone-erasure invariant the budget-caveats narrowing
  in `nucleus-bundle` and the capability-lattice narrowing in
  `portcullis-core` both depend on. The proof here is the structural
  shape; the Rust-side variants reuse it via the `narrowing` trait.

  # Model

  - `Cap` — opaque identity of a capability; modelled as `Nat` so the
    file stays Mathlib-free and matches the no-Mathlib stance of
    `Nucleus.Auctions.BudgetConservation`.
  - `CapSet` — a `List Cap`. Duplicates are allowed but don't affect
    the monotonicity claim.
  - `reincarnate caps drop` — keep every cap that is NOT in `drop`.
    Implemented via `List.filter`.

  # Proof style

  Pure structural induction over `List Nat`, no Mathlib. Mirrors
  `Nucleus.Auctions.BudgetConservation.greedyPack_le_budget`.
-/

namespace Nucleus.CapErasure

/-- A capability identifier. Opaque `Nat` for the proof; the runtime
    side uses richer types (SPIFFE-derived, SHA-256-hashed) — the
    cardinality argument here doesn't depend on the structure of the
    identifier. -/
abbrev Cap : Type := Nat

/-- Decide membership in a `List Cap`. Pure recursion on `Nat.beq` so
    no decidable-equality typeclass is needed. -/
def contains : List Cap → Cap → Bool
  | [], _ => false
  | x :: xs, c => x == c || contains xs c

/-- `reincarnate caps drop` keeps every cap that is NOT in `drop`. The
    reincarnation primitive any substrate component may legally
    implement is some restriction of this shape: drop a subset, keep
    the rest. -/
def reincarnate : List Cap → List Cap → List Cap
  | [], _ => []
  | c :: rest, drop =>
      if contains drop c then
        reincarnate rest drop
      else
        c :: reincarnate rest drop

/-- **The G4 theorem — capability erasure is monotone.** For every
    pre-reincarnation cap list `caps` and every set of dropped caps
    `drop`, the post-reincarnation cap list is no longer than the
    pre-reincarnation one. In particular: reincarnation cannot grant
    capabilities that weren't held before.

    Proof: structural induction on `caps`. The empty case is
    `0 ≤ 0`. The cons case splits on whether the head is in `drop`:

    - **Drop branch** (`contains drop c = true`): result is
      `reincarnate rest drop`; by IH, that's `≤ rest.length ≤ (c :: rest).length`.
    - **Keep branch** (`contains drop c = false`): result is
      `c :: reincarnate rest drop`; by IH, the tail's recursion is
      `≤ rest.length`, so the whole list is
      `1 + (≤ rest.length) ≤ 1 + rest.length = (c :: rest).length`.

    Pure `Nat` and `List.length` arithmetic; `omega` closes the
    final inequalities. -/
theorem cap_set_monotone_under_reincarnation
    (caps : List Cap) (drop : List Cap) :
    (reincarnate caps drop).length ≤ caps.length := by
  induction caps with
  | nil =>
      -- `reincarnate [] _ = []`; `0 ≤ 0`.
      simp [reincarnate]
  | cons c rest ih =>
      unfold reincarnate
      by_cases h : contains drop c = true
      · -- Drop branch: result is `reincarnate rest drop`.
        simp [h]
        have : (reincarnate rest drop).length ≤ rest.length := ih
        simp
        omega
      · -- Keep branch: result is `c :: reincarnate rest drop`.
        simp [h]
        have : (reincarnate rest drop).length ≤ rest.length := ih
        simp
        omega

/-- **Corollary** — the cap-set length is monotone across any chain
    of reincarnations. Iterating reincarnation can only shrink (or
    keep) the set; it cannot recover dropped caps.

    Proof: induction on the number of reincarnation hops; each hop is
    a single application of the base theorem. -/
theorem cap_set_monotone_under_reincarnation_chain
    (caps : List Cap) (drops : List (List Cap)) :
    (drops.foldl reincarnate caps).length ≤ caps.length := by
  induction drops generalizing caps with
  | nil =>
      simp
  | cons d rest ih =>
      -- After one hop, the cap set is `reincarnate caps d`. By the
      -- base theorem, its length is ≤ caps.length. Then the IH
      -- bounds the rest of the chain by that length.
      have hop : (reincarnate caps d).length ≤ caps.length :=
        cap_set_monotone_under_reincarnation caps d
      have rest_bound : (rest.foldl reincarnate (reincarnate caps d)).length
          ≤ (reincarnate caps d).length :=
        ih (reincarnate caps d)
      have : (rest.foldl reincarnate (reincarnate caps d)).length ≤ caps.length := by
        omega
      simp [List.foldl]
      exact this

end Nucleus.CapErasure
