/-
  Nucleus / HolyGrail / Label Lattice

  **STATUS: PROVED (Phase 3a, 2026-05-25).** The confidentiality
  lattice the holy-grail demo's IFC claims rest on is formalized
  here, with join (sup) shown to be commutative, associative,
  idempotent, and monotone — i.e. (ConfLevel, join) is a
  join-semilattice.

  Companion to `crates/nucleus-control/src/registry.rs::CONF_LABELS`
  and `crates/nucleus-gateway/src/gateway.rs::known_conf_rank`,
  which use the same wire-form strings `"public"` / `"internal"` /
  `"secret"`. The Lean enum here is the authoritative type; the
  Rust string forms are deferred-typed representations of the same
  thing.

  # Why prove this

  The gateway's Phase-2a `check_agent_ifc` enforces a ceiling rule
  on the chain's effective label via `known_conf_rank`. The
  correctness of that rule depends on the rank function actually
  inducing a lattice — symmetric, associative, monotone — without
  which "the effective label is the join of all upstream labels"
  is a meaningless claim.

  Prior art:
  - `vendor/portcullis-core/src/lib.rs:1737-1760` defines
    `IFCLabel::join` and is Lean-spec'd as `SemilatticeSup` in
    `../nucleus/crates/portcullis-core/lean/IFCSemilatticeProofs.lean`.
    That proof uses Mathlib's `SemilatticeSup` typeclass. This file
    re-proves the relevant properties in core-Lean only (no
    Mathlib) so the Nucleus formal corpus stays self-contained.

  # The lattice

      Secret
        |
      Internal
        |
      Public

  Join = the *less restrictive* meet from the other direction —
  i.e. `join Public Secret = Secret` (taint flows UP). The
  monotonicity property ("if `a ≤ b` then `join a c ≤ join b c`")
  is the load-bearing structural fact the chain-flow theorem
  (`RedactorDowncast.lean`) uses.

  # Proof style

  Pure case analysis on the three-element enum. No `Mathlib`,
  no induction. The proofs are essentially "check all 9 cases" —
  trivial but kernel-checked.
-/

namespace Nucleus.HolyGrail.LabelLattice

/-- Confidentiality label. Matches the wire-form strings
    `"public"` / `"internal"` / `"secret"` used by `nucleus-control`
    and `nucleus-gateway`. -/
inductive ConfLevel : Type where
  | Public : ConfLevel
  | Internal : ConfLevel
  | Secret : ConfLevel
  deriving Repr, DecidableEq

/-- Numeric rank — `0 ≤ 1 ≤ 2` corresponds to `Public ≤ Internal ≤ Secret`.
    Mirrors `known_conf_rank` in `crates/nucleus-gateway/src/gateway.rs`. -/
def rank : ConfLevel → Nat
  | ConfLevel.Public => 0
  | ConfLevel.Internal => 1
  | ConfLevel.Secret => 2

/-- The partial order — `a ≤ b` means "a is no more restrictive than b". -/
def le (a b : ConfLevel) : Prop := rank a ≤ rank b

instance : LE ConfLevel := ⟨le⟩

/-- Decidability — important for the chain-flow algorithms that need
    runtime checks; lets the gateway's Rust code mirror this lattice. -/
instance : DecidableEq ConfLevel := fun a b => by
  cases a <;> cases b <;> simp <;> infer_instance

/-- Decidable `≤` — needed so `decide` can close case-bash proofs
    over the lattice. Delegates to `Nat.decLe` on the rank function. -/
instance decLE (a b : ConfLevel) : Decidable (a ≤ b) :=
  show Decidable (rank a ≤ rank b) from inferInstance

/-- Join (least upper bound) — taint flows up. -/
def join (a b : ConfLevel) : ConfLevel :=
  if rank a ≥ rank b then a else b

/-- Commutativity: `join a b = join b a`. -/
theorem join_comm (a b : ConfLevel) : join a b = join b a := by
  cases a <;> cases b <;> rfl

/-- Idempotence: `join a a = a`. -/
theorem join_idem (a : ConfLevel) : join a a = a := by
  cases a <;> rfl

/-- Associativity: `join (join a b) c = join a (join b c)`. -/
theorem join_assoc (a b c : ConfLevel) :
    join (join a b) c = join a (join b c) := by
  cases a <;> cases b <;> cases c <;> rfl

/-- Join's left-absorption when one operand is `Public` (the bottom).
    `join Public a = a`. -/
theorem join_public_left (a : ConfLevel) : join ConfLevel.Public a = a := by
  cases a <;> rfl

/-- Right-absorption: `join a Public = a`. Follows from comm + left. -/
theorem join_public_right (a : ConfLevel) : join a ConfLevel.Public = a := by
  rw [join_comm]; exact join_public_left a

/-- Join produces an upper bound: `a ≤ join a b`. -/
theorem le_join_left (a b : ConfLevel) : a ≤ join a b := by
  cases a <;> cases b <;> decide

/-- Symmetric: `b ≤ join a b`. -/
theorem le_join_right (a b : ConfLevel) : b ≤ join a b := by
  cases a <;> cases b <;> decide

/-- Least upper bound property: if `a ≤ c` and `b ≤ c`, then
    `join a b ≤ c`. This + the two `le_join_*` lemmas make
    `(ConfLevel, join)` a join-semilattice. -/
theorem join_le_iff (a b c : ConfLevel) :
    (join a b ≤ c) ↔ (a ≤ c ∧ b ≤ c) := by
  cases a <;> cases b <;> cases c <;> decide

/-- Monotonicity — the load-bearing property the chain-flow
    theorem uses. If `a ≤ b`, then `join a c ≤ join b c`. -/
theorem join_monotone (a b c : ConfLevel) :
    a ≤ b → join a c ≤ join b c := by
  cases a <;> cases b <;> cases c <;> decide

-- Note: the reverse direction of monotonicity is FALSE — a counterexample
-- is `(a, b, c) = (Internal, Public, Secret)`: `join Internal Secret =
-- Secret`, `join Public Secret = Secret`, so the joins are equal even
-- though `Internal > Public`. We don't need the reverse for the
-- chain-flow theorem.

/-- **The structural property `RedactorDowncast.lean` depends on:**
    if `b < a` (b is strictly less restrictive than a), then NOT
    every label `c` satisfies `join c b ≥ a`. Concretely: you can't
    use `join` alone to "upgrade" the chain's effective label
    monotonically toward `a` — once the chain hits a label below `a`
    via a `join` operation, the effective label stays at most as
    restrictive as the upstream. The only escape is a *declassifier*
    hop that bypasses the lattice rule entirely (modelled in
    `RedactorDowncast.lean`).

    The lemma below is the proof witness: in a chain of LEGAL
    hops (no declassifier), the effective label is monotone-non-
    decreasing. Phase 3a establishes the lattice; `RedactorDowncast`
    composes that with the chain model. -/
theorem legal_hop_monotone_join (prev current : ConfLevel) :
    prev ≤ join prev current := le_join_left prev current

end Nucleus.HolyGrail.LabelLattice
