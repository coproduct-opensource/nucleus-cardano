/-
  Nucleus / Tenancy / Role lattice

  **STATUS: PROVED (Phase D, 2026-05-29).** The role lattice that
  nucleus-tenancy's RBAC rests on is formalized here, with the four
  totality / reflexivity / transitivity / antisymmetry properties
  shown kernel-checked.

  Companion to `crates/nucleus-tenancy/src/role.rs::Role` and
  the runtime proptest mirrors in that file. The Lean enum here
  is the authoritative type; the Rust enum is a deferred-typed
  representation of the same thing.

  # Why prove this

  Every RBAC check in the platform — JWT `claims.role >= required`,
  RLS function `rls_role_at_least(required)` in
  `migrations/0001_tenancy.sql`, OAuth scope decisions — depends on
  the role values forming a *total order* (`a ≤ b ∨ b ≤ a`) with
  *antisymmetry* (`a ≤ b ∧ b ≤ a → a = b`). Without total order an
  authorization check has undefined behavior on incomparable roles;
  without antisymmetry "Editor and Admin are interchangeable" is
  a valid model and the rls function silently approves both for
  Admin-only writes.

  This file is what the runtime proptests in `role.rs` ARE proving
  by sampling. Combined, the two give an end-to-end soundness chain
  from Lean kernel ↔ runtime invariant ↔ Postgres CHECK constraint.

  # The lattice

      Owner       ←  level 3
        |
      Admin       ←  level 2
        |
      Editor      ←  level 1
        |
      Viewer      ←  level 0

  Strictly linear (each role has exactly one successor / predecessor),
  so total order holds by case analysis.

  # Proof style

  Pure case analysis on the four-element enum. No `Mathlib`, no
  induction. Each property is "check all ≤16 cases" — trivial but
  kernel-checked. Mirrors the proof style of
  `Nucleus/HolyGrail/LabelLattice.lean`.

  # Correspondence to Rust

  | Lean                       | Rust                                          |
  |----------------------------|-----------------------------------------------|
  | `inductive Role`           | `enum Role` in `role.rs`                      |
  | `Role.level`               | `Role::level()`                                |
  | `instance : LE Role`       | `impl Ord for Role`                            |
  | `theorem le_refl`          | proptest `reflexive`                          |
  | `theorem le_trans`         | proptest `transitive`                         |
  | `theorem le_antisymm`      | proptest `antisymmetric`                      |
  | `theorem le_total`         | proptest `total`                              |
  | `theorem meet_is_glb`      | proptest `meet_is_glb`                        |
  | `theorem join_is_lub`      | proptest `join_is_lub`                        |
-/

namespace Nucleus.Tenancy

/-- Permission level. The four-role lattice powering every RBAC check
    in nucleus-platform. -/
inductive Role : Type where
  | Viewer : Role
  | Editor : Role
  | Admin : Role
  | Owner : Role
  deriving Repr, DecidableEq

/-- Numeric rank. Linear: `0 < 1 < 2 < 3`. -/
def Role.level : Role → Nat
  | Role.Viewer => 0
  | Role.Editor => 1
  | Role.Admin => 2
  | Role.Owner => 3

/-- The partial order — `a ≤ b` means "a is no more powerful than b". -/
def Role.le (a b : Role) : Prop := a.level ≤ b.level

instance : LE Role := ⟨Role.le⟩

/-- Decidable `≤` so `decide` can close case-bash proofs and so the
    Rust mirror can rely on a runtime-decidable order. -/
instance decLE (a b : Role) : Decidable (a ≤ b) :=
  show Decidable (a.level ≤ b.level) from inferInstance

/-- All four roles in ascending order — mirror of `Role::ALL` in Rust. -/
def Role.all : List Role := [Role.Viewer, Role.Editor, Role.Admin, Role.Owner]

/-! ## Preorder properties -/

/-- Reflexivity: `r ≤ r`. -/
theorem Role.le_refl (r : Role) : r ≤ r := by
  cases r <;> decide

/-- Transitivity: `a ≤ b → b ≤ c → a ≤ c`. Inherited from `Nat.le_trans` via
    the level interpretation. -/
theorem Role.le_trans {a b c : Role} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  Nat.le_trans hab hbc

/-- Antisymmetry: `a ≤ b → b ≤ a → a = b`. -/
theorem Role.le_antisymm {a b : Role} (hab : a ≤ b) (hba : b ≤ a) : a = b := by
  cases a <;> cases b <;> revert hab hba <;> decide

/-- Totality: for any pair, one of the two orderings holds. -/
theorem Role.le_total (a b : Role) : a ≤ b ∨ b ≤ a := by
  cases a <;> cases b <;> first | (left; decide) | (right; decide)

/-! ## Meet (greatest lower bound) and Join (least upper bound) -/

/-- Meet (greatest lower bound) — the role both inputs jointly authorize. -/
def Role.meet (a b : Role) : Role :=
  if a.level ≤ b.level then a else b

/-- Join (least upper bound) — the role either input would have authorized. -/
def Role.join (a b : Role) : Role :=
  if a.level ≥ b.level then a else b

/-- Meet idempotent. -/
theorem Role.meet_idem (r : Role) : Role.meet r r = r := by
  cases r <;> rfl

/-- Join idempotent. -/
theorem Role.join_idem (r : Role) : Role.join r r = r := by
  cases r <;> rfl

/-- Meet is commutative. -/
theorem Role.meet_comm (a b : Role) : Role.meet a b = Role.meet b a := by
  cases a <;> cases b <;> rfl

/-- Join is commutative. -/
theorem Role.join_comm (a b : Role) : Role.join a b = Role.join b a := by
  cases a <;> cases b <;> rfl

/-- Meet associates. -/
theorem Role.meet_assoc (a b c : Role) :
    Role.meet (Role.meet a b) c = Role.meet a (Role.meet b c) := by
  cases a <;> cases b <;> cases c <;> rfl

/-- Join associates. -/
theorem Role.join_assoc (a b c : Role) :
    Role.join (Role.join a b) c = Role.join a (Role.join b c) := by
  cases a <;> cases b <;> cases c <;> rfl

/-- Absorption: `a ∧ (a ∨ b) = a`. -/
theorem Role.absorb_meet (a b : Role) :
    Role.meet a (Role.join a b) = a := by
  cases a <;> cases b <;> rfl

/-- Absorption: `a ∨ (a ∧ b) = a`. -/
theorem Role.absorb_join (a b : Role) :
    Role.join a (Role.meet a b) = a := by
  cases a <;> cases b <;> rfl

/-! ## Greatest-lower-bound / least-upper-bound characterizations -/

/-- Meet is a lower bound. -/
theorem Role.meet_le_left (a b : Role) : Role.meet a b ≤ a := by
  cases a <;> cases b <;> decide

/-- Meet is a lower bound on the right. -/
theorem Role.meet_le_right (a b : Role) : Role.meet a b ≤ b := by
  cases a <;> cases b <;> decide

/-- Anything ≤ both a and b is ≤ meet(a, b). -/
theorem Role.le_meet {x a b : Role} (ha : x ≤ a) (hb : x ≤ b) :
    x ≤ Role.meet a b := by
  cases x <;> cases a <;> cases b <;> revert ha hb <;> decide

/-- Join is an upper bound. -/
theorem Role.le_join_left (a b : Role) : a ≤ Role.join a b := by
  cases a <;> cases b <;> decide

/-- Join is an upper bound on the right. -/
theorem Role.le_join_right (a b : Role) : b ≤ Role.join a b := by
  cases a <;> cases b <;> decide

/-- Anything ≥ both a and b is ≥ join(a, b). -/
theorem Role.join_le {a b x : Role} (ha : a ≤ x) (hb : b ≤ x) :
    Role.join a b ≤ x := by
  cases a <;> cases b <;> cases x <;> revert ha hb <;> decide

end Nucleus.Tenancy
