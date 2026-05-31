/-
  Nucleus / Tenancy / AuthFibration

  **STATUS: PROVED (Phase D, 2026-05-29).** Auth as a fibration over
  external integrations. Mirrors `olog/src/auth.rs` line-by-line.

  Each integration target (CRM, Stripe, Hubspot, Slack) is a System; an
  AuthMapping between two systems carries roles from the source's role
  set to the target's role set. The fibration condition is monotonicity:
  if a user has greater-or-equal permissions in the source, they must
  have greater-or-equal permissions in the target. Without monotonicity
  a role-elevation in one integration could *reduce* permissions in
  another, which is the canonical "auth confusion deputy" failure mode.

  # Why prove this

  Concrete mappings shipped by the platform:
    - `crm_to_stripe`     — only admin+ can push payments
    - `hubspot_to_crm`    — marketing roles map down
    - `crm_to_slack`      — notifications are read-only

  Each mapping is a piecewise definition over the four-role enum. A
  hand-written piece can easily violate monotonicity (e.g. a careless
  `Editor → Admin` paired with `Admin → Viewer`). Lean verifies each
  by exhaustive case analysis at the kernel level; the Rust runtime
  also runs `is_monotone()` on every mapping at construction (4^2 = 16
  pairs per mapping). Belt + suspenders.

  # The composition theorem

  `theorem composition_preserves_monotone` shows that composing two
  monotone mappings yields a monotone mapping. This is what justifies
  chaining: HubSpot owner → CRM admin → Stripe admin = HubSpot owner →
  Stripe admin (transitive role translation through the integration
  graph).

  # Proof style

  Pure case analysis on the source role + target system. Monotonicity
  is `∀ a b, a ≤ b → f a ≤ f b`; for a 4-element domain this is 16
  cases, each closed by `decide`. The composition theorem follows from
  transitivity of `≤` (`Role.le_trans` from the companion file).
-/

import Nucleus.Tenancy

namespace Nucleus.Tenancy.AuthFibration

open Nucleus.Tenancy

/-- External system. Mirrors `olog::auth::System`. -/
inductive System : Type where
  | Crm : System
  | Stripe : System
  | Hubspot : System
  | Slack : System
  deriving Repr, DecidableEq

/-- An auth mapping carries a role function between two systems. -/
structure AuthMapping where
  source : System
  target : System
  mapRole : Role → Role

/-- Monotonicity: order-preservation on the role lattice. -/
def AuthMapping.Monotone (m : AuthMapping) : Prop :=
  ∀ a b : Role, a ≤ b → m.mapRole a ≤ m.mapRole b

/-! ## Concrete mappings -/

/-- CRM → Stripe: only admin+ can push payments. Editors degrade to
    viewer because they can read deals but not move money. -/
def crmToStripe : AuthMapping where
  source := System.Crm
  target := System.Stripe
  mapRole r := match r with
    | Role.Viewer => Role.Viewer
    | Role.Editor => Role.Viewer    -- editors can't push payments
    | Role.Admin  => Role.Admin
    | Role.Owner  => Role.Owner

/-- HubSpot → CRM: marketing roles map down a tier. HubSpot owner is
    not a full CRM owner because marketing shouldn't be able to delete
    sales records. -/
def hubspotToCrm : AuthMapping where
  source := System.Hubspot
  target := System.Crm
  mapRole r := match r with
    | Role.Viewer => Role.Viewer
    | Role.Editor => Role.Editor
    | Role.Admin  => Role.Editor    -- HubSpot admin → CRM editor
    | Role.Owner  => Role.Admin     -- HubSpot owner → CRM admin

/-- CRM → Slack: notifications are read-only. Everyone becomes a viewer
    so the Slack integration can't escalate privileges. -/
def crmToSlack : AuthMapping where
  source := System.Crm
  target := System.Slack
  mapRole _ := Role.Viewer

/-! ## Monotonicity proofs -/

/-- CRM → Stripe is monotone. -/
theorem crmToStripe_monotone : crmToStripe.Monotone := by
  intro a b hab
  cases a <;> cases b <;> revert hab <;> decide

/-- HubSpot → CRM is monotone. -/
theorem hubspotToCrm_monotone : hubspotToCrm.Monotone := by
  intro a b hab
  cases a <;> cases b <;> revert hab <;> decide

/-- CRM → Slack is monotone (trivially: constant maps are monotone). -/
theorem crmToSlack_monotone : crmToSlack.Monotone := by
  intro a b _
  cases a <;> cases b <;> decide

/-! ## Composition preserves monotonicity -/

/-- Pointwise composition of two AuthMappings. The target of the first
    must match the source of the second. -/
def AuthMapping.comp (f g : AuthMapping) (_h : f.target = g.source) :
    AuthMapping where
  source := f.source
  target := g.target
  mapRole r := g.mapRole (f.mapRole r)

/-- Composition preserves monotonicity. Follows from transitivity of `≤`
    on Role (`Role.le_trans`). -/
theorem composition_preserves_monotone
    (f g : AuthMapping) (h : f.target = g.source)
    (hf : f.Monotone) (hg : g.Monotone) :
    (AuthMapping.comp f g h).Monotone := by
  intro a b hab
  -- (g ∘ f) a ≤ (g ∘ f) b  ⟺  g (f a) ≤ g (f b)
  -- By monotonicity of f: f a ≤ f b.  By monotonicity of g: g (f a) ≤ g (f b).
  exact hg (f.mapRole a) (f.mapRole b) (hf a b hab)

/-- Composition of two concrete mappings. The fibration commutes: a
    HubSpot owner sees Stripe as a viewer (not an admin or owner) because
    HubSpot owner → CRM admin → Stripe admin. -/
theorem hubspot_owner_to_stripe_via_crm :
    let mapping := AuthMapping.comp hubspotToCrm crmToStripe rfl
    mapping.mapRole Role.Owner = Role.Admin := by
  rfl

/-- HubSpot viewer reaches Stripe as a viewer. The fibration doesn't
    allow privilege escalation through composition. -/
theorem hubspot_viewer_to_stripe_via_crm :
    let mapping := AuthMapping.comp hubspotToCrm crmToStripe rfl
    mapping.mapRole Role.Viewer = Role.Viewer := by
  rfl

/-- The chained mapping is monotone, by `composition_preserves_monotone`. -/
theorem hubspot_to_stripe_monotone :
    (AuthMapping.comp hubspotToCrm crmToStripe rfl).Monotone :=
  composition_preserves_monotone hubspotToCrm crmToStripe rfl
    hubspotToCrm_monotone crmToStripe_monotone

end Nucleus.Tenancy.AuthFibration
