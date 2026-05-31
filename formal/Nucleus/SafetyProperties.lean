import Nucleus.AgentSemantics

/-!
# Safety properties — what the envelope CLAIMS

This file is the public surface of what Nucleus says about an agent.
The Rust analyzer's outputs are mapped onto these properties; the
soundness theorem (in `AnalyzerCorrectness.lean`) is the cryptographic
glue between "analyzer said verified" and "this property holds."

The MVP ships ONE property: `NoUnauthorizedToolCalls`. Future
properties (`BoundedMemory`, `NoUnboundedRecursion`, etc.) plug in
alongside without disturbing this one.
-/

namespace Nucleus

/-- The headline property: every callsite whose slug we could statically
extract passes a slug from the declared allowlist. Dynamic callsites
are NOT covered — they yield `Indeterminate`, not `Verified`. -/
def satisfiesNoUnauthorizedToolCalls (agent : Agent) (allowlist : List (List UInt8)) : Prop :=
  ∀ slug ∈ staticallyReachableSlugs agent, slug ∈ allowlist

/-- Decidable: useful when reviewing concrete envelopes. -/
instance (agent : Agent) (allowlist : List (List UInt8)) :
    Decidable (satisfiesNoUnauthorizedToolCalls agent allowlist) := by
  unfold satisfiesNoUnauthorizedToolCalls
  exact inferInstance

end Nucleus
