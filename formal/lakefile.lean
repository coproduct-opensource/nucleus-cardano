import Lake
open Lake DSL

-- Nucleus formal specification — the load-bearing soundness proof for
-- nucleus-safety-envelope's `NoUnauthorizedToolCalls` property.
--
-- See README.md for the full claim + scope boundaries.
package «nucleus» where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

-- No mathlib dependency in the MVP — the soundness theorem operates over
-- finite lists with structural recursion, which core Lean handles natively.
-- Future properties (e.g. cardinality bounds, lattice-theoretic IFC labels)
-- may need mathlib; we'll add it then.

@[default_target]
lean_lib «Nucleus» where
  roots := #[`Nucleus]
