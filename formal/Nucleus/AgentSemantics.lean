/-!
# Nucleus agent semantics — the structural model the analyzer reasons over

An agent's relevant content (for the `NoUnauthorizedToolCalls` property) is
the multiset of `nucleus::tool_invoke` callsites discovered statically in
its WASM module, each paired with a verdict about whether the slug
argument was extractable as a constant.

This is intentionally a SHALLOW model: we don't formalize WASM semantics,
control flow, or memory layout. The analyzer (in `nucleus-safety-envelope`)
projects WASM down to this list shape; the soundness theorem proves that
once you're in this shape, the decision algorithm doesn't lie.

If you don't trust the projection (the analyzer's wasmparser-driven
extraction), you should audit `crates/nucleus-safety-envelope/src/lib.rs`
directly — that layer is OUT of the formal envelope. The pitch is honest
about this: the soundness theorem proves something about the algorithm,
not about WASM semantics writ large.
-/

namespace Nucleus

/-- Whether the static analyzer could resolve a callsite's slug argument
to a concrete byte string. Mirrors `core::SlugExtraction` in Rust. -/
inductive SlugExtraction where
  /-- Slug bytes (UTF-8). Resolved from a constant data segment. -/
  | static : List UInt8 → SlugExtraction
  /-- Slug could not be statically extracted (e.g. computed at runtime). -/
  | dynamic : SlugExtraction
  deriving DecidableEq, Repr

/-- One static-call site of `nucleus::tool_invoke` discovered in a WASM
module. Mirrors `core::ToolCallsite` in Rust. The position fields
(`functionIndex`, `instructionOffset`) are surfaced for refutation
explanations but don't participate in the decision. -/
structure ToolCallsite where
  functionIndex : Nat
  instructionOffset : Nat
  extractedSlug : SlugExtraction
  deriving Repr

/-- An agent, for soundness purposes, IS its list of tool-call sites.
The order is preserved because the algorithm's structural induction
follows the Rust `while i < callsites.len()` loop. -/
abbrev Agent := List ToolCallsite

/-- The multiset of slugs an agent could call IF analysis is complete.
For dynamic callsites we have nothing to say — they don't enter this
list, and the decision algorithm reports `Indeterminate` for them.

Written as direct structural recursion (rather than `filterMap`) so the
soundness proof's `simp` calls reduce case-by-case without needing
lemmas about higher-order combinators. -/
def staticallyReachableSlugs : Agent → List (List UInt8)
  | [] => []
  | c :: rest =>
      match c.extractedSlug with
      | SlugExtraction.static bs => bs :: staticallyReachableSlugs rest
      | SlugExtraction.dynamic   => staticallyReachableSlugs rest

/-- Does the agent contain any dynamically-extracted callsite? -/
def hasDynamicCallsite (agent : Agent) : Bool :=
  agent.any (fun c =>
    match c.extractedSlug with
    | SlugExtraction.dynamic   => true
    | SlugExtraction.static _  => false)

end Nucleus
