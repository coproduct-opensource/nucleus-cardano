import Nucleus.AgentSemantics

/-!
# AnalyzerGenerated — the decision algorithm in Lean

**Status: hand-authored MVP.** This file is structurally what Charon +
Aeneas would produce from `crates/nucleus-safety-envelope/src/core.rs`,
but the actual auto-generation pipeline is NOT yet wired into CI in the
MVP. The hand-authored version is committed alongside the Rust source;
divergence is currently caught by code review, not by `aeneas-ci`.

**Why we ship the hand-authored version anyway:** the soundness theorem
needs SOMETHING to prove against, and the structural correspondence
between this file and `core.rs` is short enough to review by eye. The
honest claim today is "this Lean file matches the Rust source as of the
commit it was written"; tomorrow's CI hardening (`ROADMAP-LEAN.md`,
TODO #aeneas-ci) makes it mechanical.

A reviewer who wants to manually check correspondence:

1. Open `crates/nucleus-safety-envelope/src/core.rs`
2. Read `pub fn decide(...)` and `pub fn allowlist_contains(...)` and
   `pub fn bytes_eq(...)`
3. Read the three definitions below — they should match line-for-line
   modulo `while`-loop → tail-recursion translation.
-/

namespace Nucleus
namespace AnalyzerGenerated

/-- Mirrors `core::VerificationOutcome`. -/
inductive VerificationOutcome where
  | verified : VerificationOutcome
  | refuted : VerificationOutcome
  | indeterminate : VerificationOutcome
  deriving DecidableEq, Repr

/-- Byte equality. Mirrors `core::bytes_eq`. -/
def bytesEq (a b : List UInt8) : Bool :=
  match a, b with
  | [], []         => true
  | _ :: _, []     => false
  | [], _ :: _     => false
  | x :: xs, y :: ys =>
      if x == y then bytesEq xs ys else false

/-- Linear scan of the allowlist. Mirrors `core::allowlist_contains`. -/
def allowlistContains (allowlist : List (List UInt8)) (needle : List UInt8) : Bool :=
  match allowlist with
  | []      => false
  | a :: as => if bytesEq a needle then true else allowlistContains as needle

/-- **The load-bearing decision function.** Mirrors `core::decide`.

The Rust `while`-loop is translated to structural recursion via an
accumulator carrying the `indeterminate` flag. Behaviour is identical:
- A static slug outside the allowlist returns `refuted` immediately.
- A dynamic slug sets the indeterminate flag and continues.
- After the loop, return `indeterminate` if the flag was set, else
  `verified`. -/
def decideAux (callsites : List ToolCallsite) (allowlist : List (List UInt8))
    (indeterminate : Bool) : VerificationOutcome :=
  match callsites with
  | [] =>
      if indeterminate then VerificationOutcome.indeterminate
      else VerificationOutcome.verified
  | c :: rest =>
      match c.extractedSlug with
      | SlugExtraction.static slug =>
          if allowlistContains allowlist slug then
            decideAux rest allowlist indeterminate
          else
            VerificationOutcome.refuted
      | SlugExtraction.dynamic =>
          decideAux rest allowlist true

def decide (callsites : List ToolCallsite) (allowlist : List (List UInt8)) : VerificationOutcome :=
  decideAux callsites allowlist false

end AnalyzerGenerated
end Nucleus
