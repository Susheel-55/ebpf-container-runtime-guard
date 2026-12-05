# ADR-032: Rule Engine Refactor — Falco-Style Condition Tree

## Status
Accepted (v0.4.0)

## Context
The v0.3 engine's `condition` only supported flat single conditions (implicit AND across fields + OR within lists), unable to express `(A or B) and not C`. `exclude` was separated from `condition`, so "always-true + whitelist" rules like `reverse_shell` had to rely on `exclude`.

## Verification
The CHANGELOG unreleased section had long planned "AND/OR composite conditions (Falco style)." Migration safety verification: using the old `_match`/`_is_excluded` as reference, all 10 rules × a synthetic event pool (including `runc:[2:INIT]`, missing fields, wildcard path boundaries) were verified for 1-to-1 equivalence—**migration equivalence tests** served as the safety net.

## Alternatives
- **Option A**: Nested YAML condition tree (`all`/`any`/`not`, leaves are field matches) — zero parser maintenance, Streamlit forms can build it row by row, and LLMs generate dict trees much more reliably than a custom DSL
- **Option B**: Falco-style string DSL (`evt.type=openat and fd.name=/etc/shadow`) — closest to Falco's literal syntax, but requires building a custom tokenizer/parser, with higher cost for forms and LLM generation

## Decision
Chose Option A (nested YAML condition tree). Retained Falco's semantic essence (composite conditions + operators) while dropping the string syntax. Supporting decisions:
- **`event_type` promoted to top-level key**: enables indexing + implicit AND, avoiding `not event_type` index dead zones
- **6 Phase-1 operators**: `neq` / `startswith` / `endswith` / `contains` / `glob` / `exists`; omitted `regex` (hot-reload pre-compilation validation has low ROI)
- **Strict semantics-preserving migration**: existing multi-field rules → `all`, lists → exact OR, `exclude` → `not(any)`; wildcard patterns (e.g., `/proc/thread-self/fd/*`) must be converted to the `glob` operator, otherwise exact OR will never match
- **Hard upgrade + AI normalization**: the engine does not parse dual formats; AI-suggested rules are converted to the new tree via `normalize_ai_rule()` before saving
- **Defense-in-depth validation**: `rule_schema` validation (field registry / single-key node / depth ≤ 5); fail fast on initial load; retain old ruleset on hot-reload failure; reject invalid rules before saving from the panel
- **Built pytest unit test layer from scratch** (92 test cases, including migration equivalence)

## Consequences
- ✅ Rule expressiveness aligned with Falco (composite conditions + operators); AI-suggested rules can be automatically normalized and saved
- ✅ Improved hot-reload safety: malformed rules no longer wipe out the active ruleset
- ❌ Nested YAML is less readable than Falco DSL; field registry must be maintained in sync with event construction
- 📝 Two pitfalls discovered during migration: (1) `fnmatch` wildcard patterns in `exclude` silently failed under the new "exact OR" semantics (must explicitly convert to `glob`); (2) nested list pass-through validation (requires per-element type checking). Equivalence tests exist precisely to catch such issues

## Related
- [ADR-006](006-behavior-matrix.md): Layered relationship between the behavior matrix and the rule engine
- [ADR-033](033-libbpf-core.md): Probe layer CO-RE migration and rule layer refactor carried out in parallel