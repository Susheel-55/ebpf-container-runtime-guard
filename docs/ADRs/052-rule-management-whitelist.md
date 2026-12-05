# ADR-052: Rule Management Loop + Temporary Whitelist (Unified Full Rewrite of `rules.yaml` Single Source of Truth)

## Status
Accepted (v0.6.5) — Promoted on 2026-09-08 after standalone E2E acceptance passed (login → rule CRUD → whitelist CRUD → whole-file YAML always parseable) + 179 unit tests + 66/66 render-level gate checks.

## Context
`bp_v06x` v0.6.5 = "**Rule Management + Whitelist**." Previously, rules could only be **appended** (`POST /api/rules`), leaving two architectural gaps:
- **Rules could not be edited or deleted**: mistakenly added or poorly tuned rules stayed in `rules.yaml`, preventing ops from converging the ruleset
- **Alerts could only be suppressed globally**: there was no fine-grained temporary exemption for "known benign containers / commands," forcing global detection disablement. `dismissed` (false positive) and `ignored` (known exemption) semantics were conflated, preventing AI baseline learning from distinguishing "this behavior is normal for this container" vs. "known risk exempted"

Meanwhile, E2E testing uncovered a **deep crack**: `rules.yaml` is the **single source of truth** shared by `server` and `dashboard`, yet both copies of `append_rule_to_yaml` simply "appended a `  - name:` block at the end of the file"—this worked on indented-style files with multiple existing rules, but once `update_rule`/`remove_rule` **rewrote the whole file in column-0 style** via `yaml.safe_dump`, the appended `  -` was parsed as a **nested block** under the previous rule, rendering the entire file unparseable → all detection rules failed. Unit tests only covered "appending to an empty file," missing the real-world scenario.

## Solution

### Rule Management Loop (API)
- `PUT /api/rules/{name}` to update by name, `DELETE /api/rules/{name}` to delete by name (`write_op` role); full rewrite of `rules.yaml` while **preserving entry order**, 3s hot-reload, all changes logged to `rules_audit.log` for traceability
- Pre-save `normalize` + `schema` validation identical to `append` (same rule engine pipeline, ensuring edited rules remain consumable by the detection layer)

### Temporary Whitelist (Rules Page Subsection)
- `POST /api/whitelist` / `DELETE /api/whitelist/{id}`; `kind=comm|container` + `valid_until` **auto-expires** to resume alerting; **idempotent** on identical match without duplicating entries
- Guard detection layer checks `whitelist_active_until` on rule hit and suppresses alerts for that event within the validity window
- Semantic separation: whitelist audit distinguishes **`dismissed` (false positive) / `ignored` (known risk exemption)**, recorded separately for AI baseline learning—"this container behavior is normal" vs. "known attack exempted" are two different facts, and mixing them skews the baseline

### `rules.yaml` Single Source of Truth → Unified Full Rewrite
- Fix: `append_rule_to_yaml` (in both `server` **and** `dashboard`) changed to **read-modify-dump full rewrite**, isomorphic with `update`/`delete`—regardless of whether the current file is indented or column-0 style, output is consistently parseable, eliminating mixed-indentation breakage
- Regression test added for "appending to a **non-empty** file" (old tests only tested empty files, missing this bug); also asserts coexistence of old and new rules without corrupting existing rule fields

## Consequences
- ✅ Ruleset can converge (edit/delete), with full-chain audit trail preserved for all changes
- ✅ Fine-grained temporary exemption: container-level / command-level suppression replaces "global detection toggle," auto-resuming on expiry
- ✅ `dismissed`/`ignored` split gives AI baseline learning clean positive/negative sample boundaries
- ✅ Both write paths to shared `rules.yaml` converge on the same semantics, structurally preventing YAML breakage incidents (unparseable file → all rules failing)
- ❌ Full rewrite is slightly slower on large files (currently 12 rules, negligible); concurrent edits are still mitigated by the operational convention of "not editing from both panels simultaneously"
- 📝 Whitelist and `decisions.log`'s `ignored` are two independent implementations (guard detection checks whitelist, panel verdicts go to decisions)—semantically aligned but stored separately; definitions will need to be unified in v0.6.7's 6-layer audit

## Follow-up Fix (v0.6.5.1, 2026-09-17)

On the first full run of HTTP E2E (`tests/integration/rules_whitelist_e2e.py`), two defects were caught and fixed at the **whitelist boundary**:
- **Expired entries could not be renewed**: `whitelist_add`'s idempotency branch only compared `kind+match` without checking expiry → expired entries permanently occupied the slot. Changed to **idempotent only for still-valid entries**, renewing expired entries under the original `id` (audited as `renew_whitelist`).
- **Invalid `valid_until` failed open**: parse failure was treated as "never expires" → a malformed timestamp suppressed alerts forever. Changed to **fail-closed**: `whitelist_parse_until` parses uniformly, invalid values are treated as "expired," and the API layer validates and returns 400 (empty string still = permanent).

**Lesson**: Time-based semantics like "auto-expire" must be enforced at both the **write ingress** (format validation) and the **read egress** (fail-closed on parse failure)—fixing only one side leaves fail-open or permanent-slot-occupation cracks.

## Related
- ADR-032 (Rule engine condition tree), ADR-051 (Asset confirmation loop — whitelist follows the "manageable subsection + unified audit" UX paradigm), Decisions #48/#51 (Audit chain & render-level gate)