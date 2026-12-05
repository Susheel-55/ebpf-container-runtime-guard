# ADR-006: Behavior Matrix Instead of CVE Signatures

## Status
Accepted (v0.2.0)

## Context
Taking a naive "one rule per CVE" approach falls into the trap of signature-based detection—a variant only needs to change a parameter to bypass it.

## Verification
While designing the rule base, we initially proposed "specific feature detection for different CVEs." After upgrading to behavioral feature extraction and validating with real scenarios:
- Modern `strace` actually uses 6+ different ptrace opcodes (`PTRACE_SECCOMP_GET_METADATA`, `PTRACE_SYSCALL`, `PTRACE_GET_SYSCALL_INFO`, etc.), not just the traditional `PTRACE_ATTACH`
- Matching a specific opcode would cause detection to never trigger

## Alternatives
- ❌ Signature-based: `comm == "runc"` → bypassed simply by renaming the binary
- ✅ Behavior-based: `fstype=proc + target_pid=1` → matches behavioral direction, with CVE as associated metadata

## Decision
Adopted the behavior matrix (`attack_matrix.py`): 8 attack vectors × 6 combination rules, with 10-second window composite scoring. **Key insight: shift from "how it escapes" to "who it escapes toward"**—ptrace detection matches `target_pid=1` rather than specific opcodes.

## Consequences
- ✅ Bypass resistance: parameter-level changes do not affect detection; behavioral direction is stable
- ✅ CVE downgraded to associated metadata: attack pattern reuse (different CVE variants with the same behavior) is automatically covered
- ❌ Abstraction cost: writing rules requires understanding attack intent rather than surface-level artifacts
- 📝 Design philosophy: detection matches "what the attacker wants to do," not "what tool/flag the attacker used"

## Related
- [ADR-032](032-rule-engine-conditions.md): Rule engine condition tree refactor, upgrading behavioral expression capability
- [ADR-014](014-graded-automation.md): Behavior matrix confidence drives graded response