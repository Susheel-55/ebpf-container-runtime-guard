# ADR-000: Convert Internal Decision Records into Public ADR Documents

## Status
Accepted (v0.4.1, 2026-08-14)

## Context
Throughout development, an internal decision document was maintained (a local file containing real names, marked "do not upload to any GitHub repository"). An external evaluation (via DeepSeek conversation) pointed out that this record is the project's greatest differentiating asset—ADR (Architecture Decision Record) is a practice recommended by the ThoughtWorks Technology Radar (adopted by AWS, Microsoft, and Kubernetes KEPs). Making it public lets enterprise users see engineering maturity, open-source contributors understand design constraints, and thesis defense reviewers see the rigor of the research methodology, serving as a chain of evidence against "toy project" skepticism.

## Verification
- Confirmed the industry standard and interview value of ADRs through external evaluation (DeepSeek)
- Scanned the local record item by item: 33 decisions + 4 items in Appendix A, with a uniform structure (Problem Source → Trigger → Proposed Options → Final Choice), naturally mapping to ADR's Context / Verification / Alternatives / Decision / Consequences
- Privacy audit: real names appeared only in the footer note and a username in one path; anonymization cost was low

## Alternatives
- **Option A**: Keep local, do not upload (status quo) — decision records remain a "hidden asset" that can only be described verbally in interviews
- **Option B**: Anonymize and convert into public `docs/ADRs/` (one decision per file), keeping the original locally — public + traceable
- **Option C**: Migrate all 38 articles at once — high workload with diminishing marginal returns

## Decision
Chose Option B, **starting with 7 selected ADRs first** (003/006/014/024/032/033 + this decision), while keeping the remaining 31 in the local original record to be migrated in batches before the thesis defense. **Numbering scheme**: `NNN` = local decision number, globally unique and stable—future additions insert by number without renaming existing files; this decision is "number zero" (ADR-000), ADR-001~033 correspond to local decisions #1~33, ADR-034~037 are reserved for Appendix A1~A4, and ADR-038+ are reserved for future local decisions.

## Consequences
- ✅ Strong talking point for interviews/defenses ("37+ decisions + meta-decision"); open-source contributors can trace design constraints; zero privacy risk after anonymization
- ❌ Anonymization maintenance cost (reviewing each item for privacy); dual-track sync with the local document
- 📝 A meta-decision about the decision documentation itself — bootstrapping the decision system

## Related
- ADR-001 (Dual-repo strategy, reserved): Anonymization prerequisite for this decision
- ADR-037 (Privacy & tool traces, reserved): Source of anonymization guidelines