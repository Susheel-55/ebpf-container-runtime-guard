# ADR-049: Supply Chain Evidence Chain (Dependency-Layer Scan + Image Tag Alignment Strategy)

## Status
Accepted (v0.6.2)

## Context
v0.6.1 (ADR-048) delivered "image-layer `trivy` scan + SBOM + release attachments." The acceptance anchor for `bp_v06x` v0.6.2 is "**release includes SBOM + scan reports; following README works out of the box**." Gaps remained:
- **No independent evidence for the dependency layer**: image-layer scanning covers files inside the image (including vendored `.so`), but vulnerabilities in `requirements.txt` / `Dockerfile` / source code (including fixed versions of pip dependencies) only surface with repo-level `trivy fs`
- **Tag alignment strategy undocumented**: Decision #49 established the "image tag aligned with git tag" principle, but there was no user-readable policy document—consumers didn't know the semantics of `latest`, which tag to pull for demos/fallbacks, or where each release's artifacts live

## Solution

### Dependency-Layer Scanning (`release.yml`)
- Added **`trivy fs` scan** (`scan-ref: .`, scanners `vuln,secret`):
  - `skip-dirs: .git` — CI checkout writes credentials into `.git/config`; prevents false positives in secret scanning
  - Same gate as image layer: severity `CRITICAL,HIGH` + `ignore-unfixed: true`, `exit-code: 1`
  - Separate JSON report output, attached to release (`trivy-fs-report.<tag>.json`)
- Image-layer scan (table gate + JSON report) remains unchanged
- **Attachment trio**: SBOM (`cyclonedx`) + image `trivy` JSON + dependency-layer `trivy` JSON

### Image Tag Alignment Strategy (Documented in `docs/镜像发布策略.md` + `docs/image-tag-policy.md`)
- **GHCR tag = git tag string** (with `v` prefix, strictly identical): `ghcr.io/chenjx12/ebpf-container-guard:v0.6.N`
- Every `v*` tag push triggers `release.yml` to build the exact same string image tag; `latest` moves with the newest release
- **Demos/fallbacks always pull a specific version tag** (`v0.6.0` is permanently the fallback safety net), never relying on `latest`
- Image tags must be lowercase (Docker constraint)—the GitHub repo owner has uppercase (`Chenjx12`), so CI converts it to lowercase
- v0.6.1 was already released under this rule (`v0.6.1` image exists and its manifest is queryable); this document codifies the rule

### README (3-Step Quick Start as Acceptance Anchor)
- Image startup kept to 3 steps (pull → run → check logs for initial password and open panel)
- Added "Supply Chain Evidence Chain" note: every release attaches SBOM + image scan + dependency scan, with instructions on where to view them

## Consequences
- ✅ Dual evidence chain closed: image layer and dependency layer each have independent gates and reports, making vulnerabilities traceable to the exact layer
- ✅ Secret scan safety net: prevents accidental credential commits (local dev once had an AI key in `configmap`—lesson from Decision #42)
- ✅ Tag alignment strategy documented: consumers and interviewers alike can clearly explain "tag = version, pull a specific tag for fallback"
- ❌ Adds 2 `trivy` steps per release (`fs` gate + `fs` JSON), adding ~1–2 minutes to CI time
- 📝 Dependency-layer scan results may fluctuate with `trivy` DB updates—the gate only checks `CRITICAL/HIGH` + `ignore-unfixed`, matching the image layer (cleared to zero in v0.6.1 under this criterion)

## Related
- ADR-048 (All-in-one image), Decision #48 (release discipline), Decision #49 (tag alignment principle), Decision #42 (credential red line), `bp_v06x.md` (v0.6.2 acceptance anchor)