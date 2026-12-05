# ADR-048: All-in-One OCI Image Release (GHCR Supply Chain Debut)

## Status
Accepted (v0.6.1)

## Context
The v0.5.3 DaemonSet image (`deploy/Dockerfile.guard`) was **guard-only**: the panel was not packaged, there was no CI, dependencies were unpinned, and `requirements.txt` still contained the deprecated `streamlit` (after the v0.5.6 panel migration). The acceptance anchor for v0.6.1 is "launch the panel and read real events within 3 steps after `docker pull`"—the image must deliver **full functionality** (guard engine + panel in the same container).

## Solution

### Image (`deploy/Dockerfile`, All-in-One)
- Base: `python:3.10-slim` (**not distroless**—`entrypoint` needs a shell, and the panel needs a Python runtime)
- Packaged: `src/` (engine + `rule_schema`/`kube_utils` required by server) + `server/` (including `static/` Vue build artifacts) + `dashboard/` (auth module) + `config/` + `.build/*.o` (CO-RE probes) + `main.py` + `entrypoint.sh`
- `entrypoint.sh`: guard (`python3 -u main.py`) in background + uvicorn panel in foreground (`--workers 1`—in-memory sessions + single-use tokens would be lost across multiple workers, existing `run.sh` constraint) + `SIGTERM` trap for coordinated shutdown
- Runtime requirements (documented in README, never claiming unprivileged execution): `--privileged` + `--pid=host` + `--network host` + `/sys` mount (BTF/tracefs) + `/var/run/docker.sock` mount (Docker mode identity resolution)

### Dependencies (`requirements.txt`)
- Pinned versions: `pyyaml`/`docker`/`kubernetes`/`fastapi`/`uvicorn`/`argon2-cffi`/`pandas`
- **Removed `streamlit`** (deprecated in v0.5.6; `run.sh` only retains compatibility kill)

### CI (`.github/workflows/`)
- `ci.yml`: push/PR → `pytest tests/unit` (146-case baseline, all BPF-free)
- `release.yml`: `v*` tag → `docker build` → `trivy` scan + `Syft` SBOM → GHCR push (**`GITHUB_TOKEN`**, no external credentials needed) → `gh release` with SBOM + scan report attached (lesson from Decision #48: verify `published_at` after publishing)
- Image tag aligned with git tag: `ghcr.io/chenjx12/ebpf-container-guard:v0.6.x`

## Consequences
- ✅ "3-step acceptance" achieved: pull → `docker run` (privileged flags) → browser panel + real events
- ✅ Supply chain evidence chain: `trivy` report + SBOM attached to every release, with subsequent v0.6.x images aligned
- ❌ Image size is larger than guard-only (panel + `pandas`); distroless would be smaller, but shell/Python wouldn't be available
- 📝 Switching DaemonSet image name to GHCR deferred to a later version (within v0.6.x); this release's acceptance is standalone Docker mode; `deploy/Dockerfile.guard` is kept as the DaemonSet variant

## Related
- ADR-042 (DaemonSet containerization), ADR-045 (Panel migration), ADR-047 (Attack chain)
- Decision #48 (release discipline), Decision #49 (v0.6.x roadmap), `bp_v06x.md` (v0.6.1)