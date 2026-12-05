# eBPF Container Guard — All-in-One Image (v0.6.1, ADR-048)
# Single container delivering the guard detection engine + FastAPI/Vue3 panel (first GHCR supply-chain image).
# Build: docker build -f deploy/Dockerfile -t ghcr.io/chenjx12/ebpf-container-guard:v0.6.1 .
# Run: see the 3-step "Quick Start (Docker Image)" in README (privileged flags are required, not optional).
#
# Coexists with deploy/Dockerfile.guard (v0.5.3 DaemonSet guard-only variant):
#   - This file = all-in-one (v0.6.1 acceptance form: single-host Docker, 3 steps after pull to launch panel)
#   - Dockerfile.guard = DaemonSet variant kept intact (GHCR image name switch deferred to a future version)

FROM python:3.10-slim

# APT_MIRROR — allows local builds to switch apt mirror (CI keeps default deb.debian.org,
# so supply-chain scanning/release behavior is unaffected; use a mirror when local DNS is flaky:
# docker build --build-arg APT_MIRROR=https://mirrors.tuna.tsinghua.edu.cn/debian)
ARG APT_MIRROR=http://deb.debian.org/debian
ARG APT_MIRROR_SECURITY=http://deb.debian.org/debian-security

# libbpf.so.1 dynamic deps: libz is built-in, libelf is copied from deploy/libbpf (for restricted apt networks)
COPY deploy/libbpf/libelf.so.1.0.0 /usr/lib/x86_64-linux-gnu/libelf.so.1.0.0
RUN ln -sf /usr/lib/x86_64-linux-gnu/libelf.so.1.0.0 \
    /usr/lib/x86_64-linux-gnu/libelf.so.1

# tzdata — use local timezone for event timestamps (TZ env requires zoneinfo, otherwise container is off by 8h in UTC)
# iptables — v0.6.3 piggyback 1 (ADR-050): netblock in single-host Docker mode works via
#   NetBlocker -> running iptables directly inside the container on host FORWARD chain (privileged +
#   hostNetwork shared netns). The slim base image lacks the iptables binary, which previously caused
#   block() to raise FileNotFoundError and kill the entire event pipeline (events lost after attack matrix print) —
#   confirmed in testing and fixed here (incidentally, replay() also depends on this binary).
# Note: base python:3.10-slim is Debian trixie using deb822 sources
#   (/etc/apt/sources.list.d/debian.sources), with no trailing slash on URIs lines —
#   use end-anchored line replacement to switch main and security mirrors accurately.
# v0.6.5: apt-get upgrade — **preinstalled** packages in base python:3.10-slim
#   (perl-base / gzip / libpcre2 / libsqlite3) accumulate new CVEs with Debian point releases.
#   Running install without upgrade leaves these packages at old base-image versions -> trivy gate
#   (CRITICAL/HIGH + ignore-unfixed) blocks release (this caused the first v0.6.5 Release to fail).
RUN if [ "$APT_MIRROR" != "http://deb.debian.org/debian" ]; then \
        sed -i "s|^URIs: http://deb\.debian\.org/debian$|URIs: ${APT_MIRROR}|; \
                s|^URIs: http://deb\.debian\.org/debian-security$|URIs: ${APT_MIRROR_SECURITY}|" \
            /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get update -qq && apt-get install -y -qq --no-install-recommends \
        tzdata \
        iptables \
    && apt-get upgrade -y -qq \
    && rm -rf /var/lib/apt/lists/*

# Runtime dependencies (pinned since v0.6.1; panel and guard share the same image, see requirements.txt)
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# v0.6.1 CI supply-chain gate fix: trivy reported 2 HIGHs caused by vendored copies
# embedded in base python:3.10-slim's setuptools _vendor/ (jaraco.context 5.3.0 / wheel 0.45.1).
# Verified: upgrading standalone packages has no effect — setuptools itself must be upgraded so _vendor is replaced with fixed versions.
# (standalone wheel in base image is already 0.46.3 >= fix 0.46.2, no action needed)
RUN pip install --no-cache-dir --upgrade setuptools==84.0.0 jaraco.context==6.1.0

# libbpf.so.1 (1.8.0, versioned symbols resolved automatically by ctypes)
# Loading note (2026-09 sandbox verified): inside image we use the vendored approach above, depending on
#   libelf copied earlier (missing libelf.so.1 causes ldd/ImportError/load failure). When running main.py directly on bare host,
#   vendored libs are unnecessary: apt-get install libbpf1 (Debian trixie 1.5.0-3, pulls in
#   libelf1t64 automatically) installs everything in one step without LD_LIBRARY_PATH. Once the library is ready, startup proceeds to
#   [1/8] CO-RE load; without a privileged container or CAP_SYS_ADMIN it stops at
#   bpf_object__load errno=1 (EPERM) — running requires privileged or adding CAP_SYS_ADMIN
#   (+CAP_NET_ADMIN for netblock), see daemonset.yaml securityContext.
COPY deploy/libbpf/libbpf.so.1.8.0 /usr/lib/x86_64-linux-gnu/libbpf.so.1.8.0
RUN ln -sf /usr/lib/x86_64-linux-gnu/libbpf.so.1.8.0 \
    /usr/lib/x86_64-linux-gnu/libbpf.so.1

WORKDIR /app

# Code (server depends on src's rule_schema/kube_utils and server/auth.py;
# since v0.6.4 auth source of truth moved up, dashboard/ is kept only for rollback compatibility)
COPY main.py ./
COPY deploy/entrypoint.sh ./entrypoint.sh
COPY src/ src/
COPY server/ server/
COPY dashboard/ dashboard/
COPY config/ config/

# Precompiled CO-RE probes
COPY .build/escape-detect.bpf.o .build/xdp-block.bpf.o .build/

# Single-instance lock directory (writable in container) + log directory (hostPath mount)
RUN chmod +x entrypoint.sh && mkdir -p /var/run /app/logs

EXPOSE 8000

ENTRYPOINT ["/app/entrypoint.sh"]