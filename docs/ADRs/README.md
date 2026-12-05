# Architecture Decision Records (ADRs)

This project uses **ADRs** to document key architectural decisions—"why the code is written this way." ADR is an engineering practice recommended by the ThoughtWorks Technology Radar (adopted by AWS, Microsoft, and Kubernetes KEPs). Each decision is written as a standalone document, numbered sequentially (`NNN` = internal decision record number), globally unique and stable.

## Decision Index

| ADR | Title | Status | Version |
|-----|-------|--------|---------|
| [000](000-adr-publication.md) | Convert internal decision records into public ADR documents | Accepted | v0.4.1 |
| [003](003-probe-tracepoint.md) | Fall back probe mechanism from kprobe to tracepoint | Superseded by [033](033-libbpf-core.md) | v0.1.1 |
| [006](006-behavior-matrix.md) | Behavior matrix instead of CVE signatures | Accepted | v0.2.0 |
| [014](014-graded-automation.md) | Graded automated response (reversible auto / irreversible manual) | Accepted | v0.2.5 |
| [024](024-xdp-ingress-limit.md) | XDP network blocking ingress limitation and hybrid backend | Accepted | v0.3.9 |
| [032](032-rule-engine-conditions.md) | Rule engine refactor: Falco-style condition tree | Accepted | v0.4.0 |
| [033](033-libbpf-core.md) | BCC → libbpf CO-RE migration | Accepted | v0.4.1 |
| [036](036-systemd-deployment.md) | systemd deployment model and clean shutdown | Accepted | v0.4.3 |
| [037](037-performance-benchmark.md) | Performance benchmark methodology and I/O bottleneck attribution | Accepted | v0.4.3 |
| [038](038-behavior-logger-io.md) | BehaviorLogger buffered writer + daily rotation | Accepted | v0.4.4 |
| [039](039-single-instance-lock.md) | Single-instance lock (foundation for mutually exclusive deployment modes) | Accepted | v0.5.0 |
| [040](040-k8s-runtime-backend.md) | K8s adaptation: dual-track RuntimeBackend abstraction | Accepted | v0.5.1 |
| [041](041-k8s-responder.md) | K8s responder: action mapping and graceful degradation | Accepted | v0.5.2 |
| [042](042-daemonset-deployment.md) | Containerized DaemonSet deployment (`in_cluster` + fallback) | Accepted | v0.5.3 |
| [043](043-nsenter-netblock.md) | Network blocking completion (nsenter host iptables + adapter blueprint) | Accepted | v0.5.4 |
| [044](044-k8s-e2e-scripted.md) | Full K8s E2E scripting and six-bug fix | Accepted | v0.5.5 |
| [045](045-panel-fastapi-vue3.md) | Panel migration: Streamlit → FastAPI + Vue3 | Accepted | v0.5.6 |
| [046](046-ai-profiles-assets-topo.md) | Multi-profile AI management + asset topology graph | Accepted | v0.5.7 |
| [047](047-attack-chain-analysis.md) | Attack chain analysis page (stage aggregation + flowchart) | Accepted | v0.5.8 |
| [048](048-ghcr-oci-image.md) | All-in-one OCI image release (GHCR supply chain debut) | Accepted | v0.6.1 |
| [049](049-supply-chain-evidence-chain.md) | Supply chain evidence chain: dependency-layer scan + image tag alignment strategy | Accepted | v0.6.2 |
| [050](050-asset-inference-state.md) | Asset inference + state persistence (`PENDING_REVIEW` state machine + 3-stage audit trail + restart recovery) | Accepted | v0.6.3 |
| [051](051-asset-confirmation-loop.md) | Asset confirmation loop (unified asset list + revert + render-level gate) | Accepted | v0.6.4 |
| [052](052-rule-management-whitelist.md) | Rule management loop + temporary whitelist (`rules.yaml` single source of truth unified rewrite) | Accepted | v0.6.5 |
| [053](053-runtime-coexistence.md) | Asset list runtime coexistence + runtime filter (returning both K8s pods and Docker containers) | Accepted | v0.6.5.2 |
| [054](054-verifiable-behavior-log.md) | Verifiable behavior log: hash chain + rotation fix + disk flush path optimization | Accepted | v0.6.6 |

## Format

Each ADR follows a standard structure (a practical variant of the Nygard format):

```
Status → Context → Verification → Alternatives → Decision → Consequences → Related
```

- **Status**: Accepted / Superseded (replaced by a later decision, e.g., ADR-003 → ADR-033)
- **Consequences**: ✅ Benefits / ❌ Trade-offs / 📝 Lessons
- **Related**: Cross-links between ADRs (evolutionary relationships between decisions)

## Numbering System

- ADR-000: Bootstrap decision for this directory (a decision about decisions)
- ADR-001~033: Correspond to internal decision records #1~33
- ADR-034~037: Reserved (bilingual docs / GitHub Releases / OpenAI-compatible API / privacy & tool traces) — 036/037 were later assigned to systemd/benchmark decisions
- ADR-038+: Future new decisions

The remaining decisions (#1/#2/#4/#5/#7~#13/#15~#23/#25~#31) remain in the **internal decision record** (local document containing private information, not uploaded) and will be migrated to this directory in batches.