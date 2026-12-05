# ADR-047: Attack Chain Analysis — Behavioral Time-Window Stage Aggregation + Flowchart

## Status
Accepted (v0.5.8)

## Context
The system could already detect alerts (`events.log`) and record full behaviors (`behaviors.log`), but there was no answer to "once an attack is detected, can we reconstruct the attack process?" The user requested a dedicated page displaying the attack chain as a **box-and-arrow flowchart** (kill chain perspective), reachable from alerts.

## Solution

### Backend: `GET /api/attack-chain` (Stage Aggregation Heuristic)
- Input: `container` (required) + `ts` (optional). When `ts` is omitted, uses the container's **most recent alert** as anchor—**container lifecycle view**: multiple alerts on the same container are merged into a single chain (confirmed by user)
- Time window: `[latest_alert - window(600s), latest_alert]` — traces backward to precursor attack steps
- **Stage heuristic** (event type → stage mapping, by priority): Exfiltration (`openat` shadow/kcore) → C2 Outbound (`connect`) → Execution (`execve` sh/tools) → Privilege Escalation / Escape (`mount`/`capset`/`ptrace`) → Reconnaissance (`openat` `/etc` `/proc`)
- **System `comm` noise filtering**: excludes `runc`/`containerd`/`k3s-server`/`pause`, etc. (container startup noise previously polluted stages)
- Consecutive events in the same stage are merged into one step; events with the same `comm+target` are deduplicated with count (`×N`)
- **Cross-rotation file reading**: behavior logs rotate daily (`behaviors.log.YYYY-MM-DD`), and attack chain queries may span midnight—added `load_behavior_rotated` to read current + last 7 rotated files

### Frontend: `AttackChainPage` (Box-and-Arrow Flowchart)
- ECharts `graph`: `symbol: 'rect'` elongated rectangles + arrow edges; stage color-coding (muted dark palette); multi-line labels (stage / relative seconds / key command)
- Click box → `ElMessageBox` event details; hover tooltip preview
- Completeness note ("Showing behaviors from the last 10 minutes only"); boxes automatically narrow when stages > 5
- "View Full Attack Chain" button in alert detail modal → auto-closes modal → `#/chain?container=...`
- Target profile banner at top (reuses `review/profile`)

## Pitfalls
- **ECharts `graph` labels do not scale with `roam`**: `label.scale` proved ineffective in testing (white text pixel maxrow stayed 553→553)—attack chain reverted to `roam: 'move'` (pan only, no zoom); asset topology kept zoom (short node names, minimal visual disconnect)
- **Rotated file reading**: `_read_jsonl` must accept `str` paths (`glob` returns `str`); `attack-chain` must read the full file (tail window truncation could miss the attack timestamp)
- **Timestamps**: `behaviors` timestamps are local (guard `TZ=Asia/Shanghai`), while K8s API `creation_timestamp` is UTC (needs `+00:00` marker converted to local)

## Consequences
- ✅ Full attack chain reconstruction: alert → stage flowchart (Recon → Esc/PrivEsc → Exec → C2 → Exfil)
- ✅ Multiple alerts on the same container merged into one chain + alert markers
- ✅ Event deduplication / completeness note / adaptive overflow prevention
- ❌ Scroll-wheel zoom disabled (labels don't follow, pan-only)
- 📝 Stage heuristic is a simple rule-based version; can be upgraded to rule-driven / LLM-enhanced later

## Related
- ADR-046 (Multi-profile AI + asset topology), Decision #43 (network adapter blueprint)
- Defense narrative: complete closed loop of "Detection → Attack Chain Reconstruction → Response"