# ADR-014: Graded Automated Response — Automatic for Reversible Actions, Manual for Irreversible Ones

## Status
Accepted (v0.2.5)

## Context
AI-suggested `kill_container` interrupts business services; an attacker restarting with the same image will trigger the attack again (attack loop); automatically executing destructive actions carries a false-positive risk.

## Verification
Two sharp questions triggered the design refactor:
1. "If AI analysis recommends killing the container, wouldn't the business service be disrupted?"
2. "If an attacker restarts the container with the same code, wouldn't the attack behavior still trigger?"

Investigation revealed that **the AI recommendation was not actually taking effect**—`ai_result.suggested_action` was only printed, while `handle_alert` looked up `responses.yaml` by severity, making the AI purely decorative.

## Alternatives
- **Option A**: Fully automated response (including kill) — false-positive risk, irreversible service disruption
- **Option B**: Fully manual review — time gap during which the attacker can continue operating
- **Option C**: Graded automation (final choice) — tiered by action reversibility

## Decision
Adopted graded automation:
- **Reversible actions executed automatically** (millisecond-level): network blocking (DROP malicious IP, unblockable), container pause (resumable), network isolation — low cost of false positives
- **Irreversible actions require manual verdict** (minute-level, panel queue): `kill_container`, image blocklist — even at 95% AI confidence, these enter the queue
- The time gap is bridged by "automatically executing reversible actions": the attacker cannot move during the verdict window, while false positives can be reverted at any time
- Shift in AI's role: it does not decide "to kill or not to kill," but rather provides "high-confidence remediation advice + automatic execution of the reversible portion"

## Consequences
- ✅ Balance between containment and availability: from a CIA triad perspective, once an attacker controls a container, keeping it running = keeping their foothold
- ✅ Attack loop broken: repeated attacks from the same image escalate progressively (pause → kill → image blocklist)
- ❌ Queue latency: irreversible actions wait for humans; in extreme scenarios (an attacker moving laterally), response is measured in minutes
- 📝 Boundary of human-machine collaboration: machines are fast but cannot bear accountability; humans are slow but can—divide responsibility by reversibility

## Related
- [ADR-024](024-xdp-ingress-limit.md): Network blocking implementation as one of the reversible actions
- ADR-015 (Network traffic blocking, reserved): Detection-side dependencies of blocking actions
- ADR-016 (Event state machine, reserved): Data model for the pending-verdict state