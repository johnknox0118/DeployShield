# Phase 7 — Remediation Priority Specification (`rp-v1.0`)

`RemediationPriorityService` assigns each candidate recommendation a transparent, reproducible priority score in `[0.00, 100.00]` and deterministic total ordering (`priority_rank`).

## Mathematical Formulation

Let:
- $B_{\text{DCRS}} \in [0, 100]$ be `baselineDcrsScore` (defaults to `20.0` if missing).
- $\Delta_{\text{sim}} = \max(0, \text{projectedDeltaRisk})$ be the simulated DCRS improvement (`0.0` when `simulationSupported = false`).
- $P_{\text{effort}} \in \{0.0, 4.0, 8.0\}$ be the implementation effort penalty (`LOW=0`, `MEDIUM=4`, `HIGH=8`).
- $U$ be the count of unique baseline findings affected (`multiFindingBonus = min(12.0, max(0, U - 1) * 4.0)`).
- $I_{\text{KEV}} \in \{0, 1\}$ indicate CISA KEV active exploitation evidence.

### Track A — Simulation-Backed Actionable Recommendations
$$
S_{\text{actionable}} = \text{clamp}_{[0, 100]}\!\left(0.55 B_{\text{DCRS}} + 1.15 \Delta_{\text{sim}} + \min(12, 4(U - 1)) + 8 I_{\text{KEV}} - P_{\text{effort}}\right)
$$

### Track B — Manual Review / Unpatched / Insufficient Context Queue
$$
S_{\text{manual}} = \text{clamp}_{[0, 100]}\!\left(0.65 B_{\text{DCRS}} + 18 I_{\text{KEV}} - 0.5 P_{\text{effort}}\right)
$$

Track B intentionally separates non-simulatable / unpatched items and secret revocations from Track A so automatically verifiable risk reductions remain first without erasing critical KEV/secret items from analyst triage queues. Tie-breaking is deterministic: `(priorityScore DESC, kevListed DESC, effort ASC, ruleCode ASC)`.
