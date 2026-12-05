# Phase 7 — Bounded Remediation Optimization (`bounded-greedy-marginal-v1.0`)

`RemediationOptimizationService` recommends compact remediation bundles under explicit action and effort budgets without making unsustainable NP-hard global-optimality claims.

## Guardrails & Hard Execution Caps
- `MAX_CANDIDATE_ACTIONS = 60`
- `MAX_SIMULATIONS = 120`
- `MAX_TIME_MS = 2000L`

If a project's candidate pool exceeds `MAX_CANDIDATE_ACTIONS` or execution reaches `MAX_SIMULATIONS` / `MAX_TIME_MS`, optimization stops cleanly with `truncated = true` and returns the best conflict-free prefix found so far.

## Marginal Step Selection Loop
1. Filter out `simulationSupported = false` items (and `HIGH`-effort actions when `quickWinsOnly = true`), recording skipped reasons in `skippedConflictsOrManual`.
2. At each greedy iteration up to `maxActions` (capped `[1, 20]`):
   - Skip any candidate failing `maxEffortPoints` (`LOW=1`, `MEDIUM=2`, `HIGH=4`) or violating `CONFLICTS_WITH` / `DUPLICATES` via `RemediationConflictService`.
   - Evaluate candidate inclusion via isolated in-memory DCRS + graph simulation (`WhatIfSimulationService.previewInMemory`) counting toward `simulationsExecuted <= MAX_SIMULATIONS`.
   - Select the candidate yielding maximal non-negative marginal reduction per unit effort (`marginalDeltaRisk`), breaking when no remaining feasible action strictly reduces projected risk.
3. Persist no fake scan/risk data; users may optionally save the combined simulation or directly create a `RemediationPlanEntity`.
