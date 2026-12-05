# Phase 7 — Simulated Security Graph Impact

`SimulatedGraphImpactService` evaluates how corrective actions reshape Phase 6 potential attack/exposure paths strictly in memory.

## Execution Pipeline
1. Evaluates baseline paths using Phase 6 `PotentialPathAnalysisService.analyze(...)` on the immutable baseline `SecurityGraphNodeEntity` and `SecurityGraphEdgeEntity` set.
2. Clones graph nodes/edges into memory, updating node contextual risk scores from `SimulatedRiskAssessmentService.projectedScoreByFinding()`.
3. Neutralizes traversability (`traversable = false`) on cloned edges corresponding to hypothetically resolved findings, disabled privilege contexts (`DISABLE_PRIVILEGED_MODE`, `CONFIGURE_NON_ROOT_USER`), restricted mounts (`RESTRICT_HOST_MOUNT`), or removed exposure (`REMOVE_UNNECESSARY_EXPOSURE`).
4. Re-runs `PotentialPathAnalysisService.analyze(...)` under identical traversal bounds (`MAX_DEPTH=7`, `MAX_PATHS=50`, `MAX_TIME_MS=1500`) to compare `baselinePathCount` vs `projectedPathCount` and `baselineMaxPriority` vs `projectedMaxPriority`.

## Scope Compatibility Guard
If `ctx.graphSnapshot() == null`, `ctx.graphNodes().isEmpty()`, `isTruncatedTraversal() == true`, or `completenessStatus == FAILED`, `graphScopeCompatible` is set cleanly to `false` so missing graph evidence cannot be misrepresented as path elimination.
