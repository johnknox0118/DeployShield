# Phase 7 — Remediation Architecture

**DeployShield** (`deployshield-backend`, Java 21 / Spring Boot 3.5.16 / PostgreSQL 16.16 / Flyway `V1–V7` / JGraphT 1.5.3 / Cytoscape 3.30.2 / Trivy `0.77.0`)

## Architectural Boundaries
Phase 7 extends the Phase 1–6 pipeline with strictly read-only corrective guidance, isolated hypothetical simulation, bounded remediation planning, and rescan-based verification **without** altering uploaded source repositories or executing CI/CD deployment blocking gates.

```
ScanWorker (99%, prior to finalizeCompleted)
   └── RemediationRecommendationService.generateForScan()
          ├── RemediationKnowledgeBaseService (rk-v1.0, 13 baseline rules)
          ├── VulnerabilityRemediationProvider + DependencyRemediationProvider (CycloneDX DAG)
          ├── ConfigurationRemediationProvider + SafeConfigDiffGenerator
          ├── SecretRemediationProvider (strict SecretRedactor masking)
          ├── RemediationConflictService (CONFLICTS_WITH, DUPLICATES, OVERLAPS_WITH, REQUIRES)
          ├── WhatIfSimulationService.previewInMemory() -> Projected delta anchor
          └── RemediationPriorityService (rp-v1.0) -> Ranked recommendations + evidence + actions

WhatIfSimulationService (isolated read-only transaction / persistence)
   ├── SimulationContextBuilder (immutable baseline Scan, Findings, DCRS v1.0, Graph Snapshot)
   ├── SimulatedRiskAssessmentService (sim-dcrs-v1.0)
   └── SimulatedGraphImpactService (in-memory Graph clone + PotentialPathAnalysisService)

RemediationOptimizationService (bounded-greedy-marginal-v1.0)
   └── Caps: MAX_CANDIDATE_ACTIONS=60, MAX_SIMULATIONS=120, MAX_TIME_MS=2000

RemediationPlanService & RemediationVerificationService
   ├── Blocks manual transition to VERIFIED without rescan
   └── Compares subsequent COMPLETED Scan findings, File Inventory, Scanner Scope, SBOM
```

## Immutable Evidence Separation
1. **Actual Findings, DCRS & Graphs (`findings`, `risk_evaluation_runs`, `security_graph_snapshots`)**: Never modified by recommendations, simulations, or optimization runs.
2. **Hypothetical Projections (`remediation_simulations`, `remediation_simulation_actions`, `remediation_simulation_results`)**: Tagged strictly as what-if estimates; `evidenceCoveragePercent` is never inflated.
3. **Rescan Outcomes (`remediation_verification_runs`, `remediation_status_history`)**: Recorded strictly from subsequent `COMPLETED` scans with file-presence and scanner-scope integrity checks.
