# Phase 7 — What-If Simulation Architecture

## Design Principle: Zero Baseline Mutation
`WhatIfSimulationService` executes strictly over `SimulationContextBuilder.ImmutableBaselineContext`:
- Reads baseline `Scan`, `Finding` list, `RiskEvaluationRunEntity`, `ProjectRiskSummaryEntity`, `FindingRiskAssessmentEntity`, `DeploymentEvidenceEntity`, cached `VulnerabilityMetadataEntity`/`KevCatalogEntryEntity`, `DependencyGraphDto`, and `SecurityGraphSnapshotEntity` (`nodes` + `edges`) without mutating any row.
- Conflict resolution (`RemediationConflictService.resolveForSimulation`) runs **before** simulation so mutually exclusive or duplicate actions are skipped and reported rather than double-counted.

## Persistence Schema
- `remediation_simulations`: Scenario header, `stale_baseline` flag, `baseline_risk_index`, `projected_risk_index`, `delta_risk`, `relative_reduction_percent`, uncertainty interval bounds (`[lowerReduction, upperReduction]`), baseline vs projected path counts, `graph_scope_compatible`, `conflicts_detected_json`, `assumptions_json`, `limitations_json`.
- `remediation_simulation_actions`: Exact ordered list of applied vs conflict-skipped recommendations.
- `remediation_simulation_results`: Finding-by-finding factor transformation breakdown (`changedFactors`, `unchangedFactors`, `unknownFactors`).

## Stale Baseline Flagging
Whenever a newer `COMPLETED` scan exists than the simulated `baselineScanId`, `staleBaseline = true` is explicitly surfaced across both the API DTO and React UI.
