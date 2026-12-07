# Research Dataset Design (Phase 4)

## Location & Separation

`research-dataset/` contains a standalone, reproducible academic evaluation schema and controlled dataset completely isolated from live tenant PostgreSQL scans and live NVD/EPSS/KEV/OSV caches:

- [research-dataset/README.md](../research-dataset/README.md)
- [research-dataset/schema.sql](../research-dataset/schema.sql)
- [research-dataset/synthetic_dataset.json](../research-dataset/synthetic_dataset.json)

## Separation Guarantees

- Every record carries explicit provenance `record_origin = "SYNTHETIC_CONTROLLED"` (enforced by SQL `CHECK` constraint in `schema.sql`).
- Live production Flyway migrations (`V1`–`V4`) never import or seed synthetic research records into `vulnerability_metadata` or `kev_catalog_entries`.
- Scenarios cover Maven vulnerable dependency detection (`test-projects/maven-supplychain`), cross-ecosystem collision avoidance (`test-projects/cross-ecosystem-collision`), cyclic/incomplete dependency graphs (`test-projects/incomplete-sbom-and-cycles`), and revision upgrade comparison (`test-projects/comparison-rev1` vs `comparison-rev2`).
- Phase 5 extends `research-dataset/` with [research-dataset/phase5_risk_vectors.json](../research-dataset/phase5_risk_vectors.json) (`12` isolated `SYNTHETIC_CONTROLLED` scenarios `SCN-01`..`SCN-12`) evaluated reproducibly by `ResearchEvaluationHarnessTest`, producing [research-dataset/results/phase5_evaluation_results.json](../research-dataset/results/phase5_evaluation_results.json). Live Flyway `V1`–`V5` migrations never ingest these vectors.
- Phase 6 extends `research-dataset/` with [research-dataset/phase6_graph_vectors.json](../research-dataset/phase6_graph_vectors.json) (`6` isolated `SYNTHETIC_CONTROLLED` topology/path reference scenarios `GSCN-01`..`GSCN-06`), reproducibly evaluated by `GraphResearchEvaluationTest` and `GraphPerformanceBenchmarkTest` into [research-dataset/results/phase6_evaluation_results.json](../research-dataset/results/phase6_evaluation_results.json) and [research-dataset/results/phase6_performance_results.json](../research-dataset/results/phase6_performance_results.json). Live Flyway `V1`–`V6` migrations never ingest synthetic evaluation datasets.
- Phase 7 adds [research-dataset/phase7_remediation_vectors.json](../research-dataset/phase7_remediation_vectors.json) (`10` `SYNTHETIC_CONTROLLED` remediation scenarios `RSCN-01`..`RSCN-10`, `15` actions), reproducibly evaluated across 5 baselines by `RemediationResearchEvaluationTest` and across 4 scale tiers by `RemediationPerformanceBenchmarkTest` into [research-dataset/results/phase7_evaluation_results.json](../research-dataset/results/phase7_evaluation_results.json) and [research-dataset/results/phase7_performance_results.json](../research-dataset/results/phase7_performance_results.json). Flyway `V7` never ingests synthetic evaluation data.
- Phase 8 adds [research-dataset/phase8_policy_vectors.json](../research-dataset/phase8_policy_vectors.json) (`18` `SYNTHETIC_CONTROLLED` scenarios: `12` `PRIMARY` + `6` `HELD_OUT`, `liveIntelligenceMixed: false`), reproducibly evaluated across 6 gate baselines by `PolicyResearchEvaluationTest` and across `(10..1000)` findings × `(5..100)` rules by `PolicyPerformanceBenchmarkTest` into [research-dataset/results/phase8_evaluation_results.json](../research-dataset/results/phase8_evaluation_results.json) and [research-dataset/results/phase8_performance_results.json](../research-dataset/results/phase8_performance_results.json). Flyway `V8` never ingests synthetic evaluation data.
