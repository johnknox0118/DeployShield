# Contextual Risk Intelligence Architecture (Phase 5)

## 1. Overview

DeployShield Phase 5 introduces an explainable, deterministic contextual risk prioritization engine (**DCRS v1.0** — Deterministic Contextual Risk Scoring) persisted in PostgreSQL (`Flyway V5`) under `backend/src/main/java/com/deployshield/risk/`.

**Non-Probabilistic Guarantee:** DCRS produces an ordinal/cardinal prioritization score in `[0, 100]` alongside `[lowerBoundScore, upperBoundScore]` uncertainty intervals and `evidenceCoveragePercent`. It is **not** a machine learning model and **not** a statistically calibrated probability of compromise.

## 2. Backend Module Layout (`com.deployshield.risk`)

- **Core Scoring Kernel**:
  - `ContextualRiskEngine`: Aggregates normalized applicable factors into DCRS point scores, bounds, classifications, and explanations.
  - `RiskConfidenceService`: Calculates applicable vs known vs unknown weight coverage (`evidenceCoveragePercent`).
  - `RiskUncertaintyService`: Calculates `[lowerBoundScore, upperBoundScore]` and band classification spans.
  - `RiskExplanationService`: Generates deterministic human-readable justifications citing primary drivers, missing/stale factors, and static-analysis limitations.
- **Static Extractors & Evaluators**:
  - `StaticDeploymentContextExtractor`: Safely reads stored source manifests (`Dockerfile*`, Docker Compose YAML, Kubernetes YAML via `SafeYamlParser` + `SourceStorageService`) without executing uploaded code or containers, extracting `EXPOSURE`, `PRIVILEGE`, and `CONTROL` `DeploymentEvidenceEntity` records.
  - `ContextCorrelationService`: Correlates findings with SBOM components and static deployment evidence (`DIRECT_FILE_PATH`, `SERVICE_DIRECTORY_PROXIMITY`, `SERVICE_NAME_MATCH`, `SINGLE_WORKLOAD_INFERRED`, or `PROJECT_SHARED_AMBIGUOUS` when multiple services compete).
  - `VulnerabilitySeverityEvaluator`, `ExploitationIntelligenceEvaluator`, `DeploymentExposureEvaluator`, `ContainerPrivilegeEvaluator`, `DependencyContextEvaluator`, `AssetCriticalityEvaluator`, `SecurityControlEvaluator`, `RiskFactorExtractor`.
- **Lifecycle, Governance & Aggregation**:
  - `RiskAssessmentService`: Executes evaluation runs (`evaluateScanRisk`, `reassessLatestScan`), stores immutable `RiskEvaluationRunEntity`, `FindingRiskAssessmentEntity`, `RiskFactorAssessmentEntity`, and `ProjectRiskSummaryEntity` rows, and updates cached finding/project scores.
  - `RiskAggregationService`: Computes tail-weighted `projectRiskIndex`, excludes `ACCEPTED`/`FALSE_POSITIVE`/`RESOLVED` findings, and deduplicates repeat fingerprints.
  - `AssetContextService`: Manages authorized owner-set project metadata (`asset_contexts`) with append-only `asset_context_history`.
  - `RiskProfileService`: Manages immutable baseline `default-research-v1` and organization custom profile versions.
  - `RiskAnalyticsService`: Computes portfolio-wide organization prioritization shift and evidence coverage analytics.
  - `RiskController`: Exposes organization-scoped, RBAC-protected REST endpoints under `/api/v1/...`.

## 3. Pipeline Integration Hooks

1. **Automated Scan Completion (`ScanWorker`)**: Immediately prior to marking a scan `COMPLETED`, `ScanWorker` invokes `riskAssessmentService.evaluateScanRisk(..., "INITIAL_SCAN", ...)` inside a non-fatal isolation guard so contextual scoring failures never discard scan findings or SBOM artifacts.
2. **Intelligence Sync Refresh (`IntelligenceSyncService`)**: Manual intelligence sync (`triggerManualSync`) triggers bounded `INTELLIGENCE_UPDATE` reassessments across up to 20 organization projects with completed scans, creating new immutable evaluation runs while preserving prior history.
3. **Manual Reassessment (`POST /api/v1/projects/{projectId}/risk/reassess`)**: Security analysts, developers, and administrators can re-evaluate after updating Asset Context or switching risk profiles.
