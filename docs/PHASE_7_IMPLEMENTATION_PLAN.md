# Phase 7 Implementation Plan: Intelligent Remediation, What-If Risk Simulation & Security Improvement Planning

## 1. Existing Foundations & Phase 7 Boundaries

- **Existing Placeholders**:
  - Backend: `V1__initial_schema.sql` created `remediation_actions` (`RemediationActionEntity`, `RemediationActionRepository`, `RemediationEffort`, `RemediationState` in `com.deployshield.remediation`), with no service or REST controller yet.
  - Frontend: `src/features/remediation/RemediationPage.tsx` uses local hardcoded `EFFORT` weights and additive arithmetic `delta = sel.reduce(...)`, with a non-functional `"Add to plan"` button; `FindingDetail` (`FindingsPage.tsx`) also toggles local state for `"Add to Remediation Plan"`. `DeployShieldApi.remediation` only defines `list(projectId)` hitting `GET /projects/{id}/remediations`.
- **Integration Points**:
  - **Findings & Secret Redaction**: Normalized `Finding` entities + `SecretRedactor` (never exposing raw secret values).
  - **Phase 4 Intelligence & SBOM**: `ComponentVulnerabilityEntity`, `SbomComponent`, `SbomDependencyEdgeEntity`, `DependencyGraphService`, `VulnerabilityMetadataEntity`, and `KevCatalogEntryEntity`.
  - **Phase 5 Contextual Risk (`DCRS v1.0`)**: Reuses `ContextualRiskEngine`, `RiskFactorExtractor`, `RiskAggregationService`, `RiskUncertaintyService`, `DeploymentEvidenceEntity`, and immutable `RiskEvaluationRunEntity`.
  - **Phase 6 Security Graph**: Reuses `SecurityGraphSnapshotEntity`, `SecurityGraphNodeEntity`, `SecurityGraphEdgeEntity`, `PotentialPathAnalysisService`, and `PathPriorityService` inside an isolated read-only in-memory clone for projected graph impact.
- **Strict Epistemic Separation**:
  1. **Actual Recommendations**: Evidence-backed corrective suggestions tied to real scan findings (`remediation_recommendations`, `remediation_actions`).
  2. **Hypothetical Simulation Results**: Read-only projected what-if states (`remediation_simulations`, `remediation_simulation_results`) — never mutating findings, risk runs, graph snapshots, or project files.
  3. **Verified Remediation Outcomes**: Actual rescan comparison results (`remediation_verification_runs`) requiring real subsequent scan completion and strict scope/coverage compatibility guards.
  4. **Explicit Exclusion**: Deployment gate blocking (`/policy-gates/evaluate`) and CI/CD enforcement remain deferred beyond Phase 7.

## 2. Backend Remediation Subsystem (`com.deployshield.remediation`)

- **Versioned Knowledge Base & Rule Providers**:
  - `RemediationRuleRegistry` & `RemediationKnowledgeBaseService` seeding versioned `remediation_rules` + `remediation_rule_versions` (`rk-v1.0`) covering vulnerabilities, Dockerfiles, Docker Compose, Kubernetes, secrets, and dependencies, with official documentation references (Trivy docs, Docker docs, Kubernetes security docs, NVD/OSV references) and explicit limitations/prerequisites.
  - Category providers: `VulnerabilityRemediationProvider`, `DockerfileRemediationProvider`, `ComposeRemediationProvider`, `KubernetesRemediationProvider`, `SecretRemediationProvider`, `ConfigurationRemediationProvider`, and `DependencyRemediationProvider`.
  - `RemediationApplicabilityService`, `RemediationEvidenceService`, `RemediationActionFactory`, and `RemediationRecommendationService`: Persist recommendations, structured `remediation_actions` (legacy-compatible view via `GET /projects/{projectId}/remediations` + rich endpoints), textual configuration diffs (read-only redacted previews cleanly checked for null/missing templates), and action dependencies/conflicts (`RemediationConflictService`, `RemediationDependencyService`).
- **Isolated What-If Simulator**:
  - `SimulationContextBuilder`, `SimulatedRiskAssessmentService`, `SimulatedGraphImpactService`, and `WhatIfSimulationService`: Clones immutable baseline findings, factor inputs, `DeploymentEvidenceEntity`, and graph nodes/edges in memory; applies strictly supported action transformations (never arbitrary client-supplied scores, never resetting EPSS/KEV metadata, never artificially inflating `evidenceCoveragePercent`); runs `ContextualRiskEngine` + `RiskAggregationService` + `PotentialPathAnalysisService` from scratch on the combined state to prevent double-counting. Preserves `[LowerReduction, UpperReduction]` conservative bounds and allows negative reductions when risk increases.
- **Prioritization, Optimization, Planning & Verification**:
  - `RemediationPriorityService` (`rp-v1.0`, non-double-counting marginal reduction anchored on DCRS delta, coverage, KEV visibility, and unique finding impact, with `INSUFFICIENT_CONTEXT` / `MANUAL_REVIEW_REQUIRED` visible separately).
  - `RemediationOptimizationService`: Conflict- and prerequisite-aware bounded greedy submodular planner (`MAX_CANDIDATE_ACTIONS = 60`, `MAX_SIMULATIONS = 120`, `MAX_TIME_MS = 2000`, partial-result cutoff flag) supporting target action budget, effort budget, and multi-finding deduplication.
  - `RemediationPlanService`: Persistent plans (`PROPOSED` -> `PLANNED` -> `IN_PROGRESS` -> `READY_FOR_VERIFICATION` -> `VERIFIED` / `VERIFICATION_FAILED` / `DEFERRED` / `REJECTED`) with assignee validation within the organization and immutable `remediation_status_history` + audit logging.
  - `RemediationVerificationService`: Compares baseline scan vs updated completed scan across finding fingerprints, package versions, static deployment evidence, and scan scope guards (`VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE`, `STILL_PRESENT`, `PARTIALLY_ADDRESSED`, `INCONCLUSIVE`, `MANUAL_VERIFICATION_REQUIRED` for secrets).
  - `RemediationAnalyticsService` & `RemediationController`: Live PostgreSQL metrics keeping projected and verified reductions strictly separated.

## 3. Flyway Schema (`V7__phase7_remediation_engine.sql`) & APIs

- Preserves `V1`–`V6` untouched (`remediation_actions` table from V1 is extended cleanly / retained for compatibility alongside new Phase 7 normalized tables: `remediation_rules`, `remediation_rule_versions`, `remediation_recommendations`, `remediation_recommendation_evidence`, `remediation_action_items`, `remediation_action_dependencies`, `remediation_simulations`, `remediation_simulation_actions`, `remediation_simulation_results`, `remediation_plans`, `remediation_plan_items`, `remediation_verification_runs`, `remediation_status_history`).
- Endpoints under `/api/v1`:
  - `GET /projects/{projectId}/remediations` (legacy-compatible + action list), `GET /projects/{projectId}/remediations/recommendations`, `POST /projects/{projectId}/remediations/generate`, `GET /findings/{findingId}/remediations`, `GET /remediations/{recommendationId}`
  - `POST /projects/{projectId}/remediation-simulations`, `GET /projects/{projectId}/remediation-simulations`, `GET /remediation-simulations/{simulationId}`
  - `POST /projects/{projectId}/remediation-optimization`
  - `POST /projects/{projectId}/remediation-plans`, `GET /projects/{projectId}/remediation-plans`, `GET /remediation-plans/{planId}`, `POST /remediation-plans/{planId}/items`, `PATCH /remediation-plans/{planId}/items/{itemId}`, `POST /remediation-plans/{planId}/verify`
  - `GET /projects/{projectId}/remediations/analytics`, `GET /remediations/analytics`

## 4. Security, Research & Validation

- Organization ownership enforced on every entity (`organization_id` checked across cross-refs, assignee lookup, simulations, plans, and verifications); server-side authoritative simulation only; zero raw secrets in rules, diffs, or logs; CSRF on all mutations.
- Controlled fixtures (`test-projects/remed-*`), research dataset (`research-dataset/phase7_remediation_vectors.json`), `RemediationResearchEvaluationTest` comparing `RAW_SEVERITY_FIRST`, `CVSS_FIRST`, `KEV_PRIORITY_FIRST`, `CONTEXTUAL_RISK_FIRST`, and `PROPOSED_CONTEXTUAL_REMEDIATION_PRIORITY`, `RemediationUnitTest`, `RemediationPerformanceBenchmarkTest`, `Phase7PostgresIntegrationTest`, Vitest (`phase7.test.tsx`), and live Playwright E2E (`e2e-backend/phase7-backend.spec.ts`).
