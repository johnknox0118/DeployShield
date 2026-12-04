# DeployShield — Phase 5 Implementation Plan: Context-Aware Risk Intelligence and Explainable Security Prioritization

## 1. Current Implementation Audit

- **Frontend (`src/features/risk/RiskPage.tsx`)**: Renders static illustrative `RiskFactors` from `src/mocks/data.ts` in demo mode only; unimplemented in backend mode (`GET /api/v1/projects/{id}/risk` returns unhandled error). `/app/risk` exists in `src/app/router.tsx`; `/app/findings` `Context` tab states contextual scoring arrives in Phase 5; `DashboardPage` shows raw scan counts, KEV/EPSS coverage, and trends without contextual DCRS scores.
- **Backend**: Legacy V1 schema includes an unused placeholder `risk_assessments` table; `projects.risk_score` defaults to `0`; `findings.context_score` is `NULL` on real scans. Phase 3–4 persisted `findings` (normalized + CVSS + CWE + `comparison_key`), `vulnerability_metadata` (NVD CVSS, FIRST EPSS, OSV), `kev_catalog_entries`, `source_files` + stored source trees (`sources/{orgId}/{projectId}/{sourceId}/`), `sbom_components`, `sbom_dependency_edges`, and `component_vulnerabilities`.

## 2. Proposed Risk Engine Architecture (`com.deployshield.risk`)

Modular separation of concerns with deterministic pure-Java scoring core (`algorithmVersion = "dcrs-v1.0"`):

1. **Evidence Extractors (read-only over stored sources & DB)**
   - `RiskFactorExtractor`: orchestrates evidence extraction per `(organizationId, projectId, scanId)`.
   - `DeploymentExposureEvaluator`: static analysis of Docker Compose port bindings / `network_mode`, Kubernetes `Service.spec.type` / `Ingress` / `NetworkPolicy`, and Dockerfile `EXPOSE` (with strict semantic distinction — Dockerfile `EXPOSE` alone is never confirmed public exposure).
   - `ContainerPrivilegeEvaluator`: static analysis of privileged flags, non-root `USER`/`runAsNonRoot`/`runAsUser: 0`, `cap_add`/`capabilities`, `hostPID`/`hostIPC`/`hostNetwork`, Docker socket mounts, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`, and seccomp profiles, distinguishing `CONFIRMED`, `INFERRED_DEFAULT`, and `UNKNOWN`.
   - `DependencyContextEvaluator`: reads persisted Phase 4 `sbom_components`, `sbom_dependency_edges`, `component_vulnerabilities`, JGraphT hop depths, shared dependency status, and graph completeness (`incompleteGraph` / `unknown` type preserved cleanly).
   - `SecurityControlEvaluator`: evaluates mitigating static controls relevant to the finding (non-root execution, dropped capabilities, restricted privilege escalation, read-only root FS, seccomp, network isolation, resource limits), normalized inversely so higher score consistently denotes weaker control posture (`0.0 = strong relevant controls`, `1.0 = controls missing/weak`).
   - `VulnerabilitySeverityEvaluator`: uses genuine CVSS v3/v4/v2 base score (`score / 10.0`) when present; ordinal mapping (`CRITICAL=1.00, HIGH=0.80, MEDIUM=0.50, LOW=0.20, INFO=0.05`) explicitly labeled `MAPPED_ORDINAL` when CVSS is absent; `UNKNOWN` stays unknown.
   - `ExploitationIntelligenceEvaluator`: separates `EPSS` probability (`0..1`) and `CISA KEV` status (`LISTED -> 1.0`, valid synced `NOT_LISTED -> 0.0`, `UNAVAILABLE`/`STALE -> UNKNOWN/STALE`) and treats non-CVE findings (`MISCONFIGURATION`, `SECRET`) as `NOT_APPLICABLE`.
   - `AssetCriticalityEvaluator`: reads authorized `asset_contexts` (`environment`, `businessCriticality`, `dataSensitivity`, `serviceImportance`); unconfigured context remains strictly `UNKNOWN` (never inferred from project names).
   - `ContextCorrelationService`: builds explicit evidence-backed links between finding -> SBOM component / file -> container service declaration -> exposure & privilege posture, representing ambiguity explicitly without inventing Phase 6 attack-graph edges.
2. **Scoring, Confidence, Uncertainty & Explainability Core (Pure Deterministic Java)**
   - `ContextualRiskEngine` + `RiskConfidenceService` + `RiskUncertaintyService` + `RiskExplanationService`.
3. **Aggregation, Profile Versioning, Lifecycle & APIs**
   - `RiskProfileService`, `RiskAssessmentService`, `RiskAggregationService`, `RiskAnalyticsService`, `RiskController`, plus non-blocking integration in `ScanWorker` and `IntelligenceSyncService` / `AssetContextController`.

## 3. Mathematical Scoring Methodology (`dcrs-v1.0`)

### Formula (DeployShield Contextual Risk Score — DCRS)

Let $F$ be the set of 8 defined risk factors with configured nonnegative weights $w_i$ in an active profile:
- Vulnerability Severity ($w = 0.25$)
- EPSS Exploitation Probability ($w = 0.15$)
- Known Exploitation Evidence / KEV ($w = 0.15$)
- Deployment Exposure ($w = 0.15$)
- Container Privilege Level ($w = 0.10$)
- Dependency Context ($w = 0.05$)
- Asset Criticality ($w = 0.10$)
- Security Control Weakness ($w = 0.05$)

For any finding category (`VULNERABILITY`, `MISCONFIGURATION`, `SECRET`, etc.), let:
- $\mathcal{A} \subseteq F$ be the **applicable** factors for that category profile.
- $A = \sum_{i \in \mathcal{A}} w_i$ be total applicable weight ($A > 0$).
- $\mathcal{K} \subseteq \mathcal{A}$ be applicable factors whose evidence state is `KNOWN` (or conservative usable value for `STALE`/`CONFLICTING` per policy), and $\mathcal{U} = \mathcal{A} \setminus \mathcal{K}$ be applicable `UNKNOWN` factors.
- $K = \sum_{i \in \mathcal{K}} w_i \cdot x_i$, where each normalized factor $x_i \in [0.0, 1.0]$.

Then:
- **Known Contribution Lower Bound:** $L = 100 \cdot \frac{K}{A}$
- **Uncertainty Upper Bound:** $U = 100 \cdot \frac{K + \sum_{i \in \mathcal{U}} w_i}{A}$
- **Provisional Point Estimate (DCRS):** Evaluated deterministically over known applicable weight $W_k = \sum_{i \in \mathcal{K}} w_i$:
  - If $W_k / A < \tau_{\text{min}}$ (`0.30` minimum coverage threshold), state is `INSUFFICIENT_CONTEXT` (`dcrs = round(100 * K / W_k)` if $W_k > 0$ else `null`, explicitly marked insufficient-context rather than falsely low).
  - Otherwise, provisional DCRS renormalizes over known applicable weight: $\text{DCRS} = \text{round\_half\_up}\left(100 \cdot \frac{K}{W_k}\right) \in [0, 100]$.
- **Evidence Coverage (%):** $\text{Coverage} = \text{round}\left(100 \cdot \frac{W_k}{A}\right) \in [0, 100]$.

*Note on correlation & double counting*: CVSS v3/v4 temporal/environmental absence avoids overlap, while KEV and EPSS correlate on exploited CVEs (`0.15 + 0.15 = 0.30` combined exploitation signal). Configuration privilege vs security-control weakness factors target distinct properties (affirmative privilege grants vs defense-in-depth hardening controls) to minimize double-counting. Default weights represent a research baseline, **not** trained ML parameters or calibrated compromise probabilities.

### Risk Priority Thresholds

- `80 – 100`: `CRITICAL`
- `60 – < 80`: `HIGH`
- `40 – < 60`: `MEDIUM`
- `20 – < 40`: `LOW`
- `0 – < 20`: `MINIMAL`
- Uncertainty intervals `[L, U]` spanning multiple bands report the span explicitly (`uncertaintyBandSpan`).

## 4. Category-Specific Applicability Profiles

- **`VULNERABILITY` (CVE / Package)**: All 8 factors potentially applicable; `EPSS` and `KEV` are applicable (missing feeds stay `UNKNOWN`, never 0).
- **`MISCONFIGURATION` / `POLICY`**: `EPSS` and `KEV` are `NOT_APPLICABLE`; `Vulnerability Severity` (ordinal), `Deployment Exposure`, `Container Privilege`, `Asset Criticality`, and `Security Control Weakness` apply (weights renormalized over $A = 0.65$).
- **`SECRET`**: `EPSS`, `KEV`, `Dependency Context` (unless secret inside dependency), and container `Privilege`/`Controls` apply selectively (`Vulnerability Severity` ordinal, `Deployment Exposure`, `Asset Criticality`, `Security Control Weakness`).

## 5. Missing-Data, Stale & Conflicting Policies

Explicit factor states: `KNOWN`, `UNKNOWN`, `NOT_APPLICABLE`, `STALE`, `CONFLICTING`.
- **UNKNOWN**: Excluded from point-estimate numerator; widens `[L, U]` interval and lowers `evidenceCoverage`.
- **STALE**: Retains cached numeric value for provisional continuity (where safe) OR degrades KEV staleness into widened upper bound + explicit `staleFactors[]` flag.
- **CONFLICTING**: Conservative high-water mark selected across conflicting sources (e.g. NVD vs Trivy CVSS or mixed replicas), recorded with conflict explanation and provenance list.

## 6. Risk Aggregation Methodology (`RiskAggregationService`)

Project-level aggregation intentionally avoids masking critical issues inside flat arithmetic averages:
- Primary summary metrics: `highestFindingScore` (`max DCRS`), severity/priority bucket counts (`criticalCount`, `highCount`, `mediumCount`, `lowCount`, `minimalCount`), `insufficientContextCount`, `kevListedCount`, `averageEvidenceCoverage`, and top-10 prioritized findings.
- Documented composite `projectRiskIndex`: weighted root-mean-square / tail-emphasis of distinct active findings (excluding duplicate fingerprints) combining max active risk (`60%`) + top-3 severe finding mean (`40%`), normalized `0..100`, with explicit exclusion transparency (`acceptedCount`, `falsePositiveCount` tracked separately without silently hiding them).

## 7. Database Schema (`V5__phase5_contextual_risk_engine.sql`)

Preserves `V1`–`V4` untouched and introduces:
1. `risk_scoring_profiles` & `risk_profile_versions` (seeded with immutable research baseline `default-research-v1` v1.0).
2. `asset_contexts` & `asset_context_history` (organization-owned, authorized updates with audit fields).
3. `deployment_evidence` (static parsed exposure/privilege/control evidence per source/scan with file path & line range).
4. `finding_context_correlations` (evidence links between finding, SBOM component, and service/file context).
5. `risk_evaluation_runs` (scan/reassessment run metadata, profile version, intel timestamp, duration ms).
6. `finding_risk_assessments` (immutable historical per-run assessments preserving score, classification, coverage, `[lowerBound, upperBound]`, explanation, factor contributions JSON, missing/stale/conflicting lists, status).
7. `risk_factor_assessments` (normalized per-factor values, states, weights, contributions, evidence refs, rationales).
8. `project_risk_summaries` (aggregated per-run project posture snapshots).

## 8. API Contracts

All endpoints under `/api/v1`, cookie-authenticated, CSRF-protected on mutations, strictly scoped via `organization_id` / `@projectAccess`:
- `GET /projects/{projectId}/risk` — Current/latest contextual risk factor items (extends legacy frontend `RiskFactors[]` contract with DCRS Phase 5 fields + returns `RiskAssessmentItemDto[]`).
- `GET /projects/{projectId}/risk/summary` — Project contextual risk summary, priority distribution, insufficient-context metrics, trend snapshots.
- `GET /projects/{projectId}/risk/prioritized` — Filterable & deterministically sortable prioritized findings (`?search&priority&category&kevOnly&minCoverage&insufficientOnly&scanId&page&size&sortBy`).
- `GET /projects/{projectId}/risk/history` — Historical `risk_evaluation_runs` & snapshot deltas.
- `POST /projects/{projectId}/risk/reassess` — Authorized reassessment trigger (`SECURITY_ANALYST`, `ADMINISTRATOR`, `REVIEWER`).
- `GET /scans/{scanId}/risk` — Scan-specific risk summary and finding assessments.
- `GET /findings/{findingId}/risk` — Latest + historical `FindingRiskAssessmentDto` with 8-factor breakdown, uncertainty interval, evidence links, and deterministic human-readable explanation.
- `GET /projects/{projectId}/asset-context` & `PUT /projects/{projectId}/asset-context` & `GET /projects/{projectId}/asset-context/history` — Authorized configuration (`SECURITY_ANALYST`, `ADMINISTRATOR`, `DEVELOPER` read; `SECURITY_ANALYST`/`ADMINISTRATOR` update).
- `GET /risk/profiles`, `GET /admin/risk-profiles`, `POST /admin/risk-profiles`, `POST /admin/risk-profiles/{id}/activate` — Versioned risk profile management (`ADMINISTRATOR` only for creation/activation; `default-research-v1` protected from silent mutation).
- `GET /risk/analytics` — Cross-project contextual risk intelligence metrics & severity-vs-contextual shift statistics.

## 9. Security Boundaries

- Static file parsing only (using `SourceStorageService` path containment + `SafeYamlParser` / line-bounded Dockerfile/Compose parsers; zero code execution or `docker` CLI).
- No external network probing for exposure; no LLM calls.
- Internal storage paths never exposed in API DTOs or explanations (only sanitized relative repo/archive file paths & line numbers).
- Research dataset scenarios remain completely isolated (`record_origin = SYNTHETIC_CONTROLLED`) and are evaluated cleanly via a standalone reproducible evaluation harness (`ResearchEvaluationHarness`) and unit tests without contaminating PostgreSQL intelligence caches.

## 10. Acceptance Criteria Mapping

All 30 Stage 32 criteria are enforced by construction, verified via unit + property + PostgreSQL integration tests, live backend Playwright E2E, reproducible research benchmark runs (`Precision@K`, `Recall@K`, `NDCG@K`, `Spearman`, `Kendall`, sensitivity & ablation), and live HTTP latency measurements.
