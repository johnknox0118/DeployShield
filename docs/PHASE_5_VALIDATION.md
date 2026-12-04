# Phase 5 Validation Report: Context-Aware Risk Intelligence & Explainable Prioritization

## 1. Validation Summary

DeployShield Phase 5 has been implemented and verified end-to-end against PostgreSQL 16.16 (Flyway `V1`–`V5`), Spring Boot 3.5.16, Trivy 0.77.0 isolated scanner-runner, and the React/TypeScript/Vite frontend.

## 2. Automated Test Suite Results (Observed After Final Edits)

| Suite / Command | Scope | Result | Timing |
| :--- | :--- | :--- | :--- |
| Scanner Runner (`.\backend\mvnw.cmd -f scanner-runner\pom.xml test package`) | `RunnerPathValidatorTest` + shaded JAR packaging | **2 / 2 PASS** | `0.391 s` (tests), `51.493 s` total |
| Offline Backend Suite (`.\backend\mvnw.cmd -f backend\pom.xml test`) | Phases 1–5 (`RiskEngineUnitTest` 5/5, `ResearchEvaluationHarnessTest` 1/1, `Phase5PostgresIntegrationTest` 1/1, Phases 1–4 suites) | **61 / 61 PASS** (0 failures, 0 errors, 0 skipped) | `03:32 min` |
| Live Intelligence Smoke (`mvnw -f backend\pom.xml test -Dtest=LiveIntelligenceProviderTest -DexcludedGroups=`) | Live public API checks (NVD, FIRST EPSS, CISA KEV, OSV) | **1 / 1 PASS** | `8.884 s` (test), `16.063 s` total |
| Frontend Typecheck (`npm.cmd run typecheck`) | Full TypeScript compilation (`tsc --noEmit`) | **PASS** (0 errors) | — |
| Frontend Unit Tests (`npm.cmd test`) | Vitest across 6 test files (`phase5.test.tsx` 3/3 + Phases 1–4) | **49 / 49 PASS** | `48.41 s` |
| Frontend Production Build (`npm.cmd run build`) | `tsc --noEmit && vite build` | **PASS** | `2m 20s` |
| Demo Playwright E2E (`npx.cmd playwright test --workers=2`) | `audit`, `flow`, `interactions`, `phase2` specs in Chromium headless `v1255` | **22 / 22 PASS** | `2.8 m` |
| Live Backend Playwright E2E (`npx.cmd playwright test --config=playwright.backend.config.ts --workers=1`) | Live `:8091` runner + `:8080` backend + `:5173` Vite (`phase3`, `phase4`, `phase5` specs) | **3 / 3 PASS** (`phase3` `20.9s`, `phase4` `31.3s`, `phase5` `20.1s`) | `1.3 m` |

## 3. Security, Schema & Dependency Audits

- **Flyway Schema History (`deployshield` & `deployshield_test`)**: Migrations `1` through `5` validated and applied (`success = t` across all 5 versions); Hibernate `ddl-auto: validate` passed.
- **PostgreSQL Table Persistence Check (live DB after E2E/Benchmarks)**: `risk_evaluation_runs`: 18, `finding_risk_assessments`: 81, `risk_factor_assessments`: 648 (`81 × 8`), `project_risk_summaries`: 18.
- **Frontend Production Audit (`npm.cmd audit --omit=dev`)**: `found 0 vulnerabilities`.
- **Backend Dependency Scan (`aquasec/trivy:0.77.0` offline)**:
  - `backend/pom.xml`: `0` vulnerabilities.
  - Packaged CycloneDX BOM (`backend/target/bom.json`): `2` upstream Spring Framework advisories (`CVE-2026-47884` on unused `XsltView`, `CVE-2026-47890` on view-rendered SSE — verified non-exploitable in DeployShield JSON SSE emitter), `0` new vulnerabilities introduced by Phase 5.
- **RBAC, CSRF & Tenant Isolation**: Verified both in `Phase5PostgresIntegrationTest` (`MockMvc`) and live Playwright (`phase5-backend.spec.ts`): unconfigured projects report `UNKNOWN` rather than guessing production from project name; `REVIEWER` receives `403` on profile/asset context writes; Tenant B receives `403`/`404` on Tenant A risk summaries, breakdowns, and asset context updates; immutable system profile `default-research-v1` returns `409 Conflict` if overwrite is attempted.

## 4. Measured Stage 28 Live Backend Performance Benchmarks

Measured over 10 sequential authenticated requests against live Spring Boot (`:8080`, `-Xmx1024m`) backed by PostgreSQL 16.16 on a scanned `risk-moderate-kev-public` project:

| Operation / Metric | Average Latency | P95 / Max Observed |
| :--- | :---: | :---: |
| `GET /api/v1/projects/{projectId}/risk/summary` | `23.17 ms` | `31.25 ms` |
| `GET /api/v1/projects/{projectId}/risk/prioritized` | `26.73 ms` | `40.45 ms` |
| `GET /api/v1/findings/{findingId}/risk` | `17.71 ms` | `35.95 ms` |
| `POST /api/v1/projects/{projectId}/risk/reassess` | `107.70 ms` | `140.05 ms` |
| `GET /api/v1/risk/profiles` | `8.44 ms` | `13.73 ms` |
| `GET /api/v1/risk/analytics` | `10.47 ms` | `15.90 ms` |
| Backend JVM `WorkingSet64` | — | `436.5 MB` |

## 5. Controlled Research Evaluation Highlights

- Dataset: `research-dataset/phase5_risk_vectors.json` (`12` isolated `SYNTHETIC_CONTROLLED` scenarios; output in `research-dataset/results/phase5_evaluation_results.json`, `75 ms` batch execution).
- `DCRS_V1_0` vs Baselines:
  - `Precision@5`: `1.000` (vs `0.800` `RAW_SEVERITY`, `0.600` `CVSS_ONLY`, `1.000` `EPSS_KEV_ONLY`)
  - `NDCG@10`: `0.980` (vs `0.848` `RAW_SEVERITY`, `0.846` `CVSS_ONLY`, `0.966` `EPSS_KEV_ONLY`)
  - `Spearman rho`: `0.936` (vs `0.616` `RAW_SEVERITY`, `0.455` `CVSS_ONLY`, `0.693` `EPSS_KEV_ONLY`)
  - `Pairwise Accuracy`: `92.3%` (vs `76.9%` `RAW_SEVERITY`, `67.7%` `CVSS_ONLY`, `78.5%` `EPSS_KEV_ONLY`)
- Missing-evidence curve widened mean `[L, U]` span linearly (`9.58 -> 23.21 -> 47.44 -> 63.01`) as 0/2/4/6 factors were masked, with `SCN-12` cleanly abstaining as `INSUFFICIENT_CONTEXT`.

## 6. Phase 5 Security & Research Closure Audit (Pre-Phase 6)

- **Spring Framework Advisories (`CVE-2026-47884`, `CVE-2026-47890`)**: Verified against codebase (`0` `XsltView`/`ModelAndView` occurrences; `ScanEventService` sends `MediaType.APPLICATION_JSON` with `sanitizeMessage`). Remaining Spring Framework `6.2.19` advisories are upstream-fixed in `7.0.9` / commercial `6.2.20` and non-exploitable on DeployShield endpoints.
- **Immutability Across Reassessment (`RiskAssessmentService`)**: Refined scan-level `deployment_evidence` and `finding_context_correlations` handling so existing extracted rows for an immutable `scanId` are preserved rather than deleted during `MANUAL_REASSESS`/`INTELLIGENCE_UPDATE`. Original `risk_evaluation_runs`, `finding_risk_assessments`, `risk_factor_assessments`, and `project_risk_summaries` remain append-only, allowing historical explanations to be reproduced from their original factor rows.
- **KEV `0.55` Control Floor & Thresholds**: `SecurityControlEvaluator` caps compensating controls so CISA KEV vulnerabilities never drop `SECURITY_CONTROL_WEAKNESS` below `0.55` (preserving priority while contributing `0.05 * 0.55 = 0.0275` floor mass). The `30%` `minEvidenceCoverage` guard prevents premature point estimates on near-empty context (`SCN-12`), though future work should investigate adaptive category-weighted thresholds.
- **Preliminary Synthetic Research Disclaimer**: Evaluation metrics (`0.616` `RAW_SEVERITY`, `0.455` `CVSS_ONLY`, `0.693` `EPSS_KEV_ONLY`, `0.936` `DCRS_V1_0` Spearman rho) derive strictly from `12` controlled synthetic scenarios (`SYNTHETIC_CONTROLLED`, labeled independently by triage domain tiers rather than DCRS math) and represent preliminary controlled verification—not real-world enterprise benchmark proof.
