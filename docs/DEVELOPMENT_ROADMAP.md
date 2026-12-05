# DeployShield Development Roadmap

## Phase 1: Backend Foundation & Environment Setup (Current)
- Frontend v2.2 contract inspection & API inventory (`docs/API_INVENTORY.md`)
- Development environment audit & frontend baseline verification
- Java 21 + Spring Boot 3.4 modular monolith skeleton (`backend/`)
- PostgreSQL + Flyway `V1__initial_schema.sql`
- HttpOnly cookie auth (`/auth/{login,register,me,logout}`), CSRF (`XSRF-TOKEN`), CORS, RBAC, tenancy guard, audit logging
- Real `GET /api/v1/health` DB readiness endpoint + Vite dev proxy configuration
- Docker Compose local PostgreSQL infrastructure & Phase 1 documentation

## Phase 2: Project, Source Intake & Admin Governance (Completed)
- Implemented `/api/v1/projects` (`GET`, `POST`, `GET /{id}`, `PATCH /{id}`, `DELETE /{id}`) with organization scoping and RBAC
- Implemented safe ZIP upload (`POST /projects/{id}/uploads`) with streaming byte/count/depth/ratio limits, symlink & zip-slip protection, and non-executable UUID storage
- Implemented SSRF-hardened public HTTPS Git intake (`POST /projects/{id}/repository`) with JGit shallow clone, host allowlist, and connection-time IP pinning
- Implemented static source file inventory (`source_files` + `GET /projects/{id}/sources/{sourceId}/files`)
- Implemented `/api/v1/admin/users`, role/status updates, `/api/v1/admin/audit` filtering, `/api/v1/admin/scanner-health` (`Not connected`), and explicit admin bootstrap
- Resolved Phase 1 frontend integration issues (`MiscPages` `queryKey`, `RegisterPage` error handling, authenticated `ProjectProvider`, favicon 404) and connected Phase 2 UI workflows

## Phase 3: Sandboxed Scanners, SSE Streaming, Findings & SBOM (Completed)
- Integrated pinned `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` inside isolated `--network=none --read-only --cap-drop=ALL --user 65532:65532` containers with separated offline DB cache updates (`ScannerDbUpdateService`)
- Built `StaticRuleScanner` (Dockerfile multi-stage, Docker Compose, multi-doc Kubernetes with `SafeYamlParser`) and `FindingNormalizerAndDeduplicator` with deterministic SHA-256 fingerprinting and secret redaction (`SecretRedactor`)
- Implemented `POST /api/v1/scans`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `GET /api/v1/scans/health`, `POST /api/v1/scans/{id}/cancel`, `GET /api/v1/scans/{id}/events` (`SseEmitter` + `Last-Event-ID` replay), `/findings`, `/projects/{id}/sbom`, and live `/admin/scanner-health`
- Upgraded frontend production dependencies (`react-router-dom` 7.18.7, `zod` 4.6.7, `@hookform/resolvers` 7.0.10) eliminating all `npm audit --omit=dev` advisories, upgraded Eclipse JGit to `7.8.1.202611041320-r` (`CVE-2025-4949` remediated), and wired Phase 3 real scanner UI + Playwright backend-mode E2E suite

## Phase 4: Advanced Vulnerability & Software Supply Chain Intelligence (Completed)
- Implemented hardened public vulnerability intelligence providers (`CISA_KEV`, `FIRST_EPSS`, `NVD`, `OSV`) with SSRF protection, HTTP 429 retry/backoff, atomic disk caches, and PostgreSQL persistence (`V4__phase4_supply_chain_intelligence.sql`)
- Built Finding Intelligence provenance views (`GET /findings/{id}/intelligence`), governed review workflow with mandatory justification (`POST /findings/{id}/review`, `GET /findings/{id}/history`), and real dashboard supply-chain analytics (`GET /analytics`)
- Implemented multi-artifact CycloneDX retention (`sbom_artifacts` + authorized download), cross-ecosystem Package Identity normalization (`package_identities`), unambiguous PURL/coordinate vulnerability correlation (`component_vulnerabilities`), License Inventory, and cycle-safe JGraphT/Cytoscape Software Dependency Graph (`GET /projects/{id}/dependency-graph`)
- Built deterministic source-independent cross-scan comparison (`GET /projects/{id}/scans/compare`) with incomplete/failed scan guards
- Added controlled Phase 4 fixtures (`test-projects/`), isolated academic evaluation dataset (`research-dataset/`), full backend/frontend/PostgreSQL tests, live public feed smoke verification, and live-backend Playwright E2E validation

## Phase 5: Context-Aware Risk Intelligence & Explainable Prioritization (Completed)
- Implemented DCRS v1.0 (`ContextualRiskEngine`, `RiskConfidenceService`, `RiskUncertaintyService`, `RiskExplanationService`, `RiskAggregationService`, `RiskProfileService`, `AssetContextService`) backed by PostgreSQL `V5__phase5_contextual_risk_engine.sql`
- Implemented non-executing static deployment extractors (`StaticDeploymentContextExtractor` for Dockerfiles, Compose, Kubernetes) and `ContextCorrelationService`
- Wired automatic risk scoring into `ScanWorker`, intelligence-sync reassessment in `IntelligenceSyncService`, REST APIs in `RiskController`, and Phase 5 UI dashboards/breakdowns/admin profiles
- Verified with `RiskEngineUnitTest` (5/5), `ResearchEvaluationHarnessTest` (`phase5_risk_vectors.json`), `Phase5PostgresIntegrationTest`, Vitest (`phase5.test.tsx`), and live Playwright (`phase5-backend.spec.ts`)

## Phase 6: Evidence-Based Attack Relationship Graph & Security Path Intelligence (Completed)
- Implemented `GraphTopologyExtractor`, `SecurityGraphBuilder` (`GraphNodeFactory`, `GraphEdgeFactory`), `PotentialPathAnalysisService` (`JGraphT` bounded DFS `MAX_DEPTH=7`, `MAX_PATHS=50`, `MAX_TIME_MS=1500`), `PathPriorityService` (`pp-v1.0` anchored on max unique finding DCRS), `PathExplanationService`, `GraphValidationService`, `GraphComparisonService`, `GraphAnalyticsService`, and `GraphController`
- Added Flyway `V6__phase6_security_relationship_graph.sql` (8 normalized immutable snapshot, node, edge, evidence, path, step, and path-priority tables) with `Persistable<UUID>` batch persistence
- Wired automatic non-fatal graph generation into `ScanWorker` (`INITIAL_SCAN`) and `RiskAssessmentService` (`RISK_REASSESS`) plus live Cytoscape dashed-uncertainty visualization, Potential Path Explorer, Node/Edge Evidence Drawers, snapshot comparison, and Dashboard Graph Analytics cards (`BackendSecurityGraphView.tsx`)
- Validated with `SecurityGraphUnitTest` (`4/4`), `GraphResearchEvaluationTest` (`6` synthetic scenarios), `GraphPerformanceBenchmarkTest` (`100`–`5,000` nodes), `Phase6PostgresIntegrationTest`, Vitest (`phase6.test.tsx`), and live Playwright E2E (`phase6-backend.spec.ts`)

## Phase 7: Intelligent Remediation, What-If Risk Simulation & Security Improvement Planning (Completed)
- Implemented `RemediationKnowledgeBaseService` (`rk-v1.0`, 13 rules), `VulnerabilityRemediationProvider`, `DependencyRemediationProvider`, `ConfigurationRemediationProvider`, `SafeConfigDiffGenerator`, `SecretRemediationProvider`, `RemediationConflictService`, `RemediationPriorityService` (`rp-v1.0`), `SimulationContextBuilder`, `SimulatedRiskAssessmentService` (`sim-dcrs-v1.0`), `SimulatedGraphImpactService`, `WhatIfSimulationService`, `RemediationOptimizationService` (`bounded-greedy-marginal-v1.0`), `RemediationPlanService`, `RemediationVerificationService`, `RemediationAnalyticsService`, and `RemediationController`
- Added Flyway `V7__phase7_remediation_engine.sql` (13 normalized tables preserving `V1–V6` untouched) and wired automatic non-fatal generation into `ScanWorker` prior to `finalizeCompleted`
- Added live `BackendRemediationView.tsx`, `FindingsPage.tsx` remediation links, and `DashboardPage.tsx` `Remediation & Impact` card (`Projected ΔRisk` separated from `Verified ΔRisk`)
- Validated with `RemediationUnitTest` (`6/6`), `RemediationResearchEvaluationTest` (`10` synthetic scenarios across 5 baselines), `RemediationPerformanceBenchmarkTest`, `Phase7PostgresIntegrationTest`, Vitest (`phase7.test.tsx` `3/3`, total `55/55`), and live Playwright E2E (`phase7-backend.spec.ts` `5/5` real stack)

## Phase 8: Policy Gate Enforcement & Automated Deployment Blocking (Planned)
- Policy gate evaluation engine (`/policy-gates/evaluate`), CI/CD blocking webhooks, and automated deployment risk prevention enforcement
