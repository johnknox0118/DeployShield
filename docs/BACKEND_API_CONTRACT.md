# Backend API contract expected by the frontend

Base URL: `VITE_API_BASE_URL` (default `/api/v1`). Select the adapter with `VITE_USE_BACKEND=true`. All requests use `credentials: "include"`; JSON requests send `Accept: application/json` and `Content-Type: application/json`; **multipart requests never set Content-Type manually**.

> Frontend role checks (`can()`, route guards, hidden buttons) are **UX only**. The backend must authorize every endpoint on its own.

## Authentication
Preferred: `HttpOnly; Secure; SameSite=Lax|Strict` session/cookie. No token is ever stored in `localStorage`/`sessionStorage` (the mock adapter stores only the fictional demo user in `sessionStorage`).
- **CSRF**: for POST/PUT/PATCH/DELETE the client echoes a readable `XSRF-TOKEN` cookie as `X-XSRF-TOKEN` (Spring: `CookieCsrfTokenRepository.withHttpOnlyFalse()`). Configure CORS with `allowCredentials=true` and explicit origins.

| Method | Path | Body | Success | Notes |
|---|---|---|---|---|
| POST | `/auth/login` | `{email,password}` | `AuthUser` | 401 with error DTO on bad credentials |
| POST | `/auth/register` | `{name,email,password}` | `AuthUser` | |
| GET | `/auth/me` | – | `AuthUser` | **401 = signed out** (handled, not shown as an error) |
| POST | `/auth/logout` | – | 204 | Must clear the cookie/session |

`AuthUser = { id, name, email, role: "Developer"|"Security Analyst"|"Reviewer"|"Administrator", demo: boolean }` (`demo` must be `false`).

## Health
`GET /health` → `{ "status": "UP"|"DOWN"|"DEGRADED", "version"?: string, "checkedAt"?: ISO-8601 }`. UI shows *Backend checking* → *Backend connected* only after `UP`; any failure or non-`UP` → *Backend unavailable*. Polled every 30 s.

## Projects and sources
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/projects` | – (`?search&environment&gate&status&page&size`) | `Project[]` (+ `X-Total-Count`) |
| POST | `/projects` | `{name, description?, environment, repoType:"ZIP"\|"Local"\|"Git"\|"Container", technology}` | `Project` |
| GET | `/projects/{id}` | – | `Project` |
| PATCH | `/projects/{id}` | `{name?, description?, environment?, technology?, status?}` | `Project` |
| DELETE | `/projects/{id}` | – | 204 |
| GET | `/projects/{id}/sources` | – | `ProjectSource[]` |
| GET | `/projects/{id}/sources/{sourceId}` | – | `ProjectSource` |
| GET | `/projects/{id}/sources/{sourceId}/files` | – (`?category`) | `SourceFileItem[]` |
| DELETE | `/projects/{id}/sources/{sourceId}` | – | 204 |
| POST | `/projects/{id}/uploads` | `multipart/form-data`, part **`file`** (.zip) | `ProjectSourceResponse` |
| POST | `/projects/{id}/repository` | `{ "repositoryUrl": "https://…" }` | `ProjectSourceResponse` |

`ProjectSourceResponse = { source: { id, projectId, type:"ZIP"|"GIT", label, sizeBytes?, status:"RECEIVED"|"READY"|"REJECTED", createdAt, originalFilename?, repositoryUrl?, commitSha?, fileCount?, extractedSizeBytes?, lifecycleState?, failureReason?, sha256Digest? }, message? }`. The backend validates size/type/content (zip-slip, zip bombs, symlinks, reserved/colliding paths), enforces the HTTPS allow-list and connection-time SSRF protections for repositories, and never executes uploaded content. Local folder and container image are **not offered** by the UI yet.

## Scans
- `POST /scans` `{ projectId, sourceId, scanners: string[], environment, policyProfile }` → `{ scanId }` (validates READY source, duplicates, queue bounds, scanner readiness).
- `GET /scans` → `ScanSummary[]`; `GET /scans/health` → `ScannerHealthItem[]` (authenticated sanitized worker & DB cache status); `GET /scans/{id}` → `ScanSummary`; `POST /scans/{id}/cancel` → 204.
- `GET /scans/{id}/events` – **Server-Sent Events** with cookie auth and optional `Last-Event-ID` replay. Each default `message` event carries JSON: `{ scanId, timestamp, type, stage?, progress?, message?, findingId? }` with `type ∈ SCAN_STARTED | STAGE_STARTED | STAGE_PROGRESS | FINDING_DISCOVERED | STAGE_COMPLETED | SCAN_COMPLETED | SCAN_FAILED | SCAN_CANCELLED`. The client closes the stream on the last three; unknown types and malformed JSON are ignored. `message` is rendered as escaped text and never contains raw secrets.

## Findings, analysis
| Method | Path | Response / body |
|---|---|---|
| GET | `/findings` | `Finding[]` (fields as in `src/types`) |
| GET | `/findings/{id}` | `Finding` |
| PATCH | `/findings/{id}` | `{ status: "OPEN"\|"UNDER_REVIEW"\|"REVIEWED"\|"ACCEPTED"\|"RESOLVED"\|"FALSE_POSITIVE", justification?, scope?, expiresAt? }` → `Finding` |
| GET | `/findings/{id}/intelligence` | `FindingIntelligenceDto` (NVD CVSS, FIRST EPSS, CISA KEV, OSV aliases/fix state, provenance, freshness) |
| GET | `/findings/{id}/history` | `FindingReviewHistoryDto[]` |
| POST | `/findings/{id}/review` | `{ status, justification?, scope?, expiresAt? }` → `Finding` (justification `>= 8` chars required for `ACCEPTED` / `FALSE_POSITIVE`) |
| GET | `/analytics` | `SupplyChainAnalyticsDto` (live findings, KEV/EPSS coverage, SBOM composition, historical scan trends) |
| GET | `/projects/{id}/sbom` | `Sbom` (`CycloneDX` components + artifact/graph flags) |
| GET | `/projects/{id}/sbom/artifacts` | `SbomArtifactSummaryDto[]` |
| GET | `/projects/{id}/sbom/artifacts/{artifactId}/download` | Stored CycloneDX JSON attachment download |
| GET | `/projects/{id}/components` | Paginated filterable `SbomComponentDto[]` (`?search&ecosystem&version&vulnerableOnly&license&dependencyType&page&size`) + `X-Total-Count` |
| GET | `/projects/{id}/components/{componentId}` | `SbomComponentDetailDto` (PURL/CPE/hashes/path/correlated CVEs) |
| GET | `/projects/{id}/dependency-graph` | `DependencyGraphDto` (`?onlyVulnerable&search&maxNodes`) |
| GET | `/projects/{id}/licenses` | `LicenseInventoryDto` (`?license`) |
| GET | `/projects/{id}/scans/compare` | `ScanComparisonDto` (`?baselineScanId=...&targetScanId=...`) |
| GET | `/intelligence/providers` | `IntelligenceHealthDto[]` (provider availability, attribution, freshness) |
| GET | `/dashboard` | `DashboardData` (demo mode / Phase 5) |
| GET | `/projects/{id}/risk` | `RiskFactors[]` (Phase 5) |
| GET | `/projects/{id}/graph` | `SecurityGraph` (Phase 5) |
| GET | `/projects/{id}/history` | `VersionEntry[]` (demo mode / Phase 5) |
| GET | `/projects/{id}/remediations` | `RemediationAction[]` (Phase 5) |

The what-if simulation is **computed client-side** from `RemediationAction.scoreDelta`; `POST /projects/{id}/remediation-simulations` from the original spec is not wired. Scores are authoritative only when produced by the backend.

## Policies, gate, reports, notifications, admin
- `GET /policies` → `Policy[]`; `PATCH /policies/{id}` (full `Policy`) → `Policy`. *(Create/delete are not wired in the UI.)*
- `POST /policy-gates/evaluate` `{ projectId, environment }` → `GateEvaluation { result: "PASS"|"WARN"|"FAIL", environment, projectId, latestScan, rules: [{policyId,name,passed,blocking,evidence}], explanation }`.
- `GET /reports` → `ReportItem[]`; `POST /reports` `{ name, format:"PDF"|"JSON"|"CSV", projectId }` → `ReportItem`. Export/download is disabled in the UI until implemented.
- `GET /notifications` → `NotificationItem[]`; `PATCH /notifications/{id}/read` → 204.
- Admin (**require ADMIN server-side**): `GET /admin/users` → `AdminUser[]`; `GET /admin/users/{id}` → `AdminUser`; `PATCH /admin/users/{id}/role` `{ role }` → `AdminUser`; `PATCH /admin/users/{id}/status` `{ active }` → `AdminUser`; `GET /admin/audit` (`?action&result&actor&page&size`) → `AuditEvent[]`; `GET /admin/scanner-health` → `ScannerHealthItem[]`; `POST /admin/scanner-health/update-db` → `ScannerHealthItem[]`; `GET /admin/intelligence-health` → `IntelligenceHealthItem[]`; `GET /admin/intelligence/history` → `IntelligenceSyncHistoryItem[]`; `POST /admin/intelligence/sync` (`?provider=`) → `IntelligenceHealthItem[]`.

## Error format
Any non-2xx: `{ "code": "ERROR_CODE", "message": "Human-readable", "fieldErrors": { "field": "message" } }`. The client keeps only string `message` (≤ 300 chars), `code` and string-valued `fieldErrors`; everything else (including stack traces) is dropped. Non-JSON error bodies fall back to `"<status> <statusText>"`. Backend text is always rendered as escaped text (no `dangerouslySetInnerHTML` anywhere).

## Authorization assumptions
| Role | Expected server-side permissions |
|---|---|
| Developer | read/create projects, attach sources, start scans, create remediation tasks |
| Security Analyst | Developer + manage findings, policies, reports |
| Reviewer | read + approve remediation/gate decisions |
| Administrator | all + `/admin/**` |
Project-level ownership/tenancy checks are the backend's responsibility.

## Phase 5 Contextual Risk & Governance Endpoints (`/api/v1`)
- `GET /projects/{projectId}/risk` — Legacy-compatible contextual risk items + DCRS v1.0 factor breakdown.
- `GET /projects/{projectId}/risk/summary` — Latest `ProjectRiskSummaryDto` (tail-weighted `projectRiskIndex`, classification counts, mean coverage, KEV count).
- `GET /projects/{projectId}/risk/prioritized` — Filterable (`classification`, `kevOnly`, `unknownContextOnly`, `category`, `minCoverage`), deterministically sorted prioritized findings list.
- `GET /projects/{projectId}/risk/history` — Immutable `RiskEvaluationRunDto` timeline.
- `POST /projects/{projectId}/risk/reassess` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`) — Triggers immutable reassessment against latest completed scan.
- `GET /scans/{scanId}/risk` — Risk summary computed for a specific scan.
- `GET /findings/{findingId}/risk` — Detailed 8-factor breakdown, provenance, uncertainty bounds, correlations, and deterministic explanation.
- `GET /projects/{projectId}/asset-context`, `PUT /projects/{projectId}/asset-context`, `GET /projects/{projectId}/asset-context/history` — Authorized asset criticality/sensitivity management and append-only audit history.
- `GET /risk/profiles`, `POST /admin/risk-profiles` (`ADMINISTRATOR`), `POST /admin/risk-profiles/{profileId}/activate` (`ADMINISTRATOR`) — Immutable baseline + versioned organization profile management.
- `GET /risk/analytics` — Organization-wide contextual shift and coverage metrics.

## Phase 6 Security Relationship Graph & Path Endpoints (`/api/v1`)
- `GET /projects/{projectId}/security-graph`, `GET /projects/{projectId}/graph` — Latest immutable Phase 6 security relationship graph snapshot (and legacy-compatible projection for `GraphCanvas`).
- `GET /scans/{scanId}/security-graph` — Snapshot generated for a specific scan.
- `GET /projects/{projectId}/security-graphs`, `GET /security-graphs/{graphId}` — Historical immutable graph snapshots & snapshot detail.
- `GET /security-graphs/{graphId}/nodes/{nodeId}`, `GET /security-graphs/{graphId}/edges/{edgeId}` — Node/edge metadata, DCRS links, and provenance evidence.
- `GET /security-graphs/{graphId}/paths`, `GET /security-graphs/{graphId}/paths/{pathId}` — Bounded potential security paths, step traces, `pp-v1.0` priority rationale, and limitations notes.
- `GET /projects/{projectId}/security-graphs/compare` — Structural and path diff between two distinct immutable snapshots.
- `GET /projects/{projectId}/security-graph/analytics`, `GET /security-graph/analytics` — Project and organization graph/path analytics.
- `POST /projects/{projectId}/security-graph/regenerate` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR` + CSRF) — Regenerate an immutable snapshot from the latest completed scan.

## Phase 7 Remediation, What-If Simulation & Verification Endpoints (`/api/v1`)
- `GET /projects/{projectId}/remediations` — Legacy-compatible remediation summary list.
- `GET /projects/{projectId}/remediations/recommendations`, `GET /findings/{findingId}/remediations`, `GET /remediations/{recommendationId}`, `GET /remediations/{recommendationId}/patch` — Evidence-backed recommendations, dependencies, and read-only redacted unified config diffs.
- `POST /projects/{projectId}/remediations/generate` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR` + CSRF) — Generate recommendations from the latest completed scan.
- `POST /projects/{projectId}/remediation-simulations`, `GET /projects/{projectId}/remediation-simulations`, `GET /remediation-simulations/{simulationId}` — Isolated DCRS + graph what-if simulations.
- `POST /projects/{projectId}/remediation-optimization` — Bounded greedy optimization (`MAX_CANDIDATE_ACTIONS=60`, `MAX_SIMULATIONS=120`, `MAX_TIME_MS=2000`).
- `POST /projects/{projectId}/remediation-plans`, `GET /projects/{projectId}/remediation-plans`, `GET /remediation-plans/{planId}`, `POST /remediation-plans/{planId}/items`, `PATCH /remediation-plans/{planId}/items/{itemId}`, `POST /remediation-plans/{planId}/archive`, `POST /remediation-plans/{planId}/verify` — Remediation plan lifecycle & rescan verification (blocks manual `VERIFIED` override).
- `GET /projects/{projectId}/remediations/history`, `GET /projects/{projectId}/remediations/analytics`, `GET /remediations/analytics` — Audit transition history and separated hypothetical vs rescan-verified analytics.

## Phase 8 Context-Aware Policy Engine & Deployment Gate Endpoints (`/api/v1`)
- `GET /policy-rule-registry`, `GET /policy-templates` — Catalog of 31 supported `pr-v1.0` typed rules and 9 starter templates.
- `GET /policies`, `POST /policies`, `GET /policies/{policyId}`, `POST /policies/{policyId}/deactivate`, `POST /policies/{policyId}/archive` — Organization/environment/project policy lifecycle (`SECURITY_ANALYST`/`ADMINISTRATOR` for writes).
- `POST /policies/{policyId}/versions`, `PATCH /policies/{policyId}/versions/{versionId}`, `POST /policies/{policyId}/activate`, `POST /policies/{policyId}/versions/{versionId}/restore`, `GET /policies/{policyId}/versions/compare` — Immutable activated versions (`409` on edit after activation), SHA-256 checksums, diffs, and clone-as-draft.
- `GET /projects/{projectId}/effective-policies`, `POST /projects/{projectId}/policy-evaluations`, `GET /projects/{projectId}/policy-evaluations`, `GET /policy-evaluations/{evaluationId}` — Non-weakening `ORGANIZATION -> ENVIRONMENT -> PROJECT` policy resolution and rule evaluations.
- `POST /projects/{projectId}/policy-simulations` — Isolated non-authoritative (`authoritative: false`) draft policy simulation.
- `GET/POST /projects/{projectId}/deployment-candidates`, `POST /deployment-candidates/{candidateId}/evaluate`, `GET /deployment-candidates/{candidateId}/eligibility`, `POST /projects/{projectId}/policy-gates/evaluate`, `POST /policy-gates/evaluate`, `GET /projects/{projectId}/deployment-decisions` — Source/checksum-bound candidate decisions (`PASS` / `BLOCK` / `REVIEW_REQUIRED`) with server-side freshness/invalidation checks.
- `GET/POST /policy-exceptions`, `GET /projects/{projectId}/policy-exceptions`, `POST /policy-exceptions/{exceptionId}/approve|reject|revoke` — Bounded (1–90 days) exceptions blocking self-approval (`SELF_APPROVAL_FORBIDDEN`) and non-exceptionable rules.
- `GET/POST /policy-reviews`, `GET /projects/{projectId}/policy-reviews`, `POST /policy-reviews/{reviewId}/approve|reject|revoke` — Candidate- and policy-version-bound manual reviews resolving `REVIEW_REQUIRED` only when zero blocking violations exist.
- `GET /policies/analytics`, `GET /projects/{projectId}/policies/analytics` — Live PostgreSQL policy coverage, decision distribution, exception, and stale decision counts.

## Phase 9 CI/CD Integration, Machine Gate & Notifications Endpoints
- `GET/POST /integrations`, `GET/PATCH/DELETE /integrations/{integrationId}`, `POST /integrations/{id}/enable|disable`, `GET /integrations/analytics` — Organization/project CI integration registry (`ADMINISTRATOR`/`SECURITY_ANALYST` for writes).
- `GET/POST /integrations/{id}/credentials`, `POST /integrations/{id}/credentials/{credId}/rotate|revoke` — One-time `dsp_m_dsc_*` 256-bit machine token lifecycle (hashed SHA-256 at rest).
- `POST /integrations/{id}/webhook-secret`, `GET /integrations/{id}/webhook-deliveries` — Encrypted webhook HMAC-SHA256 secret rotation and delivery history.
- `POST /webhooks/github/{integrationId}` — Stateless raw-body HMAC-verified webhook receiver (`ping`, `push` with `X-GitHub-Delivery` dedup).
- `POST /ci/pipelines/trigger`, `GET /ci/pipelines/{id}`, `POST /ci/pipelines/{id}/cancel`, `GET /ci/pipelines/{id}/gate`, `POST /ci/pipelines/{id}/revalidate` — Isolated stateless machine bearer endpoints returning strict `SOURCE_STAGE_ONLY` continuation decisions.
- `GET /notifications`, `PATCH /notifications/{id}/read`, `POST /notifications/read-all` — Live PostgreSQL stakeholder notification feed.
