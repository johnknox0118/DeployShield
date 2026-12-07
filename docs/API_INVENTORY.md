# DeployShield API Inventory (Extracted from Frontend v2.2)

Extracted directly from:
- `src/services/adapters/api.ts`
- `src/services/adapters/springApi.ts`
- `src/services/http/client.ts`
- `src/services/sse/sseClient.ts`
- `src/types/index.ts`
- `src/app/permissions.ts`
- `src/features/**/*.tsx`
- `docs/BACKEND_API_CONTRACT.md`

Base path: `VITE_API_BASE_URL` (default `/api/v1`). All requests use `credentials: "include"`. All non-GET/HEAD/OPTIONS requests attach `X-XSRF-TOKEN` from the `XSRF-TOKEN` cookie.

## 1. Error Envelope Contract

All non-2xx responses must conform to `ApiErrorResponse`:
```json
{
  "code": "ERROR_CODE",
  "message": "Human-readable message (client truncates to 300 chars)",
  "fieldErrors": {
    "fieldName": "Field validation message (optional, client truncates to 200 chars)"
  }
}
```
Stack traces and internal fields are stripped by `src/services/http/client.ts` and must never be emitted by the backend.

## 2. Complete Endpoint Inventory

| # | Method | Path | Auth | Required Role / Permission | Request Body / Params | Success Response | Phase 1 Status |
|---|---|---|---|---|---|---|---|
| 1 | `GET` | `/health` | Public | None | — | `200` `HealthResponse`: `{ status: "UP"\|"DOWN"\|"DEGRADED", version?, checkedAt? }` (`503` when `DOWN`/`DEGRADED`) | **Implemented** |
| 2 | `POST` | `/auth/login` | Public | None | `{ email, password }` | `200` `AuthUser`: `{ id, name, email, role, demo: false }` + `Set-Cookie: DS_SESSION` (`HttpOnly`) | **Implemented** |
| 3 | `POST` | `/auth/register` | Public | None | `{ name, email, password }` | `201` `AuthUser` (server assigns `Developer`, `demo: false`) + `Set-Cookie: DS_SESSION` | **Implemented** |
| 4 | `GET` | `/auth/me` | Cookie | Authenticated | — | `200` `AuthUser`; `401` (`UNAUTHENTICATED`) treated by frontend as signed out (`null`) | **Implemented** |
| 5 | `POST` | `/auth/logout` | Cookie | Authenticated | — | `204 No Content`, clears session cookie | **Implemented** |
| 6 | `GET` | `/projects` | Cookie | Authenticated (org-scoped) | Query `search`, `environment`, `gate`, `status`, `page`, `size` | `200` `Project[]` + `X-Total-Count` | **Implemented (Phase 2)** |
| 7 | `POST` | `/projects` | Cookie | `Developer`, `Security Analyst`, `Administrator` (`project:create`) | `{ name, description?, environment, repoType, technology }` | `201` `Project` | **Implemented (Phase 2)** |
| 8 | `GET` | `/projects/{id}` | Cookie | Authenticated + org ownership | Path `id` | `200` `Project` | **Implemented (Phase 2)** |
| 8b | `PATCH` | `/projects/{id}` | Cookie | `Developer`+ + org ownership | `{ name?, description?, environment?, technology?, status? }` | `200` `Project` | **Implemented (Phase 2)** |
| 8c | `DELETE` | `/projects/{id}` | Cookie | `Security Analyst`, `Administrator` + org ownership | Path `id` | `204 No Content` | **Implemented (Phase 2)** |
| 8d | `GET` | `/projects/{id}/sources` | Cookie | Authenticated + org ownership | Path `id` | `200` `ProjectSource[]` | **Implemented (Phase 2)** |
| 8e | `GET` | `/projects/{id}/sources/{sourceId}` | Cookie | Authenticated + org ownership | Path `id`, `sourceId` | `200` `ProjectSource` | **Implemented (Phase 2)** |
| 8f | `GET` | `/projects/{id}/sources/{sourceId}/files` | Cookie | Authenticated + org ownership | Query `category?` | `200` `SourceFileItem[]` | **Implemented (Phase 2)** |
| 8g | `DELETE` | `/projects/{id}/sources/{sourceId}` | Cookie | `Developer`+ + org ownership | Path `id`, `sourceId` | `204 No Content` | **Implemented (Phase 2)** |
| 9 | `POST` | `/projects/{id}/uploads` | Cookie | `Developer`, `Security Analyst`, `Administrator` + org ownership | `multipart/form-data`, part `file` (`.zip`) | `201` `ProjectSourceResponse` | **Implemented (Phase 2)** |
| 10 | `POST` | `/projects/{id}/repository` | Cookie | `Developer`, `Security Analyst`, `Administrator` + org ownership | `{ repositoryUrl }` (`https://` allow-list + SSRF guard) | `201` `ProjectSourceResponse` | **Implemented (Phase 2)** |
| 11 | `GET` | `/scans` | Cookie | Authenticated (org-scoped) | Optional `projectId` | `200` `ScanSummary[]` | **Implemented (Phase 3)** |
| 11b | `GET` | `/scans/health` | Cookie | Authenticated | — | `200` `ScannerHealthItem[]` | **Implemented (Phase 3)** |
| 12 | `GET` | `/scans/{id}` | Cookie | Authenticated + org ownership | Path `id` | `200` `ScanSummary` | **Implemented (Phase 3)** |
| 13 | `POST` | `/scans` | Cookie | `Developer`, `Security Analyst`, `Administrator` (`scan:start`) + project ownership | `{ projectId, sourceId, scanners[], environment, policyProfile }` | `201` `{ scanId }` | **Implemented (Phase 3)** |
| 14 | `POST` | `/scans/{id}/cancel` | Cookie | `Developer`, `Security Analyst`, `Administrator` + org ownership | Path `id` | `204 No Content` | **Implemented (Phase 3)** |
| 15 | `GET` | `/scans/{id}/events` | Cookie | Authenticated + org ownership | Path `id`, optional `Last-Event-ID` | `text/event-stream` (`ScanEvent` JSON in default `message` event) | **Implemented (Phase 3)** |
| 16 | `GET` | `/findings` | Cookie | Authenticated (org-scoped) | Optional `projectId`, `scanId`, `severity`, `type`, `status` | `200` `Finding[]` | **Implemented (Phase 3)** |
| 17 | `GET` | `/findings/{id}` | Cookie | Authenticated + org ownership | Path `id` | `200` `Finding` | **Implemented (Phase 3)** |
| 18 | `PATCH` | `/findings/{id}` | Cookie | `Security Analyst`, `Reviewer`, `Administrator` (`finding:manage`) + org ownership | `{ status, justification?, scope?, expiresAt? }` | `200` `Finding` | **Implemented (Phase 3 + Phase 4 governance)** |
| 18b | `GET` | `/findings/{id}/intelligence` | Cookie | Authenticated + org ownership | Path `id` | `200` `FindingIntelligenceDto` | **Implemented (Phase 4)** |
| 18c | `GET` | `/findings/{id}/history` | Cookie | Authenticated + org ownership | Path `id` | `200` `FindingReviewHistoryDto[]` | **Implemented (Phase 4)** |
| 18d | `POST` | `/findings/{id}/review` | Cookie | `Security Analyst`, `Reviewer`, `Administrator` + org ownership | `{ status, justification?, scope?, expiresAt? }` | `200` `Finding` | **Implemented (Phase 4)** |
| 19 | `GET` | `/projects/{id}/sbom` | Cookie | Authenticated + project ownership | Path `id` | `200` `Sbom` | **Implemented (Phase 3 + Phase 4 metadata)** |
| 19b | `GET` | `/projects/{id}/sbom/artifacts` | Cookie | Authenticated + project ownership | Path `id` | `200` `SbomArtifactSummaryDto[]` | **Implemented (Phase 4)** |
| 19c | `GET` | `/projects/{id}/sbom/artifacts/{artifactId}/download` | Cookie | Authenticated + project ownership | Path `id`, `artifactId` | `200` attachment CycloneDX JSON | **Implemented (Phase 4)** |
| 19d | `GET` | `/projects/{id}/components` | Cookie | Authenticated + project ownership | Query `search`, `ecosystem`, `version`, `vulnerableOnly`, `license`, `dependencyType`, `page`, `size` | `200` `SbomComponentDto[]` + `X-Total-Count` | **Implemented (Phase 4)** |
| 19e | `GET` | `/projects/{id}/components/{componentId}` | Cookie | Authenticated + project ownership | Path `id`, `componentId` | `200` `SbomComponentDetailDto` | **Implemented (Phase 4)** |
| 19f | `GET` | `/projects/{id}/dependency-graph` | Cookie | Authenticated + project ownership | Query `onlyVulnerable?`, `search?`, `maxNodes?` | `200` `DependencyGraphDto` | **Implemented (Phase 4)** |
| 19g | `GET` | `/projects/{id}/licenses` | Cookie | Authenticated + project ownership | Query `license?` | `200` `LicenseInventoryDto` | **Implemented (Phase 4)** |
| 19h | `GET` | `/projects/{id}/scans/compare` | Cookie | Authenticated + project ownership | Query `baselineScanId`, `targetScanId` | `200` `ScanComparisonDto` | **Implemented (Phase 4)** |
| 19i | `GET` | `/analytics` | Cookie | Authenticated (org-scoped) | Query `projectId?`, `scanId?` | `200` `AnalyticsDto` | **Implemented (Phase 4)** |
| 19j | `GET` | `/intelligence/providers` | Cookie | Authenticated | — | `200` `IntelligenceHealthDto[]` | **Implemented (Phase 4)** |
| 20 | `GET` | `/projects/{id}/risk` | Cookie | Authenticated + project ownership | Path `id` | `200` `RiskFactors[]` | Planned (Phase 5) |
| 21 | `GET` | `/projects/{id}/graph` | Cookie | Authenticated + project ownership | Path `id` | `200` `SecurityGraph`: `{ nodes[], edges[] }` | Planned (Phase 5) |
| 22 | `GET` | `/dashboard` | Cookie | Authenticated (org-scoped) | — | `200` `DashboardData` | Demo / Planned (Phase 5) |
| 23 | `GET` | `/projects/{id}/history` | Cookie | Authenticated + project ownership | Path `id` | `200` `VersionEntry[]` | Demo / Planned (Phase 5) |
| 24 | `GET` | `/projects/{id}/remediations` | Cookie | Authenticated + project ownership | Path `id` | `200` `RemediationAction[]` | Planned (Phase 5) |
| 25 | `GET` | `/policies` | Cookie | Authenticated (org-scoped) | — | `200` `Policy[]` | Planned (Phase 5) |
| 26 | `PATCH` | `/policies/{id}` | Cookie | `Security Analyst`, `Administrator` (`policy:manage`) + org ownership | Full `Policy` DTO | `200` `Policy` | Planned (Phase 5) |
| 27 | `POST` | `/policy-gates/evaluate` | Cookie | Authenticated + project ownership | `{ projectId, environment }` | `200` `GateEvaluation` | Planned (Phase 5) |
| 28 | `GET` | `/reports` | Cookie | Authenticated (org-scoped) | — | `200` `ReportItem[]` | Planned (Phase 5) |
| 29 | `POST` | `/reports` | Cookie | `Security Analyst`, `Administrator` (`report:create`) + project ownership | `{ name, format: "PDF"\|"JSON"\|"CSV", projectId }` | `201` `ReportItem` | Planned (Phase 5) |
| 30 | `GET` | `/notifications` | Cookie | Authenticated (user/org-scoped) | — | `200` `NotificationItem[]` | Planned (Phase 5) |
| 31 | `PATCH` | `/notifications/{id}/read` | Cookie | Authenticated (recipient ownership) | Path `id` | `204 No Content` | Planned (Phase 5) |
| 32 | `GET` | `/admin/users` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | Query `search?`, `role?`, `active?` | `200` `AdminUser[]` | **Implemented (Phase 2)** |
| 32b | `GET` | `/admin/users/{userId}` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | Path `userId` | `200` `AdminUser` | **Implemented (Phase 2)** |
| 32c | `PATCH` | `/admin/users/{userId}/role` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | `{ role }` | `200` `AdminUser` | **Implemented (Phase 2)** |
| 32d | `PATCH` | `/admin/users/{userId}/status` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | `{ active }` | `200` `AdminUser` | **Implemented (Phase 2)** |
| 33 | `GET` | `/admin/audit` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | Query `action?`, `result?`, `actor?`, `page?`, `size?` | `200` `AuditEvent[]` + `X-Total-Count` | **Implemented (Phase 2)** |
| 34 | `GET` | `/admin/scanner-health` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `ScannerHealthItem[]` | **Implemented (Phase 3)** |
| 35 | `POST` | `/admin/scanner-health/update-db` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `ScannerHealthItem[]` | **Implemented (Phase 3)** |
| 36 | `GET` | `/admin/intelligence-health` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `IntelligenceHealthDto[]` | **Implemented (Phase 4)** |
| 37 | `GET` | `/admin/intelligence/history` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `IntelligenceSyncHistoryEntity[]` | **Implemented (Phase 4)** |
| 38 | `POST` | `/admin/intelligence/sync` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | Query `provider?` | `200` `IntelligenceHealthDto[]` | **Implemented (Phase 4)** |

## 3. Contract Inconsistencies & Observations (Preserved Without Silent Changes)

Inspection of the frontend v2.2 source revealed the following contract nuances and bugs to address cleanly in later frontend-integration work:

1. **Query Key Collision (`MiscPages.tsx:71` vs `useBackendStatus.ts:6`)**:
   `AdminPage` (`section === "scanner-health"`) uses `queryKey: ["health"]` for `api.admin.scannerHealth()` (returning an array), colliding with `useBackendStatus()` which also uses `queryKey: ["health"]` for `api.health.check()` (returning `{ status }`). Visiting `/admin/scanner-health` as Admin corrupts both caches. Recommended fix in Phase 2: change `AdminPage` queryKey to `["admin-scanner-health"]`.
2. **Unhandled Rejection on `RegisterPage` (`AuthPages.tsx:55`)**:
   Unlike `LoginPage`, `RegisterPage` lacks a `try/catch` around `api.auth.register(...)`, so `409 Conflict` or `400 Bad Request` responses from the backend will not render an inline alert.
3. **Unauthenticated `ProjectProvider` Query (`providers.tsx:44`)**:
   `ProjectProvider` executes `api.projects.list()` immediately on mount (even on `/`, `/login`), causing a `401` before authentication in backend mode, and defaults `projectId` to `"p1"` instead of the first returned project ID.
4. **`ScanProgressPage` Imports `STAGES` from Mocks (`ScanPages.tsx:10`)**:
   `ScanProgressPage` imports `STAGES` directly from `@/mocks/data` to compute progress percentage, violating the mock-isolation boundary.
5. **Git URL Regex Mismatch (`ProjectPages.tsx:48` vs `ScanPages.tsx:15`)**:
   `NewProjectPage` requires `^https://`, whereas `ScanWizardPage` regex mentions `^git@` alongside `z.string().url()`. Backend enforces `https://` allow-list per `BACKEND_API_CONTRACT.md`.
6. **`remember` Checkbox Unused (`AuthPages.tsx:43`, `springApi.ts:10`)**:
   `LoginPage` collects `remember?: boolean`, but `SpringDeployShieldApi.auth.login(email, password)` sends only `{ email, password }`.
7. **Unwired UI Actions**:
   - `ForgotPage` (`AuthPages.tsx:65`) is local-only state; no `/auth/forgot-password` contract exists.
   - `FindingDetail` ("Add to Remediation Plan") and `RemediationPage` ("Add to plan") currently toggle local React state only; no `POST /projects/{id}/remediations` endpoint exists in `api.ts`.
   - `AdminPage` (`roles`, `system`), `CicdPage`, `SbomPage` export, and `ReportsPage` generate are read-only or disabled pending backend support.
8. **Enum Casing Alignment**:
   Backend Jackson `@JsonValue` serialization must emit exact frontend strings:
   - `Role`: `"Developer"`, `"Security Analyst"`, `"Reviewer"`, `"Administrator"`
   - `Environment`: `"Development"`, `"Testing"`, `"Production"`
   - `RepoType`: `"ZIP"`, `"Local"`, `"Git"`, `"Container"` (note `SourceType` uses `"ZIP" | "GIT"`)
   - `ProjectStatus`: `"Active"`, `"Archived"`
   - `AuditResult`: `"Success"`, `"Denied"`
   - `GraphNodeType` / `GraphRiskLevel` / `GraphEdgeType` / `RemediationState`: lowercase (`"internet"`, `"critical"`, `"depends_on"`, `"prioritized"`)
   - `RemediationEffort`: `"Low"`, `"Medium"`, `"High"`

## Phase 5 Contextual Risk Endpoints (`RiskController`, `/api/v1`)
- `GET /projects/{projectId}/risk`, `GET /projects/{projectId}/risk/summary`, `GET /projects/{projectId}/risk/prioritized`, `GET /projects/{projectId}/risk/history`, `POST /projects/{projectId}/risk/reassess`
- `GET /scans/{scanId}/risk`, `GET /findings/{findingId}/risk`
- `GET /projects/{projectId}/asset-context`, `PUT /projects/{projectId}/asset-context`, `GET /projects/{projectId}/asset-context/history`
- `GET /risk/profiles`, `POST /admin/risk-profiles`, `POST /admin/risk-profiles/{profileId}/activate`
- `GET /risk/analytics`

## Phase 6 Security Relationship Graph Endpoints (`GraphController`, `/api/v1`)
- `GET /projects/{projectId}/security-graph`, `GET /projects/{projectId}/graph`, `GET /scans/{scanId}/security-graph`
- `GET /projects/{projectId}/security-graphs`, `GET /security-graphs/{graphId}`
- `GET /security-graphs/{graphId}/nodes/{nodeId}`, `GET /security-graphs/{graphId}/edges/{edgeId}`
- `GET /security-graphs/{graphId}/paths`, `GET /security-graphs/{graphId}/paths/{pathId}`
- `GET /projects/{projectId}/security-graphs/compare`
- `GET /projects/{projectId}/security-graph/analytics`, `GET /security-graph/analytics`
- `POST /projects/{projectId}/security-graph/regenerate` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)

### Phase 7 Remediation & Simulation APIs
- `GET /api/v1/projects/{projectId}/remediations`
- `GET /api/v1/projects/{projectId}/remediations/recommendations`
- `POST /api/v1/projects/{projectId}/remediations/generate` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `GET /api/v1/findings/{findingId}/remediations`
- `GET /api/v1/remediations/{recommendationId}`
- `GET /api/v1/remediations/{recommendationId}/patch`
- `POST /api/v1/projects/{projectId}/remediation-simulations` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `GET /api/v1/projects/{projectId}/remediation-simulations`
- `GET /api/v1/remediation-simulations/{simulationId}`
- `POST /api/v1/projects/{projectId}/remediation-optimization`
- `POST /api/v1/projects/{projectId}/remediation-plans` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `GET /api/v1/projects/{projectId}/remediation-plans`
- `GET /api/v1/remediation-plans/{planId}`
- `POST /api/v1/remediation-plans/{planId}/items` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `PATCH /api/v1/remediation-plans/{planId}/items/{itemId}` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `POST /api/v1/remediation-plans/{planId}/archive` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `POST /api/v1/remediation-plans/{planId}/verify` (`DEVELOPER`, `SECURITY_ANALYST`, `ADMINISTRATOR`)
- `GET /api/v1/projects/{projectId}/remediations/history`
- `GET /api/v1/projects/{projectId}/remediations/analytics`
- `GET /api/v1/remediations/analytics`

### Phase 8 Policy Engine & Deployment Gate Endpoints
- `GET /api/v1/policy-rule-registry`
- `GET /api/v1/policy-templates`
- `GET /api/v1/policies`, `POST /api/v1/policies`, `GET /api/v1/policies/{policyId}`
- `POST /api/v1/policies/{policyId}/deactivate`, `POST /api/v1/policies/{policyId}/archive`
- `POST /api/v1/policies/{policyId}/versions`, `PATCH /api/v1/policies/{policyId}/versions/{versionId}`
- `POST /api/v1/policies/{policyId}/activate`, `POST /api/v1/policies/{policyId}/versions/{versionId}/restore`
- `GET /api/v1/policies/{policyId}/versions/compare`
- `GET /api/v1/projects/{projectId}/effective-policies`
- `POST /api/v1/projects/{projectId}/policy-evaluations`, `GET /api/v1/projects/{projectId}/policy-evaluations`, `GET /api/v1/policy-evaluations/{evaluationId}`
- `POST /api/v1/projects/{projectId}/policy-simulations`
- `GET /api/v1/projects/{projectId}/deployment-candidates`, `POST /api/v1/projects/{projectId}/deployment-candidates`
- `POST /api/v1/deployment-candidates/{candidateId}/evaluate`, `GET /api/v1/deployment-candidates/{candidateId}/eligibility`
- `POST /api/v1/projects/{projectId}/policy-gates/evaluate`, `POST /api/v1/policy-gates/evaluate`, `GET /api/v1/projects/{projectId}/deployment-decisions`
- `GET /api/v1/policy-exceptions`, `GET /api/v1/projects/{projectId}/policy-exceptions`, `POST /api/v1/policy-exceptions`
- `POST /api/v1/policy-exceptions/{exceptionId}/approve`, `POST /api/v1/policy-exceptions/{exceptionId}/reject`, `POST /api/v1/policy-exceptions/{exceptionId}/revoke`
- `GET /api/v1/policy-reviews`, `GET /api/v1/projects/{projectId}/policy-reviews`, `POST /api/v1/policy-reviews`
- `POST /api/v1/policy-reviews/{reviewId}/approve`, `POST /api/v1/policy-reviews/{reviewId}/reject`, `POST /api/v1/policy-reviews/{reviewId}/revoke`
- `GET /api/v1/policies/analytics`, `GET /api/v1/projects/{projectId}/policies/analytics`

### Phase 9 CI/CD Integration, Webhooks, Machine Gate & Notifications
- **Browser Integration Control Plane (`/api/v1`)**:
  - `GET/POST /api/v1/integrations`, `GET /api/v1/projects/{projectId}/integrations`, `GET/PATCH/DELETE /api/v1/integrations/{integrationId}`, `POST /api/v1/integrations/{integrationId}/enable|disable`, `GET /api/v1/integrations/analytics`
  - `GET/POST /api/v1/integrations/{integrationId}/credentials`, `POST /api/v1/integrations/{integrationId}/credentials/{credentialId}/rotate|revoke`
  - `POST /api/v1/integrations/{integrationId}/webhook-secret`, `GET /api/v1/integrations/{integrationId}/webhook-deliveries`
  - `GET /api/v1/pipeline-executions`, `GET /api/v1/projects/{projectId}/pipeline-executions`, `GET /api/v1/pipeline-executions/{executionId}`, `POST /api/v1/pipeline-executions/{executionId}/cancel`
- **Stateless Machine CI/CD API (`/api/v1/ci/**`)**:
  - `POST /api/v1/ci/pipelines/trigger` (`pipeline:trigger`)
  - `GET /api/v1/ci/pipelines/{executionId}` (`pipeline:read`)
  - `POST /api/v1/ci/pipelines/{executionId}/cancel` (`pipeline:cancel`)
  - `GET /api/v1/ci/pipelines/{executionId}/gate` (`gate:read` | `pipeline:read`)
  - `POST /api/v1/ci/pipelines/{executionId}/revalidate` (`gate:read`, returns authoritative `SOURCE_STAGE_ONLY` continuation allowance)
- **Webhook Receiver (`/api/v1/webhooks/**`)**:
  - `POST /api/v1/webhooks/github/{integrationId}` (HMAC-SHA256 raw-byte verified `ping` and `push`)
- **Notifications (`/api/v1`)**:
  - `GET /api/v1/notifications`, `PATCH /api/v1/notifications/{notificationId}/read`, `POST /api/v1/notifications/read-all`
