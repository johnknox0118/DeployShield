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
| 18 | `PATCH` | `/findings/{id}` | Cookie | `Security Analyst`, `Administrator` (`finding:manage`) + org ownership | `{ status: "OPEN"\|"ACCEPTED"\|"RESOLVED"\|"FALSE_POSITIVE" }` | `200` `Finding` | **Implemented (Phase 3)** |
| 19 | `GET` | `/projects/{id}/sbom` | Cookie | Authenticated + project ownership | Path `id` | `200` `Sbom`: `{ format: "CycloneDX", components: SbomComponent[] }` | **Implemented (Phase 3)** |
| 20 | `GET` | `/projects/{id}/risk` | Cookie | Authenticated + project ownership | Path `id` | `200` `RiskFactors[]` | Planned (Phase 4) |
| 21 | `GET` | `/projects/{id}/graph` | Cookie | Authenticated + project ownership | Path `id` | `200` `SecurityGraph`: `{ nodes[], edges[] }` | Planned (Phase 4) |
| 22 | `GET` | `/dashboard` | Cookie | Authenticated (org-scoped) | — | `200` `DashboardData` | Planned (Phase 4) |
| 23 | `GET` | `/projects/{id}/history` | Cookie | Authenticated + project ownership | Path `id` | `200` `VersionEntry[]` | Planned (Phase 4) |
| 24 | `GET` | `/projects/{id}/remediations` | Cookie | Authenticated + project ownership | Path `id` | `200` `RemediationAction[]` | Planned (Phase 4) |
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
| 34 | `GET` | `/admin/scanner-health` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `ScannerHealthItem[]` | **Implemented (Phase 3 live worker/DB telemetry)** |
| 35 | `POST` | `/admin/scanner-health/update-db` | Cookie | `Administrator` (`ROLE_ADMINISTRATOR`) | — | `200` `ScannerHealthItem[]` | **Implemented (Phase 3 controlled DB update)** |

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
