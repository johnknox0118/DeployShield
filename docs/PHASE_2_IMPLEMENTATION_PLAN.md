# DeployShield Phase 2 Implementation Plan

## 1. Existing Implementation Status (Phase 1 Baseline)

### Backend (`backend/src/main/java/com/deployshield/`)
- **Implemented & Verified**:
  - `common`: `BaseEntity`, `Environment`, `ApiErrorResponse` (`{ code, message, fieldErrors }`), domain exceptions, `GlobalExceptionHandler`, `HealthController` (`GET /api/v1/health`).
  - `config`: `SecurityConfig` (`HttpSessionSecurityContextRepository`, `BCryptPasswordEncoder(12)`, `CookieCsrfTokenRepository.withHttpOnlyFalse()`, `SpaCsrfTokenRequestHandler`, `CsrfCookieFilter`, explicit credentialed CORS, `/api/v1/admin/**` → `ROLE_ADMINISTRATOR`), `RestAuthenticationEntryPoint`, `RestAccessDeniedHandler`, `OpenApiConfig`.
  - `organization`: `Organization`, `OrganizationRepository`, `OrganizationService`.
  - `user`: `User`, `Role` (`Developer`, `Security Analyst`, `Reviewer`, `Administrator`), `UserRepository`.
  - `auth`: `AuthController` (`/api/v1/auth/{login,register,me,logout}`), `AuthService` (with committed `TransactionTemplate` before `REQUIRES_NEW` audit logging), `DeployShieldPrincipal`, `DeployShieldUserDetailsService`.
  - `audit`: `AuditEvent`, `AuditResult`, `AuditEventRepository`, `AuditService`.
  - `project`: `Project`, `ProjectSource`, enums (`RepoType`, `ProjectStatus`, `SourceType`, `SourceStatus`), `ProjectRepository`, `ProjectSourceRepository`, `ProjectAccessGuard` (`@projectAccess.canAccess(#projectId, authentication)`).
- **Schema-only (`V1__initial_schema.sql`)**:
  - `projects`, `project_sources`, `scans`, `findings`, `sbom_components`, `risk_assessments`, `graph_nodes`, `graph_edges`, `remediation_actions`, `policies`, `gate_evaluations`, `reports`, `notifications`, `audit_events`.
- **Missing for Phase 2**:
  - Project CRUD, archiving/deletion, and project source listing/detail/deletion APIs.
  - Managed filesystem storage (`storage/temporary/`, `storage/sources/{orgId}/{projectId}/{sourceId}/`) and cleanup.
  - Secure ZIP upload & streaming extraction (`POST /api/v1/projects/{projectId}/uploads`) with full traversal/bomb/symlink/collision defenses.
  - SSRF-safe public HTTPS Git repository intake (`POST /api/v1/projects/{projectId}/repository`).
  - Static source file inventory & classification (`source_files` table + service).
  - Real admin endpoints (`/api/v1/admin/users`, role/status updates, `/api/v1/admin/audit`, `/api/v1/admin/scanner-health`), plus explicit admin bootstrap config (no default passwords).

### Frontend (`src/`)
- **Ready**: `SpringDeployShieldApi`, `http/client.ts` (cookie + CSRF + `{code,message,fieldErrors}`), `AuthPages.tsx`, `providers.tsx`, `ProjectPages.tsx` (create/list/overview), `ScanPages.tsx` (ZIP/Git attach UI), `MiscPages.tsx` (`AdminPage`, `AuditPage`).
- **Required Phase 2 Frontend Updates**:
  - Wire project edit, archive/delete, source list/details/delete, and static file inventory view on `ProjectOverviewPage` / `ProjectPages.tsx` without breaking demo mode or glassmorphism UI.
  - Wire admin user role/status management and audit filtering on `AdminPage` / `AuditPage`.
  - Keep scan execution disabled/informative in backend mode on `ScanWizardPage` until Phase 3 scanner engine exists.
  - Clear user-scoped caches cleanly on sign-out and avoid stale cross-user project data.

---

## 2. API Contract Mapping (Frontend Source of Truth)

| Method | Path | Role / Auth | Request | Response |
|---|---|---|---|---|
| `GET` | `/api/v1/projects` | Authenticated (org-scoped) | Optional `search`, `environment`, `gate`, `status`, `page`, `size` | `Project[]` |
| `POST` | `/api/v1/projects` | `Developer`, `Security Analyst`, `Administrator` | `{ name, environment, repoType, technology, description? }` | `201 Project` |
| `GET` | `/api/v1/projects/{projectId}` | Org ownership | — | `200 Project` |
| `PATCH` | `/api/v1/projects/{projectId}` | `Developer`+, org ownership | `{ name?, description?, environment?, technology?, status? }` | `200 Project` |
| `DELETE` | `/api/v1/projects/{projectId}` | `Security Analyst`, `Administrator`, org ownership | — | `204 No Content` |
| `GET` | `/api/v1/projects/{projectId}/sources` | Org ownership | — | `200 ProjectSource[]` |
| `GET` | `/api/v1/projects/{projectId}/sources/{sourceId}` | Org ownership | — | `200 ProjectSource` |
| `GET` | `/api/v1/projects/{projectId}/sources/{sourceId}/files` | Org ownership | Optional `category` | `200 SourceFileItem[]` |
| `DELETE` | `/api/v1/projects/{projectId}/sources/{sourceId}` | `Developer`+, org ownership | — | `204 No Content` |
| `POST` | `/api/v1/projects/{projectId}/uploads` | `Developer`+, org ownership | `multipart/form-data` (`file`) | `201 ProjectSourceResponse` |
| `POST` | `/api/v1/projects/{projectId}/repository` | `Developer`+, org ownership | `{ repositoryUrl }` | `201 ProjectSourceResponse` |
| `GET` | `/api/v1/admin/users` | `Administrator` (org-scoped) | Optional `search`, `role`, `active` | `200 AdminUser[]` |
| `PATCH` | `/api/v1/admin/users/{userId}/role` | `Administrator` (org-scoped) | `{ role }` | `200 AdminUser` |
| `PATCH` | `/api/v1/admin/users/{userId}/status` | `Administrator` (org-scoped) | `{ active }` | `200 AdminUser` |
| `GET` | `/api/v1/admin/audit` | `Administrator` (org-scoped) | Optional `action`, `result`, `actor`, `page`, `size` | `200 AuditEvent[]` |
| `GET` | `/api/v1/admin/scanner-health` | `Administrator` | — | `200 [{ name, status: "Not connected" }]` |

### Contract Inconsistency Decisions (Smallest Compatible Adjustments)
1. **`Project.latestScan` & `Project.updatedAt`**: Frontend types expect date/timestamp strings (`"YYYY-MM-DD"` or ISO-8601); backend serializes ISO-8601 date/timestamp strings (`updatedAt` as `YYYY-MM-DD` or ISO-8601 compatible with UI display).
2. **`Project.description` & `Project.sourceCount`**: Added as optional fields on `Project` (`description?: string`, `sourceCount?: number`) so existing consumers and demo data remain 100% valid.
3. **`ProjectSource` extended metadata**: Added optional `commitSha?`, `fileCount?`, `lifecycleState?`, `failureReason?` while preserving `id`, `projectId`, `type` (`"ZIP" | "GIT"`), `label`, `sizeBytes?`, `status` (`"RECEIVED" | "READY" | "REJECTED"`), `createdAt`. Never exposes internal storage paths.
4. **Pagination**: `GET /projects` and `GET /admin/audit` return JSON arrays matching `SpringDeployShieldApi` (`Project[]`, `AuditEvent[]`) and also support optional `page`/`size` query parameters + `X-Total-Count` response header.

---

## 3. Database Changes (`V2__phase2_project_sources_and_inventory.sql`)

- Never modify `V1__initial_schema.sql`.
- Alter `projects`: add `description VARCHAR(500)`.
- Alter `project_sources`: add `created_by_user_id` (FK `users`), `original_filename`, `repository_url`, `commit_sha`, `file_count`, `extracted_size_bytes`, `storage_key`, `lifecycle_state` (`PENDING|PROCESSING|READY|FAILED|DELETING`), `failure_reason`.
- Create `source_files` table (`id`, `source_id` FK cascade, `project_id` FK cascade, `relative_path`, `file_name`, `file_extension`, `category`, `size_bytes`, `sha256_digest`, `created_at`, `updated_at`) with unique `(source_id, relative_path)` and index on `(source_id, category)`.
- Alter `audit_events`: add `target_resource_id UUID`, `correlation_id VARCHAR(64)`, `metadata_json TEXT`.

---

## 4. Security Requirements

- **Authorization**: Organization boundary enforced on every project/source/admin query; method-level `@PreAuthorize` matching `src/app/permissions.ts` (`Developer`, `Security Analyst`, `Reviewer`, `Administrator`).
- **ZIP Intake**: Streaming extraction with Apache Commons Compress / `ZipInputStream`, checking actual read bytes (not just declared sizes): max upload `50 MB`, max extracted `250 MB`, max `5,000` files, max `25 MB` per file, max depth `20`, max compression ratio guard, zip-slip / UNC / drive-letter / absolute path rejection, symlink & special entry rejection, nested archive rejection, Windows case-insensitive collision rejection, reserved filename checks, cleanup on failure.
- **Git Intake**: JGit shallow (`depth=1`) public `https://` clone with custom `HttpConnectionFactory` / `SocketFactory` performing connection-time DNS resolution + pinning validated non-private IPv4/IPv6 addresses (blocking loopback, RFC1918, link-local/IMDS `169.254.169.254`, ULA `fc00::/7`, IPv4-mapped IPv6, CGNAT), exact host allowlist (`github.com`, `gitlab.com`), redirect validation, no credentials/submodules/hooks/LFS/shell execution, copying clean regular files to managed storage and deleting `.git`.
- **Storage**: Configured via `DEPLOYSHIELD_STORAGE_ROOT` (outside web/public dirs), generated UUID hierarchy `sources/{orgId}/{projectId}/{sourceId}/`, bounded total disk usage & concurrent import semaphore, explicit DB + filesystem cleanup on failure/deletion.
- **Admin**: Explicitly configured optional bootstrap admin (`DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL` / `DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD` — never hardcoded defaults), protection against self-escalation, cross-org admin, and demoting/disabling the last active administrator.

---

## 5. Implementation Order

1. **Stage 2**: Baseline verification & clean Phase 1 Git checkpoint (excluding `.env` / secrets).
2. **Stage 3**: Flyway `V2` migration + JPA entities (`Project`, `ProjectSource`, `SourceFile`, `AuditEvent`).
3. **Stage 4**: Project management APIs (`ProjectController`, `ProjectService`, DTOs, ownership & RBAC checks).
4. **Stage 8**: `SourceStorageService` (managed paths, concurrency semaphore, cleanup, disk quota).
5. **Stage 7**: `SourceInventoryService` (static file classifier, SHA-256, bounded safe parsing).
6. **Stage 5**: `ZipSourceIngestionService` + `ProjectSourceController` upload endpoint.
7. **Stage 6**: `GitSourceIngestionService` (JGit + SSRF-hardened `HttpConnectionFactory`) + repository endpoint.
8. **Stage 9 & 10**: `AdminController` / `AdminService` + explicit admin bootstrap + extended `AuditService`.
9. **Stage 11**: Frontend integration (`ProjectPages`, `ScanPages`, `MiscPages`, `springApi`, `mockApi`, `providers`).
10. **Stage 12–16**: Dependency audit, synthetic `test-projects/` fixtures, PostgreSQL-backed backend tests, frontend unit + Playwright tests, live verification, and Phase 2 docs.

---

## 6. Testing Strategy & Known Limitations

- **Backend**: JUnit 5 + Mockito unit tests for ZIP security fixtures (slip, bomb, symlink, depth, collision, nested archive), Git SSRF validation (IPv4/IPv6/loopback/metadata/redirect/host allowlist), storage cleanup, and PostgreSQL integration tests running real Flyway migrations and DB constraints against an isolated test DB (`deployshield_test`).
- **Frontend**: Vitest unit/contract tests + Playwright E2E in both demo mode and real backend mode (`VITE_USE_BACKEND=true`).
- **Known Scope Boundaries**: Vulnerability scanning (Trivy), SSE scan execution, contextual risk scoring, graph generation, and policy gate evaluation remain deferred to Phases 3–5. Private Git credentials, SSH Git URLs, local folder upload, and container image scanning remain disabled in Phase 2.
