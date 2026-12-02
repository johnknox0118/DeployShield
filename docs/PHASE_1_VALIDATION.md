# Phase 1 Validation Report

**Date**: 2026-12-02  
**Workspace**: `c:\Users\HP\Desktop\final year project`

## 1. Environment Availability Audit (Verified)

| Tool | Required | Status | Observed Version / Details |
|---|---|---|---|
| Java JDK 21 | Backend compilation & runtime | **Installed** | Eclipse Temurin `21.0.13.1` (`JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.10002-hotspot\`) |
| Maven / Wrapper | Backend build | **Verified** | Apache Maven Wrapper `3.3.2` (`backend/mvnw.cmd`) running Apache Maven `3.9.9` |
| Docker Engine | Local PostgreSQL container | **Installed** | `Docker version 29.10.1, build c48360f` |
| Docker Compose | Local database orchestration | **Installed** | `Docker Compose version v5.8.1` |
| PostgreSQL 16 | Primary relational database | **Running (Healthy)** | Container `deployshield-postgres` (`postgres:16-alpine`), PostgreSQL `16.16`, `healthy` on port `5432` |
| Node.js / npm | Frontend build & tests | **Installed** | `node v24.18.0`, `npm 11.16.0` (invoked via `npm.cmd` under PowerShell script policy) |
| Git | Version control | **Installed** | `git version 2.55.0.windows.2` |
| Trivy | Scanner (Phase 3) | **Not installed** | Deferred to Phase 3 isolated scanner integration |

## 2. Database, Flyway & Hibernate Validation

- **PostgreSQL startup**: `docker compose up -d --wait` using `.env` credentials (gitignored, never printed or committed); `docker inspect` confirmed `healthy`.
- **Flyway migration**: Executed `V1__initial_schema.sql` (`installed_rank = 1`, `version = 1`, `description = initial schema`, `success = t`) creating 16 domain tables plus `flyway_schema_history` (17 relations total).
- **Hibernate schema validation**: `spring.jpa.hibernate.ddl-auto: validate` passed against PostgreSQL `16.16` with `open-in-view: false`; Spring Boot `3.4.3` started on port `8080` in `12.148s` (`Started DeployShieldApplication`).

## 3. Live Backend API, Auth, CSRF, RBAC & Audit Verification

Executed against live Spring Boot (`http://localhost:8080/api/v1`) backed by PostgreSQL 16:

| Check | Result |
|---|---|
| `GET /api/v1/health` | **200 OK** `{"status":"UP","version":"0.1.0-phase1","checkedAt":...}` + `XSRF-TOKEN` cookie set |
| `GET /api/v1/auth/me` (unauthenticated) | **401 Unauthorized** `{"code":"UNAUTHENTICATED","message":"Authentication is required."}` |
| `POST /api/v1/auth/register` without `X-XSRF-TOKEN` | **403 Forbidden** `{"code":"ACCESS_DENIED",...}` |
| `POST /api/v1/auth/register` with CSRF | **201 Created** `{id, name, email, role: "Developer", demo: false}` |
| `GET /api/v1/auth/me` (authenticated session) | **200 OK** returning registered user |
| `GET /api/v1/admin/users` as `Developer` | **403 Forbidden** `{"code":"ACCESS_DENIED",...}` |
| `POST /api/v1/auth/logout` | **204 No Content**; subsequent `GET /api/v1/auth/me` returns **401 Unauthorized** |
| `POST /api/v1/auth/login` (wrong password) | **401 Unauthorized** `{"code":"UNAUTHENTICATED",...}` |
| `POST /api/v1/auth/login` (valid password) | **200 OK** + `Set-Cookie: DS_SESSION=...; HttpOnly` |
| `POST /api/v1/auth/register` (duplicate email) | **409 Conflict** `{"code":"EMAIL_IN_USE","message":"An account with this email already exists."}` |
| `OPTIONS /api/v1/health` (`Origin: http://localhost:5173`) | **200 OK**, `Access-Control-Allow-Origin: http://localhost:5173`, `Access-Control-Allow-Credentials: true` |
| `audit_events` PostgreSQL table | Verified persisted rows for `AUTH_REGISTER`, `GET /api/v1/admin/users` (`DENIED`), `AUTH_LOGOUT`, `AUTH_LOGIN` (`DENIED` & `SUCCESS`) |

## 4. Live Frontend ↔ Backend Browser Verification (`VITE_USE_BACKEND=true`)

Executed in headless Google Chrome via Playwright against Vite (`http://localhost:5173`) proxying `/api` to Spring Boot (`http://localhost:8080`):

- `/login`: Demo workspace button hidden (`count = 0`), keeping demo mode isolated from backend mode.
- `/register`: Real registration succeeded and navigated to `/app/dashboard`; header status indicator reported `data-status="connected"` (`Backend connected`).
- `/app/settings` → `Backend` tab: Displayed `Backend (Spring adapter)`, `/api/v1`, `Backend connected`, and live `Last health check` ISO-8601 timestamp.
- Page reload on `/app/settings`: Session persisted via `HttpOnly` `DS_SESSION` cookie and `GET /api/v1/auth/me`; `sessionStorage` was empty and `localStorage` held only `ds-theme` (no tokens in Web Storage).
- Sign-out and real `/login` succeeded; duplicate registration displayed `role="alert"` (`An account with this email already exists.`).

## 5. Defects Identified & Fixed During Phase 1 Validation

1. **Backend `AuthService.register` / `audit_events` FK ordering**: `AuditService.record` (`Propagation.REQUIRES_NEW`) ran inside `AuthService.register`'s open transaction before the newly created `Organization` and `User` committed, causing `audit_events_organization_id_fkey` violations. Fixed by committing user/organization persistence inside `TransactionTemplate` prior to saving the `SecurityContext` and writing the `REQUIRES_NEW` audit event, and guarding `RestAccessDeniedHandler` audit writes against masking `403` JSON responses.
2. **Frontend `AdminPage` cache collision (`src/features/settings/MiscPages.tsx`)**: Changed `scannerHealth` `queryKey` from `["health"]` to `["admin-scanner-health"]` so it cannot overwrite `useBackendStatus()`.
3. **Frontend `RegisterPage` error handling (`src/features/auth/AuthPages.tsx`)**: Added `try/catch` and `role="alert"` display for backend registration failures (e.g. `409 Conflict`).
4. **Frontend `ProjectProvider` auth gating (`src/app/providers.tsx`)**: Gated `/projects` fetch on `mode === "demo" || !!user` to prevent unauthenticated `401` requests on public routes, and synced default `projectId` to the first returned project ID.
5. **Playwright Chrome `/favicon.ico` 404 (`e2e/audit.spec.ts:11`)**: Trace inspection confirmed the single console `404` was Chrome requesting `http://localhost:5173/favicon.ico`. Added `public/favicon.svg` and `<link rel="icon" type="image/svg+xml" href="/favicon.svg" />` in `index.html`.

## 6. Post-Fix Regression Suite Results

| Suite | Command | Result |
|---|---|---|
| Backend Unit & Security Contract | `.\mvnw.cmd test` | **PASS: 12/12** (`AuthServiceTest` 3, `SecurityContractTest` 6, `HealthControllerTest` 2, `ProjectAccessGuardTest` 1) |
| Frontend TypeScript | `npm.cmd run typecheck` | **PASS** (exit code 0) |
| Frontend Unit Tests | `npm.cmd test` (`vitest run`) | **PASS: 4 files, 40/40 tests** (including 3 new regression tests for Phase 1 fixes) |
| Frontend Production Build | `npm.cmd run build` | **PASS** (exit code 0) |
| Frontend E2E (Local Chrome) | `$env:PW_CHROMIUM_PATH="C:\Program Files\Google\Chrome\Application\chrome.exe"; npm.cmd run e2e` | **PASS: 20/20** (`flow.spec.ts` 6/6, `interactions.spec.ts` 9/9, `audit.spec.ts` 5/5) |

## 7. Phase 1 Verdict

**PHASE 1 COMPLETE: YES** — All Phase 1 acceptance criteria are satisfied and verified at runtime.
