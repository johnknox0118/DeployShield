# Phase 2 Validation Report

**Date**: 2026-12-03  
**Git Baseline Tag**: `phase-1-baseline` (`8d13ef6`)

## 1. Environment & Database Status

| Component | Status / Version |
|---|---|
| Java JDK | Eclipse Temurin `21.0.13.1` |
| Maven Wrapper | `3.3.2` (Maven `3.9.9`) |
| Docker / Compose | `29.10.1` / `v5.8.1` |
| PostgreSQL 16 (`deployshield` & `deployshield_test`) | `16.16` (`healthy` on port `5432`) |
| Node.js / npm | `v24.18.0` / `11.16.0` (`npm.cmd`) |
| Flyway Migrations (`deployshield` & `deployshield_test`) | `V1` (`initial schema`) + `V2` (`phase2 project sources and inventory`) applied (`success = t`) |

## 2. Automated Test Suite Results

| Suite | Command | Result |
|---|---|---|
| Backend Unit & PostgreSQL Integration | `.\mvnw.cmd test` (with `TEST_DB_PASSWORD` targeting `deployshield_test`) | **PASS: 29/29** (`AdminBootstrapRunnerTest` 2, `AdminServiceTest` 2, `AuthServiceTest` 3, `SecurityContractTest` 6, `HealthControllerTest` 2, `GitSourceIngestionServiceTest` 1, `GitUrlAndSsrfValidatorTest` 4, `Phase2PostgresIntegrationTest` 1, `ProjectAccessGuardTest` 1, `SourceInventoryServiceTest` 1, `SourceStorageServiceTest` 1, `ZipSourceIngestionSecurityTest` 5) |
| Frontend TypeScript | `npm.cmd run typecheck` | **PASS** (exit code 0) |
| Frontend Unit & Contract Tests | `npm.cmd test` (`vitest run`) | **PASS: 4 files, 41/41 tests** |
| Frontend Production Build | `npm.cmd run build` | **PASS** (exit code 0) |
| Frontend Playwright E2E (Demo Mode) | `$env:PW_CHROMIUM_PATH="C:\Program Files\Google\Chrome\Application\chrome.exe"; npm.cmd run e2e` | **PASS: 22/22** (`flow.spec.ts` 6, `interactions.spec.ts` 9, `audit.spec.ts` 5, `phase2.spec.ts` 2) |

## 3. Live End-to-End Runtime Verification (`VITE_USE_BACKEND=true`)

Verified in real headless Chrome (`http://localhost:5173`) against Spring Boot `3.4.3` (`http://localhost:8080`) and PostgreSQL `16.16`:

- **Project CRUD & Persistence Across Restart**: Registered a Developer user, created project `p2-live-1796236630226` with description, verified reload persistence, edited description via UI modal, **restarted Spring Boot**, and confirmed project + attached ZIP/Git sources remained persisted in PostgreSQL, then deleted project cleanly.
- **ZIP Upload & File Inventory**: Uploaded a `.zip` built from `test-projects/mixed-project/`; confirmed `READY` status, `8` inventoried files across `CONTAINER`, `DEPENDENCY`, `CI_CD`, `IAC`, `ENV_CONFIG`, and `SBOM` categories, SHA-256 digest persistence, and UI rejection of an invalid `.zip` (`Uploaded file is not a valid ZIP archive.`).
- **Public HTTPS Git Import**: Imported `https://github.com/octocat/Hello-World` via UI; confirmed `READY` status, `commitSha` recorded, and `SOURCE_IMPORT_COMPLETED` audit event persisted. SSRF checks verified via `GitUrlAndSsrfValidatorTest` and `Phase2PostgresIntegrationTest` (`IP_LITERAL_FORBIDDEN` for `169.254.169.254`).
- **Organization Isolation & RBAC**: Verified in `Phase2PostgresIntegrationTest` against PostgreSQL (`Org A` vs `Org B` cross-tenant `403`, `Reviewer` project creation `403`, `Developer` project deletion `403`, `Developer` admin routes `403`, cross-org admin user mutation `404`).
- **Admin & Audit UI**: Signed in with explicitly bootstrapped admin (`admin@deployshield.local`), verified `/admin/users` (no password hashes exposed), `/admin/audit` filtering (`SOURCE_UPLOAD_COMPLETED`, `SOURCE_IMPORT_COMPLETED`), and `/admin/scanner-health` (`Not connected`).
- **Scan Disabled Guard**: Verified `/app/scans/new` in backend mode keeps `"Scan available in Phase 3"` disabled and emits zero fake scan results.

## 4. Dependency Security Findings (`npm audit --omit=dev`)

- `react-router` / `react-router-dom` `6.30.6` (4 advisories: `GHSA-wrjc-x8rr-h8h6`, `GHSA-337j-9hxr-rhxg`, `GHSA-7m2v-44vx-v55w`, `GHSA-x8j4-g9rr-8j87`; major upgrade `7.18.7`).
- `zod` `3.25.76` (1 advisory: `GHSA-mrhx-c7xc-m3w5`; major upgrade `4.6.7`).
- Exposure remains low/negligible in DeployShield (client-side SPA only, static/internal ID routes, scalar-only Zod schemas); major upgrades remain isolated and scheduled after Phase 2 to avoid breaking changes without dedicated migration testing.
