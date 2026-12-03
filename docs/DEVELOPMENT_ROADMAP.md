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

## Phase 4: Context-Aware Risk Intelligence, Security Graph & Remediation
- Build Security Graph construction (`nodes` & `edges`) linking internet/endpoints, services, containers, dependencies, secrets, identities, databases, and findings
- Implement contextual risk scoring (`baseRisk`, `exposure`, `privilege`, `sensitivity`, `environment`, `fixAvailability`, `policyImportance`) with explainable factors
- Implement `/projects/{id}/risk`, `/projects/{id}/graph`, `/dashboard`, `/projects/{id}/history`, and `/projects/{id}/remediations`

## Phase 5: Policy Gates, Reports, Notifications & Production Hardening
- Implement `/policies` (`GET`, `PATCH`) and `/policy-gates/evaluate` (`PASS`/`WARN`/`FAIL` with blocking rule evidence)
- Implement `/reports` creation & export (PDF/JSON/CSV), `/notifications`, and CI/CD service-token auth
- Upgrade frontend `react-router-dom` (v7) and `zod` (v4) with full regression testing
- Add real-backend Playwright E2E suite (`VITE_USE_BACKEND=true`) and Testcontainers PostgreSQL CI pipeline
