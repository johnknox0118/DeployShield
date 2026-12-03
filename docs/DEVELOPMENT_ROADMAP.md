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

## Phase 3: Sandboxed Scanners, SSE Streaming, Findings & SBOM
- Integrate Trivy (vulnerability, misconfiguration, secret, CycloneDX SBOM) via isolated CLI/worker execution (no Docker socket exposure, no `docker build`)
- Implement `POST /api/v1/scans`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `POST /api/v1/scans/{id}/cancel`
- Implement real `GET /api/v1/scans/{id}/events` SSE stream (`SseEmitter`) with cookie auth and terminal event closure
- Persist normalized `findings` and `sbom_components`; expose `/findings` (`GET`, `PATCH`) and `/projects/{id}/sbom`
- Implement real `/api/v1/admin/scanner-health` reporting actual Trivy availability & version

## Phase 4: Context-Aware Risk Intelligence, Security Graph & Remediation
- Build Security Graph construction (`nodes` & `edges`) linking internet/endpoints, services, containers, dependencies, secrets, identities, databases, and findings
- Implement contextual risk scoring (`baseRisk`, `exposure`, `privilege`, `sensitivity`, `environment`, `fixAvailability`, `policyImportance`) with explainable factors
- Implement `/projects/{id}/risk`, `/projects/{id}/graph`, `/dashboard`, `/projects/{id}/history`, and `/projects/{id}/remediations`

## Phase 5: Policy Gates, Reports, Notifications & Production Hardening
- Implement `/policies` (`GET`, `PATCH`) and `/policy-gates/evaluate` (`PASS`/`WARN`/`FAIL` with blocking rule evidence)
- Implement `/reports` creation & export (PDF/JSON/CSV), `/notifications`, and CI/CD service-token auth
- Upgrade frontend `react-router-dom` (v7) and `zod` (v4) with full regression testing
- Add real-backend Playwright E2E suite (`VITE_USE_BACKEND=true`) and Testcontainers PostgreSQL CI pipeline
