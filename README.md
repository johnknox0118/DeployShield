# DeployShield Frontend (demo build)

React + TypeScript + Vite + Tailwind + React Router + TanStack Query + RHF/Zod + Recharts + Cytoscape.js.

> **All security data is MOCK data.** No scanner or backend is connected; no real scan ever occurs.

## Run
```bash
npm install
npm run dev        # http://localhost:5173  → "Enter Demo Workspace"
npm run typecheck && npm test
npx playwright install && npm run e2e
```

## Architecture
- `src/services/adapters/api.ts` — `DeployShieldApi` contract. `MockDeployShieldApi` (`src/mocks`) drives demo mode; `SpringDeployShieldApi` calls `/api/v1/*` and a real SSE client.
- `src/services/adapters/index.ts` is the only place an implementation is chosen (`VITE_USE_BACKEND=true` for Spring). Pages never import mocks.
- Mock scan events (`SCAN_STARTED … SCAN_COMPLETED`) are simulated in the mock adapter and labelled "Mock stream".
- Permissions (`src/app/permissions.ts`) are UX only; the backend must enforce authorization.

## Routes
Public: `/ /features /docs /about /login /register /forgot-password`. App: `/app/*` (dashboard, projects, scans, findings, graph, risk, sbom, dependencies, remediation, policies, policy-gates, cicd, reports, notifications, history, audit, settings). Admin: `/admin/*` (Administrator only; demo login is Security Analyst — switch role in `DemoButton` to see admin).

## Phase 2, Phase 3 & Phase 4 Backend & Intelligence Platform
- PostgreSQL 16 via Docker Compose: `cp .env.example .env` (set `POSTGRES_PASSWORD`), then `docker compose up -d --wait`.
- Spring Boot backend (`backend/`): Java 21 + Maven Wrapper (`.\mvnw.cmd test`, `.\mvnw.cmd spring-boot:run`) implementing auth/CSRF/CORS, Flyway `V1`–`V4`, isolated multi-tenant registration, project CRUD, safe ZIP upload, SSRF-hardened public HTTPS Git import, static source file inventory, out-of-process `scanner-runner` (`deployshield-scanner-runner.jar`) driving isolated Trivy `0.77.0` containers, built-in static rules, secret redaction, authenticated SSE progress streams, CycloneDX SBOM analysis, JGraphT/Cytoscape software dependency graphs, PURL/coordinate vulnerability correlation, CVE intelligence enrichment (CISA KEV, FIRST EPSS, NIST NVD, OSV.dev), governed finding review workflow, deterministic cross-scan comparison, and live PostgreSQL analytics.
- See [docs/PHASE_4_VALIDATION.md](docs/PHASE_4_VALIDATION.md), [docs/VULNERABILITY_INTELLIGENCE_ARCHITECTURE.md](docs/VULNERABILITY_INTELLIGENCE_ARCHITECTURE.md), [docs/SBOM_ANALYSIS_ARCHITECTURE.md](docs/SBOM_ANALYSIS_ARCHITECTURE.md), [docs/DEPENDENCY_GRAPH_DESIGN.md](docs/DEPENDENCY_GRAPH_DESIGN.md), [docs/SCAN_COMPARISON_DESIGN.md](docs/SCAN_COMPARISON_DESIGN.md), and [docs/FINDING_REVIEW_WORKFLOW.md](docs/FINDING_REVIEW_WORKFLOW.md).


## Premium UI upgrade (Cyber Glass)
- Design tokens: `src/design/tokens.css`, motion tokens `src/design/motion.ts`. Glass surfaces have a solid fallback when `backdrop-filter` is unsupported; dense content (tables, evidence, drawers) uses the stronger-opacity `glass-strong`.
- `src/components/{glass,motion,effects}`; `MotionConfig reducedMotion="user"` wraps the app, plus the CSS `prefers-reduced-motion` block.
- `src/components/three/*`: one lazy R3F canvas on the landing page only (dpr 1–1.5, renders continuously only while visible and motion is allowed, static SVG fallback for no WebGL / reduced motion / load failure). The app routes do not load Three.js.
- `src/components/ui` is split into focused files behind a barrel (`index.ts`); existing imports are unchanged.
- `ResponsiveData`: table on md+, card list on mobile (Findings, Projects, Scans, Audit, Reports, SBOM).
- Graph: Topology / Risk Path / Dependency / Exposure modes, search, type and risk filters, focus, reset, "why is this risky?" and a relationships fallback table.
- Not implemented: graph mini-map.

## Spring Boot contract (frontend expectations)
All paths are under `VITE_API_BASE_URL` (default `/api/v1`). Select the adapter with `VITE_USE_BACKEND=true`.

**Authentication** — preferred model: an `HttpOnly; Secure; SameSite` cookie (server session or cookie-held token). The frontend sends `credentials: "include"` and **never stores access tokens in localStorage/sessionStorage**.
- `POST /auth/login` `{email,password}` → `AuthUser` · `POST /auth/register` · `GET /auth/me` → `AuthUser` or **401** (treated as "signed out", not an error) · `POST /auth/logout` (clears the cookie/session).
- **CSRF**: cookie-authenticated state-changing requests (POST/PUT/PATCH/DELETE) need CSRF protection. The client echoes a readable `XSRF-TOKEN` cookie as `X-XSRF-TOKEN` (Spring `CookieCsrfTokenRepository.withHttpOnlyFalse()`). Configure CORS (`allowCredentials`) and CSRF on the backend.

**Project sources** (ZIP and Git only in v1)
- `POST /projects/{id}/uploads` — `multipart/form-data`, part `file`. The client never sets `Content-Type` for FormData.
- `POST /projects/{id}/repository` — JSON `{ "repositoryUrl": "https://…" }`.
- Both return `{ "source": { id, projectId, type: "ZIP"|"GIT", label, sizeBytes?, status: "RECEIVED"|"READY"|"REJECTED", createdAt }, "message"? }`.
- `POST /scans` — `{ projectId, sourceId, scanners[], environment, policyProfile }`. Local folder and container image are shown as "Coming after backend support" and cannot start a scan.

**Health** — `GET /health` → `{ "status": "UP"|"DOWN"|"DEGRADED", "version"?, "checkedAt"? }`. UI states: Demo mode, Backend checking, Backend connected (only after `UP`), Backend unavailable.

**Errors** — `{ "code": "ERROR_CODE", "message": "…", "fieldErrors": { "field": "msg" } }`. Non-JSON bodies fall back to `status statusText`. Stack traces are never rendered; backend text is rendered as escaped text only.

**Authorization** — UI guards (`can()`) are UX only. The backend must enforce RBAC on every endpoint, in particular `GET /admin/**` (`/admin/audit`, `/admin/users`, `/admin/scanner-health`). `/app/audit` redirects to `/app/history`; the system audit log lives at `/admin/audit` (requires `admin:view`).

## Validation (v2.2)
```bash
npm ci && npm run typecheck && npm test && npm run build
npx playwright install chromium && npm run e2e     # 20 tests: flow (A–F), interactions, audit (routes/overflow/theme)
```
If the Playwright CDN is blocked, point `PW_CHROMIUM_PATH` at any Chromium binary. See `docs/FRONTEND_VALIDATION.md`, `docs/BACKEND_API_CONTRACT.md`, `docs/KNOWN_LIMITATIONS.md`, `docs/FRONTEND_FREEZE_REPORT.md`.

## Phase 5 Contextual Risk Intelligence Highlights
- Implemented **DCRS v1.0** deterministic contextual risk prioritization engine (`com.deployshield.risk`), persisting immutable evaluation runs, finding risk assessments (`[lowerBound, upperBound]` uncertainty intervals + evidence coverage %), factor breakdowns, static deployment evidence, and authorized asset contexts in PostgreSQL (`Flyway V5`).
- Reproducible Phase 5 validation & benchmark report: `docs/PHASE_5_VALIDATION.md`, baseline comparison: `docs/BASELINE_COMPARISON_REPORT.md`.

## Phase 6 Evidence-Based Security Relationship Graph & Path Intelligence
- Implemented **`srg-v1.0` / `pp-v1.0`** (`com.deployshield.graph`, `Flyway V6`) uniting static deployment topology (`Dockerfile`, Compose, Kubernetes), CycloneDX SBOM attribution, and DCRS assessments into immutable PostgreSQL graph snapshots with JGraphT bounded traversal (`MAX_DEPTH=7`, `MAX_PATHS=50`, `MAX_TIME_MS=1500`).
- Added live `BackendSecurityGraphView.tsx`, Cytoscape dashed uncertainty styling, Potential Path Explorer, Node/Edge Evidence Drawers, immutable snapshot comparison, and Dashboard Graph Analytics cards.
- Validation, evaluation & scale reports: [docs/PHASE_6_VALIDATION.md](docs/PHASE_6_VALIDATION.md), [docs/SECURITY_GRAPH_ARCHITECTURE.md](docs/SECURITY_GRAPH_ARCHITECTURE.md), [docs/GRAPH_RESEARCH_EVALUATION.md](docs/GRAPH_RESEARCH_EVALUATION.md), and [docs/GRAPH_PERFORMANCE_REPORT.md](docs/GRAPH_PERFORMANCE_REPORT.md).

## Phase 7 Intelligent Remediation, What-If Risk Simulation & Planning
- Implemented **`rk-v1.0` / `rp-v1.0` / `sim-dcrs-v1.0` / `bounded-greedy-marginal-v1.0`** (`com.deployshield.remediation`, `Flyway V7`, 13 tables) linking offline Trivy/advisory fixes, CycloneDX dependencies, read-only unified config diffs, redacted secret revocation guidance, isolated DCRS + JGraphT what-if simulations, bounded optimization (`MAX_CANDIDATE_ACTIONS=60`, `MAX_SIMULATIONS=120`, `MAX_TIME_MS=2000`), remediation plans, and rescan verification guards (`INCONCLUSIVE` on missing files / narrowed scanner scope, `MANUAL_VERIFICATION_REQUIRED` for secret revocation).
- Added live `BackendRemediationView.tsx`, `FindingsPage.tsx` remediation preview links, and `DashboardPage.tsx` `Remediation & Impact` analytics (`Projected ΔRisk` vs `Verified ΔRisk`).
- Documentation & reports: [docs/PHASE_7_VALIDATION.md](docs/PHASE_7_VALIDATION.md), [docs/REMEDIATION_ARCHITECTURE.md](docs/REMEDIATION_ARCHITECTURE.md), [docs/REMEDIATION_RESEARCH_EVALUATION.md](docs/REMEDIATION_RESEARCH_EVALUATION.md), and [docs/REMEDIATION_PERFORMANCE_REPORT.md](docs/REMEDIATION_PERFORMANCE_REPORT.md).

## Phase 8: Context-Aware Policy Engine & Automated Deployment Risk Prevention (Completed)
- Implemented **`gate-v1.0` / `pr-v1.0`** (`com.deployshield.policy`, `Flyway V8`, 16 tables) supporting 31 typed rules, 9 starter baselines, immutable activated versions, non-weakening `ORGANIZATION -> ENVIRONMENT -> PROJECT` precedence, honest `UNKNOWN` preservation for missing intelligence/DCRS/truncated graphs, source/checksum-bound candidate `PASS`/`BLOCK`/`REVIEW_REQUIRED` decisions, bounded temporary exceptions (1–90 days, self-approval blocked), candidate-bound manual review approvals, isolated dry-run policy simulation, and Phase 7 remediation action linkage.
- Added live `BackendPoliciesView.tsx`, `BackendPolicyGateView.tsx`, and `DashboardPage.tsx` `Deployment Gate & Policy` card (demo mode preserved).
- Documentation & reports: [docs/PHASE_8_VALIDATION.md](docs/PHASE_8_VALIDATION.md), [docs/POLICY_ENGINE_ARCHITECTURE.md](docs/POLICY_ENGINE_ARCHITECTURE.md), [docs/POLICY_RULE_REGISTRY.md](docs/POLICY_RULE_REGISTRY.md), [docs/POLICY_RESEARCH_EVALUATION.md](docs/POLICY_RESEARCH_EVALUATION.md), and [docs/POLICY_PERFORMANCE_REPORT.md](docs/POLICY_PERFORMANCE_REPORT.md).

## Phase 9: Secure CI/CD Integration & Automated Source Gate Enforcement (Completed)
- Implemented stateless machine bearer authentication (`/api/v1/ci/**`, 256-bit hashed tokens `dsp_m_dsc_*`, `MachineScope`), AES-256-GCM encrypted GitHub HMAC-SHA256 webhooks (`/api/v1/webhooks/github/{id}`) with durable delivery deduplication, JGit commit-SHA + ref-reachability verification (`VERIFIED_COMMIT`), bounded async `PipelineJobDispatcher` reusing Phases 3–8 engines, and fail-closed live gate revalidation (`authorizationScope=SOURCE_STAGE_ONLY`).
- Delivered zero-dependency CLI `integrations/ci-client/deployshield-gate.mjs` (`0`, `10`–`17` exit codes), first-class GitHub Actions reusable workflow (`integrations/github-actions/`), GitLab/Jenkins templates (`TEMPLATE_AVAILABLE`), live `NotificationController`, and reconciled `BackendCicdView.tsx` + `NotificationsPage` + Dashboard summary card (demo mode preserved).
- Documentation & reports: [docs/CI_CD_ARCHITECTURE.md](docs/CI_CD_ARCHITECTURE.md), [docs/MACHINE_AUTHENTICATION.md](docs/MACHINE_AUTHENTICATION.md), [docs/WEBHOOK_SECURITY.md](docs/WEBHOOK_SECURITY.md), [docs/PIPELINE_EXECUTION_MODEL.md](docs/PIPELINE_EXECUTION_MODEL.md), [docs/PHASE_9_VALIDATION.md](docs/PHASE_9_VALIDATION.md), and [docs/PHASE_10_HANDOFF.md](docs/PHASE_10_HANDOFF.md).

## Phase 10: Container Artifact Security, Kubernetes Admission Enforcement, Hardening & Deployment (Final Release)
- **Container Artifact & Supply-Chain Integrity (`Flyway V10`)**: SSRF-guarded OCI Distribution v2 client (`OciRegistryClient`) verifying byte-level SHA-256 manifest, config, and layer digests; isolated Trivy `0.77.0` container image scanning & CycloneDX image SBOM + source-vs-image diff inside `scanner-runner` (zero Docker socket / CLI in backend JVM); cryptographic **Cosign** key/keyless signature & signed **SLSA/in-toto provenance** verification bound strictly to immutable SHA-256 digests (`TrustPolicyService`, `SignatureVerificationService`, `ProvenanceVerificationService`).
- **Real Kubernetes `ValidatingAdmissionWebhook` (`admission.k8s.io/v1`)**: Stateless `@Order(0)` cluster-token filter (`dsk8s_*`, `/internal/admission/v1/validate`), inspecting `containers[]`, `initContainers[]`, `ephemeralContainers[]` across Pods/Deployments/StatefulSets/DaemonSets/ReplicaSets/Jobs/CronJobs, enforcing digest pinning, workload hardening (`privileged`, `allowPrivilegeEscalation`, `hostPath`/`docker.sock`, dangerous caps), `ENFORCE`/`AUDIT` modes, `kube-system` safety exemptions, and live `ARTIFACT_DEPLOYMENT` revalidation (`SOURCE_STAGE_ONLY` strictly denied) at `< 40 ms` P95 latency.
- **Enterprise Hardening, Scheduling & Reporting**: Scheduled daily/weekly/cron scans & continuous reassessment invalidation (`ScanScheduleService`, `ContinuousReassessmentService`); downloadable Apache PDFBox PDF, formula-safe CSV, JSON & CycloneDX reports with grounded compliance control mappings (`ReportGenerationService`); `docker-compose.prod.yml` + `scripts/{setup,start,stop,status,test,backup,restore}.ps1`.
- **Frontend Reconciliation**: Added `/app/artifacts`, `/app/artifacts/:artifactId`, `/app/registries`, `/app/clusters`, `/app/admissions`, live PDF/CSV/JSON/CycloneDX report downloads, Dashboard artifact/admission cards, and Settings Schedules tab while preserving Cyber Glass & Demo Mode.
- **Final Documentation & Academic Materials**:
  - [docs/USER_MANUAL.md](docs/USER_MANUAL.md) · [docs/MANUAL_TESTING_GUIDE.md](docs/MANUAL_TESTING_GUIDE.md)
  - [docs/FINAL_RELEASE_READINESS.md](docs/FINAL_RELEASE_READINESS.md) · [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)
  - [docs/PHASE_10_VALIDATION.md](docs/PHASE_10_VALIDATION.md) · [docs/FINAL_PROJECT_VALIDATION.md](docs/FINAL_PROJECT_VALIDATION.md)
  - [docs/FINAL_SECURITY_THREAT_MODEL.md](docs/FINAL_SECURITY_THREAT_MODEL.md) · [docs/FINAL_RESEARCH_EVALUATION.md](docs/FINAL_RESEARCH_EVALUATION.md)
  - [docs/FINAL_PERFORMANCE_BENCHMARKS.md](docs/FINAL_PERFORMANCE_BENCHMARKS.md) · [docs/FINAL_FRONTEND_RECONCILIATION.md](docs/FINAL_FRONTEND_RECONCILIATION.md)
  - [docs/academic/FINAL_PRESENTATION_CONTENT.md](docs/academic/FINAL_PRESENTATION_CONTENT.md) · [docs/academic/VIVA_QUESTIONS.md](docs/academic/VIVA_QUESTIONS.md)
