# DeployShield

**Context-Aware Container Security and Automated Deployment Risk Prevention Platform for DevSecOps Environments**

DeployShield is an end-to-end 10-phase DevSecOps security platform combining static source analysis, isolated Trivy `0.77.0` scanning, vulnerability intelligence enrichment, deterministic contextual risk scoring (`DCRS v1.0`), evidence-based security relationship graphs, bounded remediation simulation, non-weakening policy gates, fail-closed CI/CD pipeline integration, OCI image digest/Cosign/SLSA attestation verification, and real Kubernetes `ValidatingAdmissionWebhook` enforcement.

---

## Core Architecture & 10-Phase Capabilities

| Phase | Domain | Key Capabilities |
|---|---|---|
| **Phases 1–2** | Foundation & Secure Ingestion | Multi-tenant RBAC, `HttpOnly` session cookies + CSRF (`XSRF-TOKEN`), safe ZIP extraction (`ZipInputStream` limits), SSRF-hardened public HTTPS Git import (`github.com`, `gitlab.com`), Flyway PostgreSQL migrations (`V1`–`V10`). |
| **Phase 3** | Isolated Scanner Engine | Out-of-process `scanner-runner` service (`:8091`) executing ephemeral Trivy `0.77.0` containers + 27 custom rules, deterministic secret redaction (`SecretRedactor`), CycloneDX SBOM generation, and real-time SSE scan streams. |
| **Phase 4** | Vulnerability & Supply Chain Intelligence | Offline PURL/coordinate matching, CISA KEV / FIRST EPSS / NIST NVD / OSV.dev enrichment, JGraphT software dependency graph, governed finding triage workflow, and deterministic cross-scan comparison. |
| **Phase 5** | Contextual Risk Intelligence (`DCRS v1.0`) | Multi-factor `0–100` contextual risk scoring with explicit `[lowerBound, upperBound]` uncertainty intervals, evidence coverage metrics, and deterministic factor breakdowns. |
| **Phase 6** | Security Relationship Graph (`srg-v1.0` / `pp-v1.0`) | Unifies Dockerfile, Compose, and Kubernetes topology with SBOM and DCRS assessments in PostgreSQL + bounded JGraphT path traversal (`MAX_DEPTH=7`, `MAX_PATHS=50`, `MAX_TIME_MS=1500`). |
| **Phase 7** | Intelligent Remediation & What-If Simulation | Offline patch attribution, read-only unified config diffs, redacted secret revocation guidance, isolated `sim-dcrs-v1.0` simulations, bounded greedy planning, and rescan verification guards. |
| **Phase 8** | Policy Engine & Risk Prevention (`gate-v1.0`) | 31 typed policy rules, non-weakening `ORGANIZATION -> ENVIRONMENT -> PROJECT` precedence, `UNKNOWN` intelligence handling, scoped exceptions (1–90 days), and dry-run policy simulation. |
| **Phase 9** | Secure CI/CD Integration | Stateless machine bearer tokens (`dsp_m_dsc_*`), AES-256-GCM encrypted GitHub HMAC-SHA256 webhooks, JGit SHA/ref verification, async job dispatch, `SOURCE_STAGE_ONLY` gates, and zero-dependency `deployshield-gate.mjs`. |
| **Phase 10** | Artifact Attestation & K8s Admission | SSRF-guarded OCI Registry v2 client, digest-bound image scans & source-vs-image SBOM diff, Cosign signature & SLSA/in-toto verification, `ValidatingAdmissionWebhook` (`admission.k8s.io/v1`), scheduled scans, continuous reassessment, and PDF/CSV/JSON/CycloneDX compliance reports. |

### Service Topology (`docker-compose.prod.yml`)

```
[ Browser / External CI / K8s API Server ]
                  │
                  ▼  (Port 8085 -> Nginx /api/ & /internal/admission/ reverse proxy)
       [ frontend (nginx:1.29-alpine) ]
                  │
                  ▼  (Port 8080 internal / 18080 host debug)
       [ backend (Spring Boot 3.5.16 / Java 21) ]  ──► [ postgres (16-alpine, :5432 internal) ]
                  │
                  ▼  (Port 8091 internal REST + X-DeployShield-Runner-Token)
       [ scanner-runner (eclipse-temurin:21-jre-alpine) ] ──► Trivy 0.77.0 / Cosign / OCI
```

The backend JVM contains zero host shell execution (`ProcessBuilder` / `Runtime.exec`) and zero direct Docker socket mounts; all Trivy and Cosign executions are isolated inside `scanner-runner`.

---

## Technology Stack

- **Backend**: Java 21, Spring Boot `3.5.16`, Spring Security, Spring Data JPA (`ddl-auto: validate`), Flyway (`V1`–`V10`), PostgreSQL 16, JGraphT `1.5.3`, Eclipse JGit `7.8.1`, Apache PDFBox `3.0.4`, SpringDoc OpenAPI `2.8.5`.
- **Scanner Runner**: Java 21 standalone HTTP service invoking ephemeral Trivy `0.77.0` containers, `cosign`, and OCI CLI tooling.
- **Frontend**: React `18.3.1`, TypeScript `5.6.3`, Vite `5.4.10`, Tailwind CSS `3.4.14`, TanStack Query `5.59.0`, React Hook Form + Zod `4.6.7`, Recharts, Cytoscape.js `3.30.2`, Motion, Three.js / React Three Fiber (landing page hero only).
- **Testing & CI**: JUnit 5 + Spring MockMvc + live PostgreSQL integration tests, Vitest + Testing Library, Playwright (Demo & Live Backend E2E), Node.js `deployshield-gate.mjs` CLI, GitHub Actions workflows.

---

## Quick Start & Deployment

### Prerequisites

- **Docker Engine & Docker Compose v2** (Linux or Docker Desktop on Windows/macOS)
- **Java 21+** (or Maven Wrapper `backend/mvnw` / `backend/mvnw.cmd`)
- **Node.js 22+ / 24+** and npm
- Optional for Kubernetes demo (`scripts/demo-k8s.mjs`): `kind`, `kubectl`, `cosign`, `openssl`

### 1. Configure Environment Variables

Never commit `.env` to Git. Copy `.env.example` and populate strong secrets:

```bash
cp .env.example .env
```

Required values in `.env`:
- `POSTGRES_PASSWORD`: Strong PostgreSQL password
- `DEPLOYSHIELD_RUNNER_TOKEN`: Shared secret (minimum 32 random characters) between `backend` and `scanner-runner`
- `DEPLOYSHIELD_WEBHOOK_MASTER_KEY`: Base64-encoded 32-byte AES-256-GCM master key (e.g., `openssl rand -base64 32`)
- `DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL` & `DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD`: Explicit administrator account credentials (minimum 12-character password; DeployShield ships no hardcoded admin password)

### 2. Build & Run Full Production Stack (Docker Compose)

Build the backend and scanner-runner JARs, then launch the 4-container production stack:

**Windows (PowerShell):**
```powershell
.\backend\mvnw.cmd -f scanner-runner\pom.xml package -DskipTests
.\backend\mvnw.cmd -f backend\pom.xml package -DskipTests
.\scripts\start.ps1
```

**Linux / macOS (Bash):**
```bash
./backend/mvnw -f scanner-runner/pom.xml package -DskipTests
./backend/mvnw -f backend/pom.xml package -DskipTests
docker compose -f docker-compose.prod.yml up -d --build --wait
```

Access the application:
- **Web UI & API Proxy**: `http://localhost:8085` (Health endpoint: `http://localhost:8085/api/v1/health`)
- **Direct Backend API (local debug)**: `http://localhost:18080/api/v1/health`

### 3. Local Development Mode (Without Production Nginx)

```bash
# 1. Start local PostgreSQL
docker compose up -d --wait

# 2. Run Frontend in Demo Mode (Mock Adapter) or Backend Mode
npm ci
npm run dev                  # Demo Mode on http://localhost:5173
VITE_USE_BACKEND=true npm run dev   # Live Spring Backend Mode
```

For full local startup instructions (backend JVM, scanner-runner, live Playwright verification), see [docs/USER_MANUAL.md](docs/USER_MANUAL.md) and [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md).

---

## Automated Verification & Testing

Run the full cross-stack verification suite on Windows:

```powershell
.\scripts\test.ps1
```

Or run individual suites across Linux/Windows:

```bash
./backend/mvnw -f scanner-runner/pom.xml test
./backend/mvnw -f backend/pom.xml test -Dtest=!LiveIntelligenceProviderTest
node integrations/ci-client/test-client.mjs
npm run typecheck
npm test -- --run
npm run build
npm run e2e
```

Live end-to-end backend tests (`e2e-backend/`) and Kubernetes `kind` Demonstrations A–G (`node scripts/demo-k8s.mjs`) require live Docker/PostgreSQL/backend services.

---

## Security Controls, Limitations & Dependency Disclosure

- **SSRF & Registry Security**: Public Git imports (`DEPLOYSHIELD_GIT_ALLOWED_HOSTS=github.com,gitlab.com`) and OCI registry clients enforce SSRF checks; keep `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY=false` in cloud production unless using an explicitly isolated registry.
- **Production HTTPS Profile**: Always set `SPRING_PROFILES_ACTIVE=prod` behind an HTTPS TLS reverse proxy in cloud deployments (`application-prod.yml` enforces `Secure` + `SameSite=Strict` cookies, `forward-headers-strategy: framework`, and disables Swagger UI).
- **Deferred Scope (`Module 10.13`)**: Local folder upload and private Git SSH/vault credentials remain intentionally disabled (`DEFERRED_OPTIONAL`).
- **Known Dependency Advisories**:
  - **Frontend Runtime (`npm audit --omit=dev`)**: `0` vulnerabilities.
  - **Frontend Build/Test Tooling (`npm audit`)**: `6` advisories strictly in `devDependencies` (`vitest`, `tinypool`, `vite`, `esbuild`, `vite-node`, `@vitest/mocker`) requiring major version upgrades (`vite 8.x` / `vitest 5.x`); absent from Nginx production static assets.
  - **Backend (`backend/pom.xml`)**: `org.springframework:spring-webmvc 6.2.19` carries 2 upstream Spring Framework advisories (`CVE-2026-47884` on `XsltView` and `CVE-2026-47890` on SSE HTML view fragments, fixed only in Spring Framework `7.0.9` / Spring Boot `4.x`). DeployShield uses `@RestController` JSON endpoints and JSON `SseEmitter` streams with zero `XsltView` or HTML SSE template views; `0` other `CRITICAL`/`HIGH`/`MEDIUM` CVEs remain.
  - **Research Benchmarks**: `Phase5`–`Phase10` research metrics measure deterministic rule/path/context accuracy on controlled synthetic benchmark suites (`research-dataset/`) rather than real-world zero-day recall.

---

## Documentation Index

- **Deployment & Hosting**: [docs/GITHUB_SETUP_GUIDE.md](docs/GITHUB_SETUP_GUIDE.md) · [docs/CLOUD_DEPLOYMENT_READINESS.md](docs/CLOUD_DEPLOYMENT_READINESS.md) · [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)
- **User & Testing Guides**: [docs/USER_MANUAL.md](docs/USER_MANUAL.md) · [docs/MANUAL_TESTING_GUIDE.md](docs/MANUAL_TESTING_GUIDE.md) · [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)
- **Release & Security Validation**: [docs/FINAL_RELEASE_READINESS.md](docs/FINAL_RELEASE_READINESS.md) · [docs/PHASE_10_VALIDATION.md](docs/PHASE_10_VALIDATION.md) · [docs/FINAL_SECURITY_THREAT_MODEL.md](docs/FINAL_SECURITY_THREAT_MODEL.md)
- **Architecture & Contracts**: [docs/BACKEND_API_CONTRACT.md](docs/BACKEND_API_CONTRACT.md) · [docs/CI_CD_ARCHITECTURE.md](docs/CI_CD_ARCHITECTURE.md) · [docs/POLICY_ENGINE_ARCHITECTURE.md](docs/POLICY_ENGINE_ARCHITECTURE.md)
- **Academic Presentation Materials**: [docs/academic/FINAL_PRESENTATION_CONTENT.md](docs/academic/FINAL_PRESENTATION_CONTENT.md) · [docs/academic/VIVA_QUESTIONS.md](docs/academic/VIVA_QUESTIONS.md)
