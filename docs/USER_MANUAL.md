# DeployShield User Manual (Phases 1–10)

## 1. Platform Overview

DeployShield is a **context-aware container security and automated deployment risk prevention platform** spanning ten integrated security phases:
1. **Authentication, RBAC & Multi-Tenant Isolation**: Session cookie + CSRF (`X-XSRF-TOKEN`) security, organization-scoped PostgreSQL storage, and role-based access control (`Developer`, `Security Analyst`, `Reviewer`, `Administrator`).
2. **Secure Source Ingestion**: Anti-zip-slip archive uploads and SSRF-hardened HTTPS Git imports with file inventory classification.
3. **Isolated Security Scanning**: Out-of-process `scanner-runner` executing pinned offline Trivy `0.77.0` containers (`--network=none --cap-drop=ALL --user 65532:65532`), 27 Java static rules, redacted secrets, and real-time Server-Sent Events (SSE).
4. **Software Supply-Chain Intelligence**: CycloneDX SBOM generation, dependency graphs, NVD / CISA KEV / FIRST EPSS / OSV enrichment, historical scan diffs, and governed finding reviews.
5. **Contextual Risk Intelligence (DCRS v1.0)**: Multi-factor risk prioritization combining CVSS, KEV, EPSS, exposure context, and uncertainty bounds (`[lowerBound, upperBound]`).
6. **Evidence-Based Security Relationship Graph (`srg-v1.0`)**: Interactive attack-path graph linking deployments, containers, packages, exposures, and findings.
7. **Intelligent Remediation & What-If Simulator**: Actionable package upgrades, read-only unified config diffs, redacted secret revocation guidance, and bounded remediation optimization.
8. **Context-Aware Policy Engine & Source Gates**: Versioned rule sets (`Organization -> Environment -> Project` non-weakening precedence), exceptions, manual review approvals, and `SOURCE_STAGE_ONLY` evaluation.
9. **CI/CD Automation**: Scoped machine bearer tokens (`dsp_m_dsc_*`), encrypted HMAC-SHA256 GitHub webhooks, verified JGit commit execution, and the fail-closed `deployshield-gate.mjs` CLI.
10. **Container Artifact Attestation, Kubernetes Admission & Reporting**: SSRF-safe OCI acquisition with byte-level SHA-256 verification, isolated Trivy image scanning + source-vs-image SBOM diffing, Cosign signature & SLSA v1.0 provenance attestation, `ARTIFACT_DEPLOYMENT` authorizations, live Kubernetes `ValidatingAdmissionWebhook`, scheduled scans/reassessment, and downloadable PDF/CSV/JSON/CycloneDX reports.

---

## 2. Live URLs & Stack Architecture

When running the production Docker Compose stack (`.\scripts\start.ps1`), four isolated containers operate together:

| Service | Container Name | Purpose | Exposure |
|---|---|---|---|
| **Frontend & Nginx Proxy** | `deployshield-prod-frontend` | Serves React Cyber Glass SPA and proxies `/api/`, `/actuator/`, `/internal/admission/` | `http://localhost:8085` |
| **Spring Boot API & Engine** | `deployshield-prod-backend` | REST APIs, DCRS/Graph/Policy/Artifact/K8s engines (`Flyway V1–V10`), `0` Docker sockets | `http://localhost:18080` (and proxied on `:8085`) |
| **Isolated Scanner Boundary** | `deployshield-prod-runner` | Launches ephemeral Trivy `0.77.0` containers & executes Cosign `v3.0.6` verification | Internal network `deployshield-prod_internal:8091` only |
| **PostgreSQL 16 Database** | `deployshield-prod-postgres` | Persistent volume `deployshield-prod_deployshield_prod_pgdata` (`103` public tables) | Internal network `deployshield-prod_internal:5432` only |

**Local OCI Demo Registry** (for manual container image testing):
- Host push/sign address: `localhost:5050` (`deployshield-demo-registry`)
- Container-internal pull/Cosign address: `http://host.docker.internal:5050`

---

## 3. Verifying Real Backend Mode (Zero Mock Data)

In production Compose (`frontend/Dockerfile`), `VITE_USE_BACKEND=true` is baked into the bundle. Confirm live backend connectivity in three ways:
1. **Top Navigation Bar Badge**: Displays **`Backend connected`** (green border) instead of `Demo mode`.
2. **Settings -> Backend Tab** (`/app/settings` -> `Backend`): Shows **Mode: `Backend (Spring adapter)`**, **Connection status: `Backend connected`**, and a live UTC timestamp for **Last health check**.
3. **API Health Endpoint**: `http://localhost:8085/api/v1/health` returns live JSON `{"status":"UP","version":"0.1.0-phase1","checkedAt":"..."}`.

---

## 4. Secure Account Creation & Role Access Guide

### A. Creating a Standard User Account (`Developer`)
1. Open `http://localhost:8085/register` (or click **Register** on `/login`).
2. Enter your **Name**, **Email**, and **Password** (minimum 8 characters), then click **Create account**.
3. DeployShield creates a new isolated tenant organization and signs you in with a `HttpOnly` `DS_SESSION` cookie and `XSRF-TOKEN` CSRF protection.
4. **Role Assigned**: `Developer` (can create projects, attach ZIP/Git sources, start scans, inspect findings/risk/graph/SBOM/remediation, and register/scan artifacts).

### B. Creating & Accessing an `Administrator` Account Securely
DeployShield never ships hardcoded default administrator credentials. Provision your administrator account explicitly using environment variables:
1. Open `.env` in the workspace root (`C:\Users\HP\Desktop\final year project\.env`) and set strong credentials (minimum **12 characters** for password):
   ```dotenv
   DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL=admin@deployshield.local
   DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD=<choose-strong-12plus-char-password>
   DEPLOYSHIELD_BOOTSTRAP_ADMIN_NAME=DeployShield Administrator
   ```
2. Apply the change to the backend container:
   ```powershell
   .\scripts\start.ps1
   ```
3. Sign in at `http://localhost:8085/login` using your configured email and password. `AdminBootstrapRunner` seeds the account into **`Default Organization`** with `ADMINISTRATOR` privileges and logs an `ADMIN_BOOTSTRAP` audit event.
4. Open the **Admin** sidebar section (`/admin/users`, `/admin/roles`, `/admin/scanner-health`, `/admin/risk-profiles`, `/admin/audit`) to manage organization roles (`Developer`, `Security Analyst`, `Reviewer`, `Administrator`), account status (`Active`/`Disabled`), Trivy DB/intelligence feed sync, and system audit logs.

> [!NOTE]
> Self-registered accounts via `/register` are placed in their own isolated tenant organization (`Developer` role). Administrator `/admin/users` displays users within the administrator's organization (`Default Organization`), maintaining strict multi-tenant boundaries.

### Role Permission Matrix

| Capability | Developer | Security Analyst | Reviewer | Administrator |
|---|---|---|---|---|
| Projects, ZIP/Git Sources & Source Scans | Yes | Yes | View | Yes |
| Findings Triage & Governance Reviews | View | Yes | Yes | Yes |
| Contextual Risk, Security Graph & Remediation Optimizer | Yes | Yes | View / Approve | Yes |
| Policies, Exceptions & Gate Evaluation | Simulate | Full Manage | Approve | Full Manage |
| Container Registries, Trust Policies & Signature/Provenance Verify | Register & Scan | Full Manage | Verify & Gate | Full Manage |
| Kubernetes Clusters, Mode Toggle & Admission Audit | View | Full Manage | View | Full Manage |
| CI/CD Machine Tokens & Webhooks | View Runs | View Runs | View Runs | Full Manage |
| Reports & Compliance Evidence Downloads | View | Generate & Download | View | Generate & Download |
| System Audit Logs, Users & Scanner/Intel Sync | Blocked | Blocked | Blocked | Full Access |

---

## 5. Navigation Sidebar Map (`/app/*` & `/admin/*`)

- **Core Security Workflow**: `Dashboard` -> `Projects` -> `Scan & Analyze` -> `Findings` -> `Contextual Risk` -> `Security Graph` -> `SBOM & Dependencies` -> `Remediation` -> `Policies & Gates`
- **Container & Cluster Security (Phase 10)**: `Container Artifacts` (`/app/artifacts`), `Registries & Trust` (`/app/registries`), `Kubernetes Clusters` (`/app/clusters`), `Admission Audit` (`/app/admissions`)
- **Automation & Governance**: `CI/CD` (`/app/cicd`), `Reports` (`/app/reports`), `Audit History` (`/app/history`), `Notifications` (`/app/notifications`), `Settings` (`/app/settings`)
- **Administration (`Administrator` only)**: `Users`, `Roles`, `Scanner Health`, `Risk Profiles`, `System`, `Audit`

---

## 6. Operations Quick Commands

- **Check Container Status**: `.\scripts\status.ps1`
- **Backup Database & Storage**: `.\scripts\backup.ps1 -BackupDir ".\backups\my-backup"`
- **Verify Isolated Restore**: `.\scripts\restore.ps1 -BackupDir ".\backups\my-backup" -TargetDatabase "deployshield_restore_verify"`
- **Stop Stack (Preserves Data Volumes)**: `.\scripts\stop.ps1`
- **Live Kubernetes A–G Enforcement Demo**: `node .\scripts\demo-k8s.mjs`
