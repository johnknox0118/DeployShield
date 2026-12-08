# DeployShield Step-by-Step Manual Testing Guide

This guide provides exact click-by-click instructions, prepared sample files, pre-built container images, backend execution explanations, and expected outputs for every DeployShield capability on the live Docker Compose stack (`http://localhost:8085`).

---

## 0. Prepared Sample Assets Ready for Upload & Testing

### Safe Sample Source Archives (`deploy/samples/`)
| Archive Path | Contents & Purpose | Expected Scan Behavior |
|---|---|---|
| `deploy/samples/sample-vuln-sbom.zip` | Multi-ecosystem dependencies (`requirements.txt`, `package-lock.json`, `pom.xml`) | Generates CycloneDX SBOM + Dependency Graph; detects **7** dependency findings (`0` Crit, `1` High, `2` Med, `4` Low) |
| `deploy/samples/sample-misconfig-secrets.zip` | Insecure Dockerfile, Compose (`docker.sock`, privileged), Kubernetes YAML + synthetic `secrets.env` | Detects **53** findings (`4` Crit, `19` High, `12` Med, `18` Low) with `[REDACTED]` secret evidence |
| `deploy/samples/sample-hardened-clean.zip` | Non-root hardened Dockerfile (`USER`) & security-context Kubernetes manifest | Minimal baseline (**5** informational/low findings, `0` Crit/High) suitable for policy `PASS` |
| `deploy/samples/sample-full-lifecycle.zip` | Combined vulnerable dependencies + insecure Dockerfile + synthetic secret | Detects **14** findings (`1` Crit, `3` High, `6` Med, `4` Low) exercising every engine in one pass |

### Pre-Built Demonstration Container Images (Local OCI Registry)
- **Registry Container**: `deployshield-demo-registry` (`registry:2` running on host port `5050`)
  - **Base URL inside DeployShield UI**: `http://host.docker.internal:5050` (with **Allow Private Dev** checked and **Verify TLS** unchecked)
- **Secure Container Image (`clean-service`)**:
  - Reference: `host.docker.internal:5050/deployshield/clean-service@sha256:b5f59d71d88547b486e28c63601e242fd1360f9aba3cee08f41c680559a7b717`
  - Non-root `UID 10001`, Cosign ECDSA-signed (`%TEMP%\deployshield-demo-cosign\cosign.pub`), SLSA v1.0 provenance attested (`https://github.com/deployshield-demo/clean-service`, commit `1111111111111111111111111111111111111111`).
- **Insecure Container Image (`insecure-service`)**:
  - Reference: `host.docker.internal:5050/deployshield/insecure-service@sha256:7c9942e0aeab484892c79814090725ec761871177ae3b2dfd34186077d8ab62b`
  - Runs as `root`, embeds 4 synthetic credential leaks (`APP_DEMO_TOKEN` / `.env.fixture`), unsigned, unattested.

---

## Module 1 — Authentication, Real Backend Check & RBAC

1. **Open UI**: Navigate to `http://localhost:8085`.
2. **Test Standard Registration (`Developer`)**:
   - Click **Register** (`/register`).
   - Input **Name**, **Email**, and **Password** (>= 8 chars) -> click **Create account**.
   - **Backend Action**: `AuthController` calls `AuthService.register`, creates a new tenant `Organization`, hashes password with BCrypt(12), sets `HttpOnly` `DS_SESSION` + `XSRF-TOKEN` cookies, writes `AUTH_REGISTER` to `audit_events`.
   - **Expected Output**: Redirects to `/app/dashboard`; header badge displays **`Backend connected`** (never `Demo mode`).
3. **Test Administrator Access**:
   - Ensure `DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL` & `DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD` (>= 12 chars) are set in `.env` and `.\scripts\start.ps1` was run.
   - Sign out from top-right User menu -> **Sign out**, then go to `http://localhost:8085/login` -> sign in as Administrator.
   - **Expected Output**: Sidebar now displays the **Admin** section (`Users`, `Roles`, `Scanner Health`, `Risk Profiles`, `System`, `Audit`). Signing in as a `Developer` and browsing directly to `/admin/audit` displays an access denied message and returns `HTTP 403` from backend.

---

## Module 2 — Project Creation & Safe Source Ingestion (ZIP + Git)

1. Navigate to **Projects** (`/app/projects`) -> click **New project** (`/app/projects/new`).
2. Keep **Upload ZIP** selected:
   - **Project name**: `lifecycle-demo-app`
   - **Technology**: `Docker / Node / Python`
   - **Environment**: `Production`
   - Choose ZIP: `deploy/samples/sample-full-lifecycle.zip`
   - Click **Create project**.
   - **Backend Action**: `ProjectController` creates `projects` row scoped to your `organization_id`; `SourceUploadController` validates ZIP headers against zip-slip/compression-bomb limits and extracts into isolated `storage/sources/{org}/{proj}/{source}/` (`project_sources.status = READY`, `source_files` indexed).
   - **Expected Output**: Redirects to `/app/projects` showing `lifecycle-demo-app` card/row. Click the project name -> **Overview** shows `READY` ZIP source and categorized files (`CONTAINER`, `DEPENDENCY`, `ENV_CONFIG`).
3. **Optional Public HTTPS Git Import**:
   - On **New project**, select **Git repository**, enter a public HTTPS GitHub/GitLab URL (e.g., `https://github.com/octocat/Hello-World.git`), and click **Create project**. Local private IPs or `file://` URLs are rejected by SSRF validation.

---

## Module 3 — Vulnerability, Misconfiguration, Secret & SBOM Scanning

1. Navigate to **Scan & Analyze** (`/app/scans/new`).
2. **Step 1 (Target)**: Select `lifecycle-demo-app` from top project dropdown; choose **Upload ZIP** -> attach `deploy/samples/sample-misconfig-secrets.zip` (click **Attach ZIP** and wait for `READY`) -> click **Next**.
3. **Step 2 (Scanners)**: Confirm all 4 checkboxes (`Vulnerabilities`, `Misconfigurations`, `Secrets`, `SBOM`) are checked -> click **Next**.
4. **Steps 3–5 (Environment / Policy / Review)**: Keep `Production` -> `Next` -> `Next` -> verify status reads **`Connected (Trivy v0.77.0)`** -> click **Start security scan**.
   - **Backend Action**: `ScanController` queues job; `ScanWorker` dispatches static rules + HTTP call to `deployshield-prod-runner` (`/runner/v1/scan` & `/runner/v1/sbom`), which spawns ephemeral Trivy `0.77.0` containers (`--network=none --cap-drop=ALL --user 65532:65532`). `FindingNormalizerAndDeduplicator` & `SecretRedactor` redact raw secrets before saving to `findings`.
   - **Expected Output**: Live SSE stream progresses through stages in `/app/scans/{scanId}` until **Completed** with **`53` findings** and **View findings** button enabled. Refreshing browser preserves persisted logs and counts.
5. Repeat with `deploy/samples/sample-vuln-sbom.zip` -> **Expected Output**: **`7` dependency findings** and rich CycloneDX SBOM.

---

## Module 4 — Findings Inspection, Secret Redaction & Threat Intelligence

1. Navigate to **Findings** (`/app/findings`).
2. Filter **Type** = `SECRET` -> click any secret finding row to open the detail drawer.
3. Click the **Evidence** tab.
   - **Expected Output**: Raw credentials (`AKIA...`, tokens) appear strictly masked as `[REDACTED]` (never raw secrets in DB or DOM).
4. Filter **Type** = `VULNERABILITY` -> open a CVE finding -> click **Intelligence** tab.
   - **Expected Output**: Displays CVSS, CISA KEV status (`LISTED`/`NOT_LISTED`/`UNKNOWN`), FIRST EPSS probability, and OSV metadata (if synced via Admin Scanner Health).
5. *(Requires `Security Analyst`, `Reviewer`, or `Administrator`)* On the finding overview, select status `ACCEPTED` or `FALSE_POSITIVE`, enter a justification (>= 8 chars), and submit.
   - **Expected Output**: Persisted in `finding_review_history` with timestamp & actor.

---

## Module 5 — Contextual Risk Intelligence (DCRS v1.0) & Intelligence Sync

1. *(As `Administrator`)* Open **Admin -> Scanner Health** (`/admin/scanner-health`) -> optionally click **Sync Intelligence Feeds** to populate live CISA KEV / EPSS / NVD / OSV caches.
2. Navigate to **Contextual Risk** (`/app/risk`).
   - **Expected Output**: Displays prioritized findings ranked by contextual score (`0–100`), risk tier, uncertainty interval `[lowerBound, upperBound]`, and evidence coverage `%`.
3. Click any row to open the **Breakdown** drawer -> inspect factor contributions (`exploitability`, `exposure`, `assetCriticality`, `mitigation`).

---

## Module 6 — Security Relationship Graph (`srg-v1.0`) & SBOM Diff Explorer

1. Navigate to **Security Graph** (`/app/graph`).
   - **Backend Action**: Renders persisted Cytoscape snapshot (`graph_snapshots`) linking source deployments, container configs, software packages, exposures, and findings.
   - **Expected Output**: Interactive topology canvas; switch modes/filters, click nodes to open the **Node Evidence Drawer**, or explore bounded potential attack paths (`MAX_DEPTH=7`).
2. Navigate to **SBOM & Dependencies** (`/app/sbom`).
   - **Expected Output**: Lists CycloneDX components (`npm`, `pip`, `maven`), license/PURL metadata, and **Dependency Graph**. Scan `sample-vuln-sbom.zip` followed by `sample-hardened-clean.zip` to inspect historical scan comparison (`ADDED`/`RESOLVED`/`UNCHANGED`).

---

## Module 7 — Intelligent Remediation, What-If Simulator & Plans

1. Navigate to **Remediation** (`/app/remediation`).
2. Under **Recommendations** tab, click **Generate Recommendations** (if empty) -> inspect actionable upgrades and read-only config diffs (e.g., removing root user or `docker.sock` mount). Click **Inspect** to view exact unified diff & secret revocation guidance.
3. Select 2+ recommendation checkboxes -> open **What-If Simulator** tab -> click **Run What-If Simulation**.
   - **Backend Action**: Isolated DCRS + JGraphT re-simulation without mutating live project findings.
   - **Expected Output**: Shows **Projected Delta Risk (`ΔRisk`)** and mitigated attack paths.
4. Click **Create Remediation Plan** or **Run Optimizer** (`bounded-greedy-marginal-v1.0`) to persist a ranked remediation plan in PostgreSQL.

---

## Module 8 — Context-Aware Policy Engine, Exceptions & `SOURCE_STAGE_ONLY` Gate

*(Requires `Security Analyst` or `Administrator` to author policies; `Reviewer`/`Administrator` to approve)*
1. Navigate to **Policies & Gates** (`/app/policies`).
2. Open **Templates** tab -> activate a production template (or open **Rule Builder** -> add `REQUIRE_COMPLETED_SCAN`, `BLOCK_CISA_KEV_VULNERABILITIES`, `BLOCK_CONFIRMED_SECRETS` -> **Create & Activate**).
3. Switch to **Policy Gate** (`/app/policy-gates`) -> select `PRODUCTION` -> click **Evaluate Deployment Gate**.
   - **Expected Output**: On `sample-misconfig-secrets.zip` / `sample-full-lifecycle.zip`, gate displays **`BLOCK — Deployment Prevented`** with violated rules (`AUTHORIZATION_SCOPE: SOURCE_STAGE_ONLY`).
   - Upload & scan `sample-hardened-clean.zip` -> re-evaluate gate -> transitions cleanly to **`PASS`** or **`REVIEW_REQUIRED`**.
4. **Exception Workflow**: On a violated non-mandatory rule, submit an Exception Request (`7` days + justification) -> sign in as a different `Reviewer`/`Administrator` in **Exceptions Queue** to approve (self-approval is strictly rejected by separation-of-duties enforcement).

---

## Module 9 — Container Registries, Trust Policies, Image Scans & Cosign Verification (Phase 10)

*(Ensure you are signed in as `Administrator` or `Security Analyst`)*

### Step 9.1 — Register Local OCI Registry & Cosign Trust Policy
1. Open **Registries & Trust** (`/app/registries`).
2. Under **Add Container Registry**:
   - **Name**: `Local Demo OCI`
   - **Base URL**: `http://host.docker.internal:5050`
   - Check **Allow Private Dev**; uncheck **Verify TLS**.
   - Click **Add Registry** -> click **Test v2 API** -> **Expected Output**: Connectivity shows **`VERIFIED (OCI v2 registry API reachable and authenticated.)`**.
   - *(SSRF Negative Test)* Try adding `http://169.254.169.254/latest` -> **Expected Output**: Blocked immediately (`SSRF_METADATA_BLOCKED`).
3. Under **Cosign Trust Policies**:
   - Read the pre-generated public key in PowerShell:
     ```powershell
     Get-Content (Join-Path $env:TEMP "deployshield-demo-cosign\cosign.pub")
     ```
   - **Trust Policy Name**: `Demo Cosign Policy`
   - **Cosign Public Key PEM**: Paste the full `-----BEGIN PUBLIC KEY----- ... -----END PUBLIC KEY-----` block.
   - Click **Activate Trust Policy** -> **Expected Output**: Active `COSIGN_KEY (v1)` with SHA-256 key fingerprint.

### Step 9.2 — Verify Secure Image (`clean-service`) -> `PASS`
1. Open **Container Artifacts** (`/app/artifacts`). Select project `lifecycle-demo-app` in the top project dropdown.
2. Under **Register Container Artifact**:
   - **OCI Image Reference**:
     `host.docker.internal:5050/deployshield/clean-service@sha256:b5f59d71d88547b486e28c63601e242fd1360f9aba3cee08f41c680559a7b717`
   - **Registry**: Select the ID of `Local Demo OCI`
   - **Linked Commit SHA**: `1111111111111111111111111111111111111111`
   - Click **Register Artifact**.
3. Click **Inspect** on `deployshield/clean-service` (`/app/artifacts/{id}`):
   - Click **Trigger Image Scan** -> **Backend Action**: `OciRegistryClient` downloads manifest/config/layers from `http://host.docker.internal:5050`, verifies SHA-256 bytes, writes `image.tar`, and `deployshield-prod-runner` executes Trivy `image` scan + CycloneDX image SBOM. -> Wait a few seconds & refresh/inspect tabs -> **Digest Status** becomes **`VERIFIED`** (`2` low findings, **Image SBOM** tab shows CycloneDX + Download button).
   - Click **Verify Cosign Signature** -> **Expected Output**: **`VERIFIED`**.
   - Click **Verify SLSA Provenance** -> **Expected Output**: **`VERIFIED`**.
   - Select Environment **`PRODUCTION`** -> click **Evaluate Deployment Gate (`ARTIFACT_DEPLOYMENT`)** -> **Expected Output**: **`ARTIFACT_DEPLOYMENT Decision: PASS (eligible=true)`**.

### Step 9.3 — Verify Insecure Image (`insecure-service`) -> `BLOCK`
1. Back on **Container Artifacts** (`/app/artifacts`), register:
   `host.docker.internal:5050/deployshield/insecure-service@sha256:7c9942e0aeab484892c79814090725ec761871177ae3b2dfd34186077d8ab62b`
2. Click **Inspect** -> **Trigger Image Scan** -> **Image Findings** reveals **`4` redacted secret exposures** from `APP_DEMO_TOKEN` / `.env.fixture`.
3. Click **Verify Cosign Signature** -> fails (`NO_SIGNATURE` / `FAILED`).
4. Click **Evaluate Deployment Gate** -> **`BLOCK (eligible=false)`**.

---

## Module 10 — Reports, Compliance Evidence & Schedules

1. Navigate to **Reports** (`/app/reports`).
2. Enter **Report name**: `Phase 10 Audit Report`, **Report type**: `PROJECT_SECURITY` (or `ARTIFACT_SECURITY`), **Format**: `PDF` -> click **Generate Report**.
   - **Backend Action**: `ReportGenerationService` compiles persisted PostgreSQL evidence programmatically using Apache PDFBox 3.0.4.
3. Click **Download** on the generated row -> **Expected Output**: Real `.pdf` file opens cleanly; table below shows grounded compliance controls (`NIST SP 800-190`, etc.) with `EVIDENCE_AVAILABLE` / `PARTIAL_EVIDENCE` / `NOT_ASSESSED` (no fabricated legal certification). Repeat with **Format** = `CSV` and `CYCLONEDX`.
4. Navigate to **Settings** (`/app/settings`) -> **Schedules** tab -> enter `Nightly Container Audit` -> click **Add Daily Schedule** -> click **Run Reassessment**.

---

## Module 11 — Demonstrating CI/CD Security Gates (`SOURCE_STAGE_ONLY` vs `ARTIFACT_DEPLOYMENT`)

1. *(As `Administrator`)* Open **CI/CD** (`/app/cicd`) -> **Integrations** tab -> create a CI integration for your project -> generate a one-time machine bearer token (`dsp_m_dsc_...`). **Copy it immediately.**
2. Test fail-closed gate enforcement cleanly using the built-in CLI suite (`test-client.mjs` validates both source-stage and artifact-stage tokens, exit codes `0, 10, 11, 12, 13, 16, 17`, and rejects `SOURCE_STAGE_ONLY` on artifact gates):
   ```powershell
   node .\integrations\ci-client\test-client.mjs
   ```
3. To test against the live Compose backend (`http://localhost:18080`, using `--allow-http` strictly for local non-TLS test):
   ```powershell
   $env:DEPLOYSHIELD_MACHINE_TOKEN = "<paste-dsp_m_dsc_token>"
   node .\integrations\ci-client\deployshield-gate.mjs `
     --mode artifact `
     --base-url "http://localhost:18080" `
     --allow-http `
     --artifact-id "<clean-artifact-uuid>" `
     --manifest-digest "sha256:b5f59d71d88547b486e28c63601e242fd1360f9aba3cee08f41c680559a7b717" `
     --environment PRODUCTION
   ```
   - **Expected Output**: Prints JSON with `"authorizationScope":"ARTIFACT_DEPLOYMENT"`, `"decision":"PASS"`, `"eligible":true`, exit code `0` (whereas insecure artifact returns exit code `10` `BLOCK`!).

---

## Module 12 — Real Kubernetes Admission Prevention (`kind` + `ValidatingAdmissionWebhook`)

### Option A — Automated Live Demonstrations A–G (Recommended)
Run against the live Docker Compose backend (`18080`) using your Administrator email and password:
```powershell
$env:DEPLOYSHIELD_URL = "http://127.0.0.1:18080"
$env:DEPLOYSHIELD_DEMO_EMAIL = "<your-admin-email>"
$env:DEPLOYSHIELD_DEMO_PASSWORD = "<your-admin-password>"
node .\scripts\demo-k8s.mjs --keep
```
This provisions `kind` cluster `deployshield-demo`, connects `ValidatingWebhookConfiguration` via `deployshield-webhook-proxy:8443 -> host.docker.internal:18080`, executes Demonstrations **A–G**, and leaves the cluster running if `--keep` is passed so you can run manual `kubectl apply` tests interactively. To tear down afterwards: `kind delete cluster --name deployshield-demo`.

### Option B — Manual Cluster Walkthrough in the UI (`/app/clusters` & `/app/admissions`)
1. Open **Kubernetes Clusters** (`/app/clusters`), fill **Cluster Name** (`Local Kind Prod`), **Identifier** (`kind-deployshield`), **Default Environment** (`PRODUCTION`), click **Register Cluster**.
2. Copy the **One-Time Cluster Webhook Bearer Token** (`dsk8s_...`).
3. Click **Get Webhook YAML** to preview the generated `ValidatingWebhookConfiguration` (`admission.k8s.io/v1`, `failurePolicy: Fail`, exempting `kube-system`, `kube-public`, `kube-node-lease`, `deployshield-system`).
4. Toggle enforcement mode between **`ENFORCE`** and **`AUDIT`** cleanly from the cluster table.
5. Open **Admission Audit** (`/app/admissions`) to inspect every real Kubernetes `AdmissionReview` decision (`ALLOWED`, `DENIED`, `AUDITED_ALLOW_WITH_VIOLATION`), blocked Pod/container reasons, and evaluation latency in milliseconds.
