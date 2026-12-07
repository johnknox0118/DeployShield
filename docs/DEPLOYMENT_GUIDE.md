# DeployShield — Complete Deployment, Operations & Demonstration Guide

## 1. Prerequisites & Verified Toolchain

- **Operating System**: Windows 11 (host scripts verified on PowerShell 7 / Windows PowerShell 5.1) or Linux/macOS with compatible Docker & OpenSSL binaries.
- **Docker Engine / Docker Desktop**: Docker `29.x+` with Docker Compose v2 (`docker compose`).
- **Java & Build**: Java 21 (`21.0.13.1`), Maven Wrapper (`.\backend\mvnw.cmd`).
- **Node.js & Frontend**: Node.js `v24.x` (`npm`, Playwright Chromium).
- **Local Kubernetes & Signing Tools** (for full artifact attestation & live admission enforcement):
  - `kind` (`v0.33.0`) + `kubectl` (`v1.36.1`)
  - Sigstore `cosign` (`v3.1.6`)
  - OpenSSL CLI (`openssl`)

---

## 2. Environment Configuration (`.env`)

1. Copy `.env.example` to `.env` (`.env` is gitignored and must **never** be committed):
   ```powershell
   Copy-Item .env.example .env
   ```
2. Populate strong CSPRNG values for all required secrets in `.env`:
   - `POSTGRES_PASSWORD` (database password)
   - `DEPLOYSHIELD_RUNNER_TOKEN` (>= 32 chars shared secret between `backend` and `scanner-runner`)
   - `DEPLOYSHIELD_WEBHOOK_MASTER_KEY` (32-byte Base64 AES-256-GCM key for encrypting webhook & registry secrets)
   - `DS_CORS_ALLOWED_ORIGINS=http://localhost:8085` (for `docker-compose.prod.yml` Nginx origin)
   - Optional flags: `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY=false` (set `true` only for isolated local `localhost:5050` registry demos), `DEPLOYSHIELD_ADMISSION_ENABLED=true`.

---

## 3. Production Docker Compose Deployment (`docker-compose.prod.yml`)

### Step A — Build Executable Artifacts
```powershell
.\scripts\setup.ps1
```
This packages `scanner-runner/target/deployshield-scanner-runner.jar` (shaded JAR), `backend/target/deployshield-backend-0.1.0-SNAPSHOT.jar`, builds `dist/`, and verifies `deployshield-postgres`.

### Step B — Start Production Stack
```powershell
.\scripts\start.ps1
```
`start.ps1` sets `DEPLOYSHIELD_HOST_STORAGE_ROOT` so `deployshield-prod-runner` passes valid host paths over `/var/run/docker.sock` to ephemeral Trivy containers, creates `./storage`, and runs `docker compose -f docker-compose.prod.yml up -d --build --wait` under isolated Compose project name `deployshield-prod`.

- **Frontend / Nginx Reverse Proxy**: `http://localhost:8085` (proxies `/api/`, `/actuator/`, and `/internal/admission/` cleanly to `backend:8080`, sets security headers `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`).
- **Backend Direct Port**: `http://localhost:18080`
- **Internal-Only Services** (`deployshield-prod_internal` network only; no host ports exposed):
  - `deployshield-prod-postgres` (`postgres:16-alpine`) backed by persistent volume `deployshield_prod_pgdata`
  - `deployshield-prod-runner` (`deployshield-prod-scanner-runner` with `docker-cli`, `cosign`, `ca-certificates`, running Trivy containers as `--user 65532:65532 --network=none --cap-drop=ALL`)

### Step C — Health Verification
```powershell
.\scripts\status.ps1
Invoke-RestMethod http://localhost:8085/healthz
Invoke-RestMethod http://localhost:8085/api/v1/health
Invoke-RestMethod http://localhost:8085/actuator/health
```
All four containers (`deployshield-prod-postgres`, `deployshield-prod-runner`, `deployshield-prod-backend`, `deployshield-prod-frontend`) must show `(healthy)`.

---

## 4. Backup, Isolated Restore & Shutdown

### Backup
```powershell
.\scripts\backup.ps1 -BackupDir ".\backups\release-backup"
```
Automatically detects `deployshield-prod-postgres` (or `deployshield-postgres`), creates PostgreSQL custom-format dump (`pg_dump -Fc`), archives `./storage` to `storage.zip`, and writes `SHA256SUMS.txt`.

### Isolated Restore & Verification
```powershell
.\scripts\restore.ps1 -BackupDir ".\backups\release-backup" -TargetDatabase "deployshield_restore_verify"
```
Verifies `SHA256SUMS.txt`, terminates active sessions on `$TargetDatabase`, recreates it, restores with `pg_restore --exit-on-error --no-owner --no-privileges`, checks `flyway_schema_history` (`10` migrations), verifies `public` table count (`103`) and entity counts, and extracts `storage.zip` into a temporary directory to prove archive readability.

### Clean Shutdown (Volumes Preserved)
```powershell
.\scripts\stop.ps1
```
Do **not** append `-v` unless intentionally wiping all database volumes.

---

## 5. Reproducible Final-Year Project Demonstration (Kubernetes A–G)

Ensure development PostgreSQL (`docker compose up -d --wait`), `scanner-runner` (`8091`), and `backend` (`8080` with `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY=true`) are running, then execute:
```powershell
node .\scripts\demo-k8s.mjs
```
The script automatically:
1. Starts an isolated local OCI `registry:2` (`localhost:5050`), builds & pushes controlled fixtures `deploy/fixtures/clean-service/Dockerfile` and `deploy/fixtures/insecure-service/Dockerfile`.
2. Generates ephemeral ECDSA P-256 Cosign keys & SLSA v1.0 provenance attestations in `%TEMP%` for `clean-service`.
3. Verifies SSRF blocking (`169.254.169.254` and unpermitted private IPs), digest mismatch fail-closed handling, offline Trivy image scanning, CycloneDX SBOM generation, Cosign signature & provenance verification, and `ARTIFACT_DEPLOYMENT` vs `SOURCE_STAGE_ONLY` separation.
4. Provisions a `kind` Kubernetes cluster (`deployshield-demo`) with an in-network HTTPS TLS proxy (`deployshield-webhook-proxy:8443`) + `ValidatingWebhookConfiguration`, and runs live **Demonstrations A–G**:
   - **A**: Unauthorized digest -> denied
   - **B**: Mutable `:v1` tag -> denied
   - **C**: Unsigned/vulnerable `insecure-service` -> denied
   - **D**: Privileged + `/var/run/docker.sock` workload -> denied
   - **E**: Hardened, signed, provenance-verified `clean-service` -> **ADMITTED & `1/1 Running`** (+ 20 admission latency samples)
   - **F**: Revoked Trust Policy -> immediate `INVALIDATED` authorization -> denied
   - **G**: `AUDIT` mode warnings + `ENFORCE` fail-closed webhook outage test + `kube-system` exemption.
5. Cleans up cluster, registry, proxy, and ephemeral `%TEMP%` certs on exit (`--keep` retains cluster for live viva inspection).

---

## 6. Connecting a Private GitHub Repository for Live CI/CD Validation

1. Host DeployShield behind an HTTPS TLS endpoint (reverse proxy / cloud ingress / tunnel) reachable from GitHub-hosted runners (`https://deployshield.your-domain.example`).
2. Create a private GitHub repository (`git remote add origin https://github.com/<org>/<repo>.git` and push `main`), then configure GitHub **Variables & Secrets**:
   - Repository Variable `DEPLOYSHIELD_BASE_URL` = `https://deployshield.your-domain.example`
   - Repository Secret `DEPLOYSHIELD_MACHINE_TOKEN` = `<dsp_m_dsc_...>` generated via `/app/cicd` (`New CI Integration`) with scopes `SOURCE_STAGE_ONLY`, `ARTIFACT_DEPLOYMENT`, `ARTIFACT_READ`, `ARTIFACT_GATE_READ`.
   - Repository Secret `DEPLOYSHIELD_WEBHOOK_SECRET` matching the encrypted HMAC secret configured in DeployShield Webhook Settings (`/api/v1/webhooks/github/{integrationId}`).
3. Trigger `integrations/github-actions/deployshield-full-lifecycle.yml` on push to `main` to exercise live GitHub Actions `source-security-gate` -> Cosign OIDC/key signing + SLSA provenance -> `build-sign-and-verify-artifact` -> `deploy-production-k8s`.

---

## 7. Troubleshooting

- **`SCANNER_RUNNER_TOKEN` / `DEPLOYSHIELD_WEBHOOK_MASTER_KEY` missing**: Confirm `.env` contains non-empty values for both before running `start.ps1`.
- **Trivy exits with code `1` under Docker Compose**: Ensure `start.ps1` (not raw `docker compose up`) was used so `DEPLOYSHIELD_HOST_STORAGE_ROOT` resolves container `/app/storage` to host `./storage`, and confirm `backend` runs as UID/GID `65532:65532` matching Trivy.
- **Registry scan rejected with `SSRF_PRIVATE_ADDRESS_BLOCKED`**: Expected default security behavior; enable `allowPrivateNetwork=true` on registry plus `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY=true` strictly for controlled private registries (cloud metadata IPs `169.254.169.254` / `100.100.100.200` are always blocked).
