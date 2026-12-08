# DeployShield — Cloud Deployment Readiness & Production Hardening Guide

This document defines the Linux portability status, infrastructure requirements, secrets management, production hardening checklist, and remaining blockers before exposing DeployShield on any public cloud host.

---

## 1. Linux Portability Verification

Every core runtime container and application component is portable to Linux cloud hosts without code changes:

| Component | Cloud/Linux Status | Notes |
|---|---|---|
| `docker-compose.prod.yml` | **Linux Ready** | Uses standard bridge networks (`internal`, `edge`), named PostgreSQL volume (`deployshield_prod_pgdata`), `./storage:/app/storage` bind mount, and `/var/run/docker.sock`. |
| `backend/Dockerfile` | **Linux Ready** | `eclipse-temurin:21-jre-alpine`, non-root UID/GID `65532:65532`, JVM container awareness (`-XX:+UseContainerSupport`). |
| `scanner-runner/Dockerfile` | **Linux Ready** | `eclipse-temurin:21-jre-alpine` with `docker-cli`, `cosign`, `ca-certificates`. Path translation uses `DEPLOYSHIELD_HOST_STORAGE_ROOT` (set to host path of `./storage` on Linux/Windows when running ephemeral Trivy containers). |
| `frontend/Dockerfile` & `nginx.conf` | **Linux Ready** | Multi-stage Node 24 build + `nginx:1.29-alpine` serving static bundle + proxying `/api/` and `/internal/admission/`. |
| `RunnerConfig.java` | **Linux Ready** | Reads `DEPLOYSHIELD_COSIGN_BINARY` env var and falls back cleanly to PATH `cosign` on non-Windows hosts (`Windows` WinGet path fallback only triggers when running directly on Windows without Docker). |
| `scripts/demo-k8s.mjs` | **Linux Ready** | Uses `process.platform === 'win32'` detection; resolves `cosign`, `kind`, and `openssl` from `PATH` or env overrides on Linux/macOS. |
| `scripts/*.ps1` | **Windows Ops Helpers** | PowerShell convenience scripts for local Windows Docker Desktop. On Linux servers, run `docker compose -f docker-compose.prod.yml ...` and `pg_dump` / `pg_restore` directly via Bash (commands below). |

### Linux Operations Quick Reference (Replacing `.ps1` Scripts)

```bash
# Build JARs on Linux host or CI runner
./backend/mvnw -f scanner-runner/pom.xml package -DskipTests
./backend/mvnw -f backend/pom.xml package -DskipTests

# Set DEPLOYSHIELD_HOST_STORAGE_ROOT so scanner-runner mounts the host storage path into Trivy containers
export DEPLOYSHIELD_HOST_STORAGE_ROOT="$(pwd)/storage"

# Start & check production stack
docker compose -f docker-compose.prod.yml up -d --build --wait
docker compose -f docker-compose.prod.yml ps

# Backup PostgreSQL database
mkdir -p backups
docker exec deployshield-prod-postgres pg_dump -U "${POSTGRES_USER:-deployshield}" -d "${POSTGRES_DB:-deployshield}" -Fc > "backups/deployshield-$(date -u +%Y%m%dT%H%M%SZ).dump"

# Stop cleanly (preserving volumes)
docker compose -f docker-compose.prod.yml down
```

---

## 2. Cloud Infrastructure & Storage Requirements

### Minimum Recommended Compute (Single-VM Staging / Live Demo)
- **OS**: Ubuntu 24.04 LTS / Debian 12+ with Docker Engine `24+` and Docker Compose v2
- **vCPU / RAM**: `4 vCPU`, `8 GB RAM` (`2 vCPU` / `4 GB` minimum; Trivy database decompression + PostgreSQL + JVM benefit from `8 GB`)
- **Disk**: `40+ GB` SSD (OCI/Trivy vulnerability DB caches, uploaded project archives, and PostgreSQL WAL/data)

### Network Ports & Firewall Segmentation
Only **HTTPS (`443`)** (and optional HTTP `80` -> `443` redirect) should face the public internet or CI/Kubernetes callers:

| Service / Port | Recommended Cloud Exposure | Purpose |
|---|---|---|
| Reverse Proxy (`80` / `443`) | Public (HTTPS only; `80` redirects to `443`) | Terminates TLS and forwards to `frontend` container (`:80`) |
| `frontend` (`8085` local -> `80`) | Bind to `127.0.0.1` behind TLS reverse proxy (`127.0.0.1:8085:80`) | Serves SPA + proxies `/api/` and `/internal/admission/` |
| `backend` (`18080` local -> `8080`) | **Do NOT expose publicly** (remove or bind `127.0.0.1` only) | Application backend should only receive traffic through TLS reverse proxy / Nginx |
| `scanner-runner` (`8091`) | **Internal Docker network only (`internal`)** | Never expose port `8091` externally |
| `postgres` (`5432`) | **Internal Docker network only (`internal`)** | Never expose port `5432` to the public internet |

### Persistent Volumes & Backups
- `deployshield_prod_pgdata`: Stores all organizations, users, scan results, findings, policies, artifacts, and admission audit logs. Back up regularly using `pg_dump -Fc`.
- `./storage` (mapped to `/app/storage` on `backend` and `scanner-runner`): Stores ingested project archives, CycloneDX SBOM files, generated compliance PDF/CSV/JSON reports, and persistent Trivy cache (`/app/storage/scanner-cache/trivy`). If deploying to Kubernetes instead of a single VM, back `/app/storage` with a `ReadWriteMany` (RWX) PersistentVolumeClaim shared only between `backend` and `scanner-runner` pods (or object storage).

---

## 3. Required Environment Variables & Cloud Secret Management

Never ship `.env` files inside container images or Git commits. Migrate `.env` keys into your cloud provider's secret manager (AWS Secrets Manager / Parameter Store, Azure Key Vault, GCP Secret Manager, Vault, or Kubernetes Secrets):

| Variable | Requirement in Cloud Production |
|---|---|
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Strong unique credentials (managed DB TLS recommended). |
| `DEPLOYSHIELD_RUNNER_TOKEN` | Cryptographically random >= 32-char token shared exclusively between `backend` and `scanner-runner`. |
| `DEPLOYSHIELD_WEBHOOK_MASTER_KEY` | 32-byte Base64 AES-256-GCM key (`openssl rand -base64 32`) used to encrypt stored GitHub webhook secrets. Rotating requires re-saving webhook secrets. |
| `SPRING_PROFILES_ACTIVE` | Set explicitly to **`prod`** (overrides compose default `dev`). |
| `DS_CORS_ALLOWED_ORIGINS` | Exact HTTPS origin of the frontend (e.g., `https://deployshield.example.com`). No `*` wildcards. |
| `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY` | Must remain **`false`** in public cloud to block SSRF against RFC1918/metadata endpoints (`169.254.169.254`). |
| `DEPLOYSHIELD_HOST_STORAGE_ROOT` | Absolute host directory path mapped to `./storage` (e.g., `/opt/deployshield/storage`) when `scanner-runner` launches sibling Trivy containers. |
| `DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL` / `PASSWORD` | Set only for initial admin provisioning (12+ chars), then unset after bootstrap if desired. |
| **Runtime-Generated Credentials** | CI machine tokens (`dsp_m_dsc_*`), K8s admission cluster tokens (`dsk8s_*`), and Cosign public keys / registry credentials created through the UI are hashed/stored in PostgreSQL. |

---

## 4. Mandatory Production Hardening Checklist

Complete every item below **before** opening ingress to external users, CI pipelines, or Kubernetes clusters:

- [ ] **Enable Production Spring Profile**: Set `SPRING_PROFILES_ACTIVE=prod` so [application-prod.yml](../backend/src/main/resources/application-prod.yml) enforces:
  - `deployshield.security.cookie.secure=true` & `same-site=Strict`
  - `server.forward-headers-strategy=framework`
  - Disables `/swagger-ui` and `/v3/api-docs`
- [ ] **Terminate HTTPS TLS at Ingress / Reverse Proxy**: Place Nginx, Caddy, Traefik, Cloudflare, or a cloud Load Balancer in front of `frontend` (`:80`) with valid TLS certificates (Let's Encrypt / ACM). Pass `X-Forwarded-Proto: https` and `X-Forwarded-Host`. Ensure `Strict-Transport-Security` header is added on the TLS edge.
- [ ] **Restrict Network Exposure**:
  - Do not publish backend port `18080` publicly (`backend` traffic flows through TLS proxy -> `frontend` -> `backend`).
  - Keep `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY=false` so OCI registry and Git imports cannot probe cloud metadata IPs (`169.254.169.254`) or private VPC subnets.
- [ ] **Protect Kubernetes & Actuator Endpoints**:
  - In [frontend/nginx.conf](../frontend/nginx.conf), `/actuator/` currently proxies to backend (`show-details: never` only exposes `health` and `info`); consider restricting `/actuator/` at the public TLS ingress to internal health-check IPs only.
  - Restrict `/internal/admission/v1/validate` ingress using TLS client allowlists / cluster egress IPs in addition to the mandatory `dsk8s_*` cluster bearer authentication filter.
- [ ] **Harden `scanner-runner` Docker Socket Access**:
  - `scanner-runner` mounts `/var/run/docker.sock` to invoke ephemeral `aquasec/trivy:0.77.0` containers with `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`. Treat the VM running `scanner-runner` as a security-sensitive scanner node, pin Trivy digests where possible, or place `scanner-runner` behind a rootless Docker / Docker Socket Proxy in shared multi-tenant infrastructure.
- [ ] **Enable Database Backups & Log Monitoring**:
  - Schedule automated encrypted off-host `pg_dump` backups and periodic isolated restore drills.
  - Ship backend/nginx JSON logs and verify `/api/v1/health` monitoring alerts.
- [ ] **Verify No Local Demo Fixtures Remain**:
  - Do not deploy `deployshield-demo-registry` (unencrypted HTTP `:5050` demo container) or sample/insecure demo secrets onto a shared production server.

---

## 5. Known Remaining Blockers & Honest Risk Summary

These documented items remain unresolved as of Stage D1 and must be reviewed in any cloud risk acceptance sign-off:

1. **TLS Termination Not Bundled Inside Compose**: `frontend/nginx.conf` listens on HTTP `:80` only. Cloud production requires an external HTTPS reverse proxy, Ingress controller, or managed Load Balancer in front of the stack before enabling `SPRING_PROFILES_ACTIVE=prod` (`Secure` cookies).
2. **`scanner-runner` Host Socket Trust Boundary**: Mounting `/var/run/docker.sock` into `scanner-runner` grants container creation capability on that host daemon. While `backend` has zero socket access, production operators must treat the scanner host as high-privilege or use a restricted Docker Engine API / VM-isolated runner node.
3. **Upstream Spring Framework Advisories (`spring-webmvc 6.2.19`)**: Trivy BOM analysis reports 2 upstream CVEs (`CVE-2026-47884` on `XsltView` and `CVE-2026-47890` on SSE HTML view fragments), fixed upstream only in Spring Framework `7.0.9` / Spring Boot `4.x`. Neither vulnerable component is used by DeployShield's JSON REST APIs or JSON `SseEmitter` streams.
4. **Frontend `devDependencies` Advisories (`npm audit`)**: `0` production advisories (`npm audit --omit=dev`); `6` build/test-only advisories (`vitest`, `tinypool`, `vite`, `esbuild`, `vite-node`, `@vitest/mocker`) requiring breaking major tool upgrades (`vite 8.x` / `vitest 5.x`). Not shipped in the production Nginx image.
5. **External CI Runner Validation (`EXTERNALLY_BLOCKED`)**: `integrations/ci-client/deployshield-gate.mjs` and the GitHub Actions YAML workflows have been validated locally, but live execution on GitHub-hosted `ubuntu-latest` runners requires pushing to GitHub and deploying DeployShield behind a public HTTPS URL (`DEPLOYSHIELD_BASE_URL`).
6. **Deferred Feature (`Module 10.13`)**: Local filesystem upload and private Git SSH/credential vault intake remain intentionally disabled.
