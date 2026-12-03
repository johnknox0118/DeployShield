# Phase 3 Validation Report

**Date**: 2026-12-03  
**Git Baseline Tag**: `phase-2-checkpoint` (`ce4afb8`)  
**Phase Scope**: Real Container Security Scanner Engine (Trivy Pinned Worker + Custom Java Static Rule Engine + Normalization/Deduplication/Secret Redaction + CycloneDX SBOM + Authenticated SSE + Live Scanner Health Governance)

## 1. Environment, Database & Scanner Baseline

| Component | Status / Version |
|---|---|
| Java JDK | Eclipse Temurin `21.0.13.1` |
| Maven Wrapper | `3.3.2` (Maven `3.9.9`) |
| Spring Boot / Hibernate | `3.4.3` / `6.6.8.Final` (`ddl-auto: validate`) |
| PostgreSQL 16 (`deployshield` & `deployshield_test`) | `16.16` (`healthy` on port `5432`) |
| Flyway Migrations (`deployshield` & `deployshield_test`) | `V1` (`initial schema`), `V2` (`phase2 project sources and inventory`), `V3` (`phase3 scanner findings sbom`) — all `success = t` |
| Trivy Container Image | `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` |
| Trivy Vulnerability DB & Checks Cache | `schema-v2@2026-12-03T01:13:53.815589918Z` (`storage/scanner-cache/trivy`: `1,892,761,288` bytes / `1,805.08 MB`) |
| DeployShield Static Rule Engine | `1.0.0` (`rules-27` across Dockerfile `DS-DOCKER-001..008`, Docker Compose `DS-COMP-001..009`, Kubernetes `DS-K8S-001..010`) |
| Node.js / npm | `v24.18.0` / `11.16.0` (`npm.cmd`) |

## 2. Automated Verification Suites

| Suite | Command | Result |
|---|---|---|
| Backend Full Suite (Unit + PostgreSQL + Real Trivy) | `.\mvnw.cmd clean test` (against `deployshield_test` + real Docker Trivy `0.77.0`) | **PASS: 41/41** (`AdminBootstrapRunnerTest` 2, `AdminServiceTest` 2, `AuthServiceTest` 3, `SecurityContractTest` 6, `HealthControllerTest` 2, `FindingNormalizerAndDeduplicatorTest` 2, `SecretRedactorTest` 1, `GitSourceIngestionServiceTest` 1, `GitUrlAndSsrfValidatorTest` 4, `Phase2PostgresIntegrationTest` 1, `ProjectAccessGuardTest` 1, `SourceInventoryServiceTest` 1, `SourceStorageServiceTest` 1, `ZipSourceIngestionSecurityTest` 5, `Phase3PostgresAndTrivyIntegrationTest` 1 [47.49 s], `StaticRuleScannerTest` 4, `ScanServiceAndWorkerTest` 2, `TrivyReportParserTest` 2) — `01:41 min`, exit `0` |
| Frontend TypeScript | `npm.cmd run typecheck` | **PASS** (exit `0`) |
| Frontend Unit & Contract Tests | `npm.cmd test` (`vitest run`) | **PASS: 4 files, 44/44 tests** (`sse.test.ts` 6, `ui.test.tsx` 6, `core.test.tsx` 7, `contract.test.tsx` 25) |
| Frontend Production Build | `npm.cmd run build` | **PASS** (exit `0`) |
| Frontend Playwright E2E (Demo Mode) | `$env:PW_CHROMIUM_PATH="C:\Program Files\Google\Chrome\Application\chrome.exe"; npm.cmd run e2e` | **PASS: 22/22** (`3.1m`, exit `0`) |
| Live Backend Playwright E2E | `$env:PW_CHROMIUM_PATH="C:\Program Files\Google\Chrome\Application\chrome.exe"; npx.cmd playwright test --config=playwright.backend.config.ts` | **PASS: 1/1** (`58.4s`, `e2e-backend/phase3-backend.spec.ts`: real ZIP + `github.com/octocat/Hello-World` Git scan, live SSE stream, reload persistence, redacted `SECRET` finding in UI dialog, CycloneDX SBOM (`requests`), unauthenticated session redirect + `/scans/000...` guard, `0` console page errors) |

## 3. Security Dependency & Container Isolation Verification

### 3.1 Production Dependency Remediation (`npm` & Maven)

- Upgraded frontend production dependencies cleanly without force-downgrades: `react-router-dom` (`^7.18.7`), `zod` (`^4.6.7`), `@hookform/resolvers` (`^7.0.10`), `react-hook-form` (`^7.55.0`).
  - `npm.cmd audit --omit=dev` -> **`found 0 vulnerabilities`**.
  - Offline Trivy `0.77.0` scan of `package-lock.json` (`--scanners vuln --offline-scan`) -> **`0` production vulnerabilities**.
- Upgraded `jgit.version` in [backend/pom.xml](file:///c:/Users/HP/Desktop/final%20year%20project/backend/pom.xml) to `7.8.1.202611041320-r` to resolve Eclipse JGit `CVE-2025-4949`.
  - Offline Trivy `0.77.0` scan of `pom.xml` (`--scanners vuln --offline-scan`) -> **`0` vulnerabilities**.

### 3.2 Trivy Worker Hardening & Non-Execution Proof

Verified via live `docker inspect deployshield-trivy-bench` and `TrivyScannerAdapter`:

- `User=65532:65532` (non-root)
- `NetworkMode=none` (zero egress network access during scanning)
- `ReadonlyRootfs=true` (only tmpfs `/tmp:rw,noexec,nosuid,size=256m` + `/scan/output` + `/scan/cache`)
- `CapDrop=[ALL]` and `SecurityOpt=[no-new-privileges:true]`
- `PidsLimit=128`, `Memory=1073741824` (`1024m`), `NanoCpus=1500000000` (`1.5` CPUs), `--memory-swap=1024m`
- Source mount `/scan/input` mounted strictly `:readonly` (`ro`); zero `docker build`, zero Docker socket mount inside application or scanner container, zero code execution.

### 3.3 Secret Redaction Proof (Database + Browser UI)

- Query across all `111` persisted Phase 3 findings in PostgreSQL (`deployshield`): `leaked_secrets = 0` (checked raw AWS access key prefix `AKIA`, AWS secret `wJalrXUtnFEMI`, and GitHub PAT prefix `ghp_`).
- Browser verification in [phase3-backend.spec.ts](file:///c:/Users/HP/Desktop/final%20year%20project/e2e-backend/phase3-backend.spec.ts) opened the `SECRET` finding Evidence tab and confirmed `[REDACTED]`/`redacted` marker presence with raw credential substrings absent.
- `SecretRedactorTest` + `FindingNormalizerAndDeduplicatorTest` verify deterministic redaction of AWS, GitHub, Bearer, PEM, and password assignments before persistence and SSE emission.

## 4. Measured Performance Benchmarks (Real PostgreSQL + Trivy `0.77.0`)

### 4.1 Fixture Scan Benchmarks (`Production` Profile, Static Rules + Trivy Vuln/Misconfig/Secret + CycloneDX SBOM)

| Fixture Payload | Archive Bytes | Files | Queue Wait (ms) | Scan Duration (ms) | Wall Time (ms) | Findings (Total / C / H / M / L / I) |
|---|---|---|---|---|---|---|
| `docker-basic` (`small`) | `230 B` | `1` | `19 ms` | `40,852 ms` | `42,085 ms` | `3` (`0 / 1 / 0 / 2 / 0`) |
| `insecure-container-stack` + `mixed-project` + `multistage-and-malformed` + `synthetic-secrets` (`medium`) | `3,027 B` | `13` | `20 ms` | `45,673 ms` | `46,626 ms` | `76` (`3 / 22 / 16 / 34 / 1`) |
| `hardened-secure` | `1,000 B` | `3` | `27 ms` | `49,977 ms` | `51,692 ms` | `5` (`0 / 0 / 2 / 3 / 0` — Kubernetes defense-in-depth advisories `KSV-0021`, `KSV-0030`, `KSV-0104`, `KSV-0110`, `KSV-0125`) |
| Combined UI fixture (`Dockerfile` + `requirements.txt` + `secrets.env`) | — | `3` | `62 ms` | `45,695 ms` | — | `12` (`1 / 3 / 6 / 2 / 0`, `1` CycloneDX `1.7` SBOM component `requests@2.32.3`) |
| Cancelled Git/Small Scan (`CANCELLED`) | — | — | `31 ms` | `1,242 ms` | — | `0` |

### 4.2 Trivy Worker Resource Usage (`docker stats --no-stream` Sampling)

- Observed worker container (`deployshield-trivy-bench` scanning `insecure-container-stack` under `1024m` / `1.5 CPU` limits):
  - Memory range: `25.98 MiB` startup to **`70.83 MiB` (`6.92%` of `1 GiB` cap)** peak observed
  - CPU peak observed: **`40.39%`** (`~0.40` vCPU out of `1.5` CPU cap)
  - Active PIDs: **`9`** (out of `128` cap)

### 4.3 Live Backend API Response Latency (PostgreSQL 16.16)

- `GET /api/v1/scans/health`: `696 ms` (performs live Docker daemon + Trivy cache probe)
- `GET /api/v1/scans`: `11 ms`
- `GET /api/v1/findings?projectId=...`: `25 ms`
- `GET /api/v1/projects/{projectId}/sbom`: `16 ms`

## 5. Persisted Database & Storage Verification (`deployshield`)

- `findings` attribution split across recent live scans: `trivy` (`66`), `deployshield-static-rules` (`45`), total `111` persisted findings, `0` leaked raw secrets.
- `scan_events`: `134` persisted replayable SSE events (`Last-Event-ID` supported).
- `sbom_artifacts`: CycloneDX `1.7` artifacts persisted with SHA-256 digest and metadata (`storage/sboms`: `5,865` bytes); `sbom_components` (`requests@2.32.3` extracted, non-library `application` root container excluded).
- `scanner_status`: `trivy` (`0.77.0`, `schema-v2@2026-12-03T01:13:53.815589918Z`) and `custom-rules` (`1.0.0`, `rules-27`), both `available = t`.
- `audit_events`: `SCAN_REQUESTED`, `SCAN_STARTED`, `SCAN_COMPLETED`, `SCAN_CANCELLED`, alongside Phase 1/2 auth, source intake, project CRUD, and admin governance events.

## 6. Startup Commands (Local Development & Validation)

```powershell
# 1. Ensure Docker Desktop + PostgreSQL 16 healthy
docker compose up -d --wait

# 2. Backend (Java 21 + Spring Boot 3.4.3, port 8080)
$pw = (Get-Content .env | Where-Object { $_ -match "^POSTGRES_PASSWORD=" }).Substring("POSTGRES_PASSWORD=".Length).Trim()
$env:DB_PASSWORD = $pw
$env:DEPLOYSHIELD_STORAGE_ROOT = "$PWD\storage"
$env:DEPLOYSHIELD_TRIVY_CACHE_DIR = "$PWD\storage\scanner-cache\trivy"
cd backend
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=dev"

# 3. Frontend Real Backend Mode (port 5173)
$env:VITE_USE_BACKEND = "true"
npx.cmd vite --port 5173 --strictPort
```
