# DeployShield — Phase 3 Implementation Plan

## 1. Phase 2 Baseline Status

- **Git Checkpoint**: Committed clean Phase 2 state (`ce4afb8`) and tagged `phase-2-checkpoint` (excluding `.env`, `backend/.env`, `storage/`, `dist/`, `node_modules/`).
- **Verified Baseline Suites**:
  - Backend: **29/29 passed** (`deployshield_test`, PostgreSQL 16.16, Flyway V1 + V2)
  - Frontend: `typecheck` PASS, `vitest` **41/41 passed**, `build` PASS
  - Playwright E2E (demo mode): **22/22 passed**
- **Existing Schema & Code**:
  - `scans`, `findings`, `sbom_components` tables + entities exist from V1 (`Scan.java`, `Finding.java`, `SbomComponent.java`, repositories).
  - `ProjectSource`, `SourceFile`, `SourceStorageService`, and `ProjectAccessGuard` provide READY immutable source directories (`storage/sources/{orgId}/{projectId}/{sourceId}`) and static file inventory (`source_files`).
  - `GET /api/v1/admin/scanner-health` currently returns `Not connected` placeholder.
  - Frontend `ScanWizardPage`, `ScanProgressPage`, `ScansListPage`, `FindingsPage`, `FindingDetailPage`, `SbomPage`, `DependenciesPage`, and `openScanEvents` SSE client are wired against `api.ts` / `springApi.ts`, with `Scan available in Phase 3` disabled in backend mode and `ScanProgressPage` importing `STAGES` from `src/mocks/data.ts` (to be extracted to non-mock constants).

## 2. Scanner Selection, Version Pinning & Isolation Architecture

- **Scanner**: Official Aqua Security Trivy container image pinned by version and SHA-256 digest:
  `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`
- **Trust Boundary & Worker Architecture**:
  - Spring Boot runs as a modular monolith **without** `/var/run/docker.sock` mounted into the web application container and **never** accepts user-supplied CLI arguments, images, or paths.
  - `ScanJobDispatcher` + `ScanWorker` claim queued PostgreSQL jobs, verify source `READY` + SHA-256 integrity, and invoke `TrivyScannerAdapter` and `StaticRuleScanner`.
  - Every `trivy fs` execution runs inside an ephemeral restricted container:
    - `--rm --init`
    - `--read-only` root filesystem
    - `--cap-drop=ALL --security-opt=no-new-privileges:true`
    - `--user 65532:65532`
    - `--network=none` + `--offline-scan --skip-db-update --skip-java-db-update`
    - `--pids-limit=128 --cpus=1.5 --memory=1024m --memory-swap=1024m`
    - `--mount type=bind,src=<canonicalSourceDir>,dst=/scan/input,readonly`
    - `--mount type=bind,src=<canonicalCacheDir>,dst=/scan/cache`
    - `--mount type=bind,src=<canonicalScanWorkDir>,dst=/scan/output`
    - `--tmpfs /tmp:rw,noexec,nosuid,size=256m`
  - **Separated DB Updates (`ScannerDbUpdateService`)**: Only `trivy image --download-db-only` and `misconfig` checks bundle warmup run outside scan execution against `storage/scanner-cache/trivy`; runtime scans use `--network=none`.

## 3. Database Changes (`V3__phase3_scanner_findings_sbom.sql`)

Preserving applied `V1` and `V2` untouched:
- Extend `scans`: `organization_id`, `lifecycle_state` (`QUEUED|RUNNING|COMPLETED|FAILED|CANCELLED|TIMED_OUT`), `current_stage`, `progress_percent`, `queued_at`, `execution_started_at`, `duration_ms`, `scanner_version`, `db_version`, `db_updated_at`, `source_sha256`, `critical_count`, `high_count`, `medium_count`, `low_count`, `info_count`, `error_code`, `error_message`, `cancel_requested`, `heartbeat_at`.
- Extend `findings`: `organization_id`, `source_id`, `scanner_name`, `scanner_version`, `rule_id`, `original_severity`, `fingerprint` (SHA-256), `reference_urls_json`, `confidence_note`, `remediation`; expand `chk_findings_severity` to include `UNKNOWN`.
- Add `scan_events` (persisted ordered SSE log with `sequence_num` per scan for `Last-Event-ID` replay & reconnect safety).
- Add `sbom_artifacts` (CycloneDX BOM metadata: `format`, `spec_version`, `component_count`, `sha256_digest`, `scanner_version`, `storage_key`, `generated_at`).
- Add `scanner_status` (persistent health/DB/last-scan metadata per scanner worker).

## 4. Custom Java Static Rule Engine (`StaticRuleScanner`)

Safe, non-executing YAML (SnakeYAML `SafeConstructor` + bounded alias/depth limits) & Dockerfile parser implementing versioned rules:
- **Dockerfile Rules (`DS-DOCKER-001..007`)**: multi-stage aware missing/root `USER`, unpinned/`latest` `FROM` tag, remote `ADD`, broad `chmod 777`/`a+rwx`, sensitive `ARG`/`ENV` keys, missing `HEALTHCHECK` (`LOW`), piping `curl|wget` into shell (`HIGH`).
- **Docker Compose Rules (`DS-COMP-001..009`)**: `privileged: true`, `/var/run/docker.sock` bind mount, sensitive host mounts (`/`, `/etc`, `/root`, `/var/run`), `network_mode: host`, `pid: host`, dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `ALL`), `user: "0"`/`root`, `0.0.0.0` broad port publish, missing `mem_limit`/`deploy.resources.limits`.
- **Kubernetes Rules (`DS-K8S-001..010`)**: multi-document YAML & Pod/Deployment/DaemonSet/StatefulSet/Job/CronJob traversal for `privileged: true`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID`, sensitive `hostPath`, dangerous `capabilities.add`, missing `resources.requests/limits`, `readOnlyRootFilesystem != true`, missing `runAsNonRoot: true`, unpinned/`latest` container image tags.

## 5. Finding Normalization, Deduplication, Secret Redaction & SBOM

- **Normalization**: Common model preserving `originalSeverity`, mapping to `CRITICAL|HIGH|MEDIUM|LOW|INFO|UNKNOWN`, avoiding invented CVEs/fixed versions.
- **Deduplication**: Deterministic SHA-256 fingerprints across `(sourceId, relativePath, normalizedRuleOrCve, resourceOrPkg, lineBucket)` plus cross-scanner configuration equivalence collapsing duplicate Trivy + custom rule hits while retaining provenance metadata.
- **Secret Redaction**: Trivy `Match` / matched lines and `Secrets` evidence are redacted **before persistence and logging**; raw secret tokens are never saved in PostgreSQL, logs, SSE events, or DTOs.
- **CycloneDX SBOM**: Generated via `trivy fs --format cyclonedx --offline-scan`, JSON-validated, persisted in `storage/sboms/{orgId}/{projectId}/{scanId}/sbom.cdx.json`, metadata stored in `sbom_artifacts`, components stored in `sbom_components`.

## 6. REST & SSE Endpoints

- `POST /api/v1/scans` (requires `sourceId` READY in org+project; `201`/`202` `{ scanId }`)
- `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `POST /api/v1/scans/{id}/cancel` (`204`)
- `GET /api/v1/scans/{id}/events` (`text/event-stream` cookie auth, `Last-Event-ID` support, terminal event closure)
- `GET /api/v1/findings`, `GET /api/v1/findings/{id}`, `PATCH /api/v1/findings/{id}` (`Security Analyst`, `Administrator`)
- `GET /api/v1/projects/{id}/sbom`
- `GET /api/v1/admin/scanner-health` (real worker/DB/cache status) + `POST /api/v1/admin/scanner-health/update-db` (Admin-triggered cache update)

## 7. Frontend Integration & Testing Plan

- Connect Scan Wizard (existing `READY` source picker + ZIP/Git intake, scanner health gate), Scan Progress/Detail (real SSE stream, elapsed duration, cancel, persisted logs/status), Scan History, Findings Table + Drawer (real evidence, redacted secrets, status updates), SBOM & Dependencies pages, and Admin Scanner Health without breaking Demo Mode or design.
- Keep Phase 4–5 features (contextual risk score, attack graph, remediation simulation, policy gate engine) clearly unavailable in backend mode.
- Testing: backend unit + real PostgreSQL + real Trivy integration tests; Vitest unit/contract tests; 22 demo-mode Playwright E2E + new backend-mode Playwright E2E tests; real performance benchmarks.
