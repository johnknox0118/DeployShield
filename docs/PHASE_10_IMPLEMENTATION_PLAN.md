# DeployShield — Phase 10 Master Implementation Plan

## 1. Current Baseline & Repository State

- **Workspace**: `C:\Users\HP\Desktop\final year project`
- **Backend**: Java 21 (`21.0.13.1`), Spring Boot `3.5.16`, Spring Security + JPA/Hibernate, Flyway `V1`–`V9`, PostgreSQL `16.16`, JGit `7.8.1.202611041320-r`, JGraphT `1.5.3`.
- **Scanner Boundary**: `scanner-runner/` driving ephemeral `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` (`--network=none --read-only --cap-drop=ALL --user 65532:65532`). Main backend maintains `0` `ProcessBuilder` / Docker socket mounts.
- **Frontend**: React 18, TypeScript, Vite `5.4.21`, Tailwind, TanStack Query, RHF + Zod, Recharts, Cytoscape, Three.js (landing hero only), Cyber Glass theme + Demo Mode preserved.
- **Excluded Test Verification**: `LiveIntelligenceProviderTest` executed standalone (`1/1` passed against live external feeds).
- **External CI Blocker (Module 10.12 context)**: Local evaluation has no remote GitHub repository or GitHub secrets/runner bound (`LIVE_CI_VALIDATION_PENDING`), so local artifact-stage workflows, CLI contracts, and local end-to-end enforcement are delivered alongside honest external validation status reporting unless external GitHub authorization is granted.

## 2. Dependency Security Closure

- **CVE-2026-47884 (`spring-webmvc 6.2.19`)**: Improper path limitation in `XsltView` (`ModelAndView` XML transformation). Fixed upstream in Spring Framework `7.0.9` (Spring Boot `4.x` line; `3.5.16` reached OSS EOL June 30, 2026). DeployShield uses `@RestController` JSON responses exclusively (`0` `XsltView` / `ModelAndView` XSLT views), documented as low/no exploit prerequisite risk pending commercial LTS or `4.x` major platform migration.
- **CVE-2026-47890 (`spring-webmvc 6.2.19`)**: SSE stream corruption when returning HTML view fragments on SSE streams. DeployShield emits serialized JSON via `SseEmitter` (`ScanEventService`), not HTML view fragments; tracked under the same Spring Framework `7.0.9` major upgrade note.
- **Frontend Production Dependencies**: `npm audit --omit=dev` = `0` vulnerabilities.

## 3. Architecture of 25 Phase 10 Modules

| Module Range | Capability Area | Architecture Component |
| --- | --- | --- |
| **10.1** | Regression & Security Audit | `PHASE_10_IMPLEMENTATION_PLAN.md`, `LiveIntelligenceProviderTest`, Spring advisory audit, local git checkpoint |
| **10.2–10.3** | OCI Registry & Immutable Digest | `com.deployshield.artifact` + `OciRegistryClient` (HTTPS TLS/DNS/SSRF + scoped local registry exception, manifest/index fetch, SHA-256 verification, immutable digest identity) |
| **10.4–10.5** | Isolated Image Scan & SBOM | `scanner-runner` `/runner/v1/image-scan` & `/runner/v1/image-sbom` on downloaded verified OCI layout -> Trivy `0.77.0` `--input /scan/image.tar` (`--network=none`), async job lifecycle, normalized `IMAGE_*` findings + Source-vs-Image SBOM diff |
| **10.6–10.7** | Cosign Signature & Provenance | Isolated `/runner/v1/cosign/verify` & `/runner/v1/cosign/verify-attestation` driving pinned Cosign inside ephemeral `--network=none` container with verified OCI layout / registry bundle & public verification key (`AES-256-GCM` protected trust config), never storing private signing keys in DB/frontend |
| **10.8–10.9** | Artifact Risk, Policy & Auth | Artifact DCRS context, 15+ typed artifact rules in `PolicyRuleRegistry` (`pr-v2.0`), graph/remediation extension, immutable `ARTIFACT_DEPLOYMENT` authorization bound to digest + cluster + namespace + environment + policy/trust versions |
| **10.10–10.11** | Kubernetes Validating Admission | `POST /internal/admission/v1/validate` (`AdmissionReview v1`) with HTTPS + client/shared auth, inspecting Pod/Deployment/StatefulSet/DaemonSet/ReplicaSet/Job/CronJob across `containers`, `initContainers`, `ephemeralContainers`, workload PSS checks, fail-closed timeout & outage denial, `kubernetes_clusters` + `kubernetes_admission_events` |
| **10.12** | Full-Lifecycle CI/CD Extension | `deployshield-gate.mjs` & GitHub Actions extended to register/scan/verify/authorize artifacts (`artifact:register`, `artifact:scan`, `artifact:read`, `artifact:gate:read`) + GitLab/Jenkins templates |
| **10.13** | Optional Private Repo Intake | Evaluated as optional (`DEFERRED_OPTIONAL` unless time permits cleanly without risking core enforcement) |
| **10.14–10.15** | Schedules & Reassessment | `scan_schedules` persistent cron/interval scheduler (org-scoped, deduped, restart-safe) + controlled reassessment on KEV/EPSS/policy/trust changes creating new evidence & invalidating affected authorizations |
| **10.16** | Reporting & Compliance | `ReportService` + `ReportController` (`/api/v1/reports/**`) generating real PDF (PDFBox / OpenPDF minimal maintained library), CSV (formula-injection safe), JSON, CycloneDX SBOM, and versioned compliance control mappings (`EVIDENCE_AVAILABLE`, `PARTIAL_EVIDENCE`, `NOT_ASSESSED`, `NOT_APPLICABLE`) |
| **10.17** | Final Frontend Reconciliation | Complete Artifact Catalog & 12-tab Detail View, Registries UI, Clusters & Admission History UI, Reports UI, Extended CI/CD Timeline, Live Dashboard KPIs, preserving Cyber Glass, light/dark themes, and demo mode |
| **10.18–10.19** | Hardening, V10 & Backup/Restore | Additive `V10__phase10_artifact_kubernetes_reporting.sql`, `FINAL_SECURITY_THREAT_MODEL.md`, PowerShell `backup.ps1` / `restore.ps1` verified against isolated test DB |
| **10.20–10.22** | Research, Benchmarks & Full Tests | 60+ unique Phase 10 vectors (incl. 20+ held-out), baseline comparisons, ablation, latency/resource benchmarks, JUnit + PostgreSQL IT + Vitest + Playwright + live Kubernetes integration tests |
| **10.23–10.25** | Docker Compose, K8s Demo & Delivery | Production-style Compose (`docker-compose.prod.yml`), frontend Nginx reverse-proxy Dockerfile + backend Dockerfile, local `kind` cluster + TLS admission webhook + Demonstrations A–G, complete docs & `docs/academic/` content |

## 4. Mandatory vs Optional Prioritization Rule

All mandatory modules (10.1–10.12, 10.14–10.25) take absolute precedence over optional Module 10.13 (`Private Repository / Local Folder`), ensuring zero schedule risk to full-stack container/Kubernetes enforcement, deployment, research evaluation, and final documentation.
