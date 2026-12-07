# DeployShield — Phase 9 Implementation Plan
**Scope:** Secure CI/CD Integration, Continuous Security Automation & Automated Source Deployment Gate Enforcement (`Phase 9` only; stopping strictly before Phase 10 container image provenance/registry/Kubernetes admission enforcement).

---

## 1. Stage 1 Inspection Summary & Baseline Reconciliation

| Capability | Existing State (Phases 1–8) | Phase 9 Action |
|---|---|---|
| CI/CD UI (`src/features/settings/MiscPages.tsx`) | Static template placeholder (`CicdPage`) at `/app/cicd` & `/app/integrations`; no backend adapter methods | Build live `BackendCicdView.tsx` preserving `DemoCicdPage` untouched (`isDemoMode()`) and preserving routes/design tokens |
| Notifications (`V1` `notifications` + `springApi.ts`) | DB table & `NotificationEntity`/`NotificationRepository` exist; frontend client expects `/notifications`; **no backend controller/service** | Implement `NotificationService` & `NotificationController` (`GET /notifications`, `PATCH /notifications/{id}/read`) generating real tenant alerts for CI/CD gate/credential events |
| Security Filter Chain (`SecurityConfig.java`) | Single session + Cookie-CSRF `@Order` chain for `/api/v1/**` | Add `@Order(1)` stateless bearer `SecurityFilterChain` for `/api/v1/ci/**` & raw-body HMAC webhook endpoint `/api/v1/webhooks/github/**`; preserve `@Order(2)` session+CSRF chain for browser APIs |
| Git Source Ingestion (`GitSourceIngestionService.java`) | Shallow `HEAD` clone only; lacks ref/commit checkout verification | Add `ingestVerifiedCommit(...)` checking exact 40-hex commit SHA, authorized ref membership, SSRF validation, clean worktree copy, SHA-256 inventory, and `ProjectSource` persistence |
| Scan + Evidence Engines | Complete Phases 3–7 pipeline (`ScanWorker`, Trivy `0.77.0`, custom rules, SBOM, KEV/EPSS/NVD/OSV, DCRS v1.0, Security Graph, Remediation) | Orchestrate cleanly via `ScanService` without duplicating scanning, risk, graph, or remediation logic |
| Policy & Deployment Gate | Phase 8 `gate-v1.0` (`DeploymentCandidateService`, `DeploymentGateService`, `DeploymentDecisionService`) | Bind CI pipeline execution -> immutable candidate -> authoritative `PASS`/`BLOCK`/`REVIEW_REQUIRED` decision -> fresh continuation revalidation (`SOURCE_STAGE_ONLY`) |
| Dependency Advisories (`CVE-2026-47884`, `CVE-2026-47890`) | Checked via Spring Security advisories: fixed only on Spring Boot 4.x / Framework 7.0.9+ (Spring Boot 3.5 reached OSS EOL June 30, 2026) | Verified `0` `XsltView`, `@Controller` MVC view, or `ModelAndView` usages (`ScanEventService` emits JSON strings only); document compensating controls cleanly |

---

## 2. Backend Package Architecture (`com.deployshield.integration.*`)
- `com.deployshield.integration`: JPA entities (`CiIntegrationEntity`, `CiIntegrationCredentialEntity`, `CiWebhookConfigEntity`, `CiWebhookDeliveryEntity`, `CiPipelineExecutionEntity`, `CiPipelineExecutionEventEntity`, `CiPipelineGateBindingEntity`), Spring Data repositories, `CiIntegrationService`, `MachineCredentialService`, `CiIntegrationController`, `CiMachinePipelineController`, `PipelineExecutionController`.
- `com.deployshield.integration.provider`: Provider & state enums (`CiProviderType`, `IntegrationStatus`, `ConnectivityStatus`, `SourceVerificationStatus`, `PipelineExecutionStatus`, `AuthorizationScope`).
- `com.deployshield.integration.dto`: Immutable request/response records cleanly omitting secrets, tokens, stack traces, and raw credentials.
- `com.deployshield.integration.security`: `MachinePrincipal`, `MachineScope`, `MachineTokenHasher`, `MachineAuthenticationFilter`, `MachineRateLimiter`, `WebhookSecretCryptoService`.
- `com.deployshield.integration.webhook`: `WebhookSignatureVerifier` (constant-time HMAC-SHA256 over exact raw HTTP body bytes), `GitHubWebhookService`, `WebhookController`.
- `com.deployshield.integration.pipeline`: `PipelineSourceVerificationService`, `PipelineOrchestrationService`, `PipelineJobDispatcher` (bounded concurrency, recovery scheduling, cancellation), `PipelineGateEnforcementService`.

---

## 3. Database Migration Plan (`V9__phase9_cicd_integration.sql`)
Additive migration preserving `V1–V8` untouched:
1. `ci_integrations` (organization/project binding, canonical repository URL & identity, allowed Git refs & environments JSON, status, separate connectivity verification state, optimistic `version_lock`).
2. `ci_integration_credentials` (public `dsc_*` ID, salted/domain SHA-256 `token_hash` — **never plaintext**, scopes, configurable expiration, revocation & rotation metadata).
3. `ci_webhook_configs` (AES-256-GCM encrypted webhook HMAC secret, version, rotation timestamp).
4. `ci_webhook_deliveries` (`UNIQUE (integration_id, provider_delivery_id)` durable replay protection, SHA-256 payload digest, sanitized outcome — never raw payload dump).
5. `ci_pipeline_executions` (run ID/attempt, idempotency key, repo/ref/commit SHA, `source_id`, `source_checksum`, verification status, environment, decoupled `status` vs `gate_decision`, `authorization_scope = SOURCE_STAGE_ONLY`).
6. `ci_pipeline_execution_events` (`UNIQUE (pipeline_execution_id, event_sequence)` durable audit timeline).
7. `ci_pipeline_gate_bindings` (candidate, evaluation run, decision ID, source checksum, validity state, denial reason, `valid_until`).

---

## 4. Machine Auth & Webhook Security Design
- **Machine Tokens**: `SecureRandom` 256-bit (32-byte Base64URL) secret prefixed with `dsp_m_<publicId>_<secret>`; only `SHA-256` digest stored. Plaintext token returned **once** upon create/rotate. Constant-time digest comparison via `MessageDigest.isEqual`. Enforce strict organization, integration, project, repository, branch, environment, expiry, and scope checks (`pipeline:trigger`, `pipeline:read`, `pipeline:cancel`, `gate:read`). Never accepted via query params or browser cookies.
- **GitHub Webhooks (`POST /api/v1/webhooks/github/{integrationId}`)**: Raw-byte `X-Hub-Signature-256` verification via constant-time `MessageDigest.isEqual`, delivery ID (`X-GitHub-Delivery`) uniqueness lock in `ci_webhook_deliveries`, event allowlist (`ping`, `push`), payload size limit (`256 KB`), strict match against configured canonical repository & allowed branches (payload clone URLs never executed or cloned arbitrarily), quick `202 Accepted` async queueing (`PipelineJobDispatcher`), and correlation with CI triggers via `(integrationId, commitSha, providerRunId)` deduplication.

---

## 5. Source Verification & Gate Enforcement Contract
- **Verified Commit Ingestion**: Reject invalid commit hashes, disallowed refs, repo mismatches, missing commits, and SSRF attempts cleanly. Archive fallback (if uploaded) explicitly sets `UNVERIFIED_ARCHIVE` and cannot obtain protected `VERIFIED_COMMIT` continuation without commit match.
- **Continuation Revalidation**: `GET /api/v1/ci/pipelines/{executionId}/gate` & `POST /api/v1/ci/pipelines/{executionId}/revalidate` always verify live `DeploymentDecisionService` state (`PASS`, `eligible = true`, not expired/stale/invalidated, active policy versions unchanged, integration active, credential valid, exceptions valid).
- **Explicit Scope**: `authorizationScope = "SOURCE_STAGE_ONLY"` — never conflates source checksum with OCI image digest or Phase 10 Kubernetes admission.

---

## 6. Providers & Reusable CI Client (`integrations/`)
- **`integrations/github-actions/`**: Primary verified reusable workflow (`deployshield-gate.yml`), caller example, documentation (least privileges, fork/PR secret isolation, no shell expression injection, `pull_request_target` avoidance, required status checks).
- **`integrations/gitlab/`**: Provider-independent template (`.gitlab-ci.yml`), docs accurately marked `TEMPLATE_AVAILABLE` unless live-executed.
- **`integrations/jenkins/`**: Declarative `Jenkinsfile` & Credentials setup guide cleanly marked `TEMPLATE_AVAILABLE`.
- **`integrations/ci-client/`**: Minimal Node/JavaScript or POSIX standard-library CLI gate client supporting timeouts, bounded exponential-backoff retries, strict TLS validation, schema verification, final revalidation, sanitized logs, and deterministic exit codes (`0`, `10`–`17`).

---

## 7. Frontend Reconciliation & UI Plan
- Preserve original Cyber Glass layout, dark/light themes, routes (`/app/cicd`, `/app/integrations`, `/app/notifications`), and demo mode cleanly.
- Add `BackendCicdView.tsx` (Overview/Metrics & Recharts trends, Integration List + RHF/Zod Create/Edit Modal, One-Time Token Modal clearing plaintext immediately on close, Pipeline Execution History table + filters/pagination + cancel, Interactive 9-Stage Pipeline Detail Drawer linked to Scans/Findings/Risk/Graph/Remediation/Gate, Provider Setup Templates).
- Add live `DashboardPage.tsx` CI/CD Automation card and live backend `NotificationsPage`.

---

## 8. Validation, Research & Phase 10 Handoff
- Unit + real PostgreSQL + mock-webhook + commit-verification + gate-revalidation tests (`Phase9PostgresIntegrationTest`).
- Vitest (`phase9.test.tsx`) + Playwright demo (`e2e/`) + live 3-server stack (`phase9-backend.spec.ts`).
- Reproducible research evaluation (`research-dataset/phase9_ci_gate_vectors.json` -> `phase9_evaluation_results.json`) & latency/concurrency benchmarks (`phase9_performance_results.json`).
- Documented GitHub Actions live execution vs `LIVE_CI_VALIDATION_PENDING` if external GitHub runner connectivity is absent, plus `docs/PHASE_10_HANDOFF.md` establishing OCI digest, provenance, Cosign, and K8s admission contracts.
