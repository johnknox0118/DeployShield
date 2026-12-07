# DeployShield Phase 9 CI/CD Architecture

## Scope & Boundary (`SOURCE_STAGE_ONLY`)

Phase 9 extends DeployShield's source ingestion, scanning (Phases 3–4), DCRS contextual risk assessment (Phase 5), attack relationship graph (Phase 6), remediation planning (Phase 7), and policy gate engine (Phase 8) into continuous CI/CD workflows with strict fail-closed enforcement.

All automated Phase 9 authorizations terminate strictly at **`authorizationScope = SOURCE_STAGE_ONLY`**. Container image provenance, Cosign signatures, image registry scanning, and Kubernetes admission webhooks remain cleanly separated into Phase 10.

## System Topology

1. **Browser Control Plane (`/api/v1/integrations/**`, `/api/v1/pipeline-executions/**`, `/api/v1/notifications/**`)**:
   - Protected by `SecurityConfig` `@Order(3)` stateful `HttpSession` + `CookieCsrfTokenRepository` CSRF + CORS + RBAC (`ADMINISTRATOR` / `SECURITY_ANALYST` for mutating actions).
2. **Stateless Machine API (`/api/v1/ci/**`)**:
   - Isolated behind `@Order(1)` `ciMachineSecurityFilterChain` using `MachineAuthenticationFilter` (disabled from root servlet auto-registration via `FilterRegistrationBean`), stateless sessions, zero cookies accepted, query-string bearer tokens rejected, rate-limited per IP and credential, and authorized solely via hashed 256-bit `dsp_m_dsc_...` credentials + explicit `MachineScope` checks.
3. **HMAC Webhook Receiver (`/api/v1/webhooks/github/{integrationId}`)**:
   - Isolated behind `@Order(2)` `webhookSecurityFilterChain`. Reads bounded raw bytes BEFORE parsing JSON or validating delivery deduplication, computes constant-time HMAC-SHA256 against AES-256-GCM decrypted integration secrets, rejects tampered/unconfigured deliveries, and ignores untrusted payload clone URLs.
4. **Verified Source & Asynchronous Pipeline Runner**:
   - `GitSourceIngestionService.ingestVerifiedCommit` clones only the server-configured `repository_url`, checks ref-reachability (`RevWalk.isMergedInto`), verifies exact commit SHA checkout, copies clean files (excluding `.git` and symlinks), builds SHA-256 manifest inventory, triggers `ScanService` -> `ScanWorker` -> `PipelineGateEnforcementService` (`DeploymentCandidateService` + `DeploymentGateService`).
