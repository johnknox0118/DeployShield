# CI/CD Security Threat Model & Abuse Prevention (`Phase 9`)

## 1. Trust Boundaries
1. **Untrusted Internet / Webhook Boundary (`/api/v1/webhooks/github/{integrationId}`)**: Arbitrary HTTP callers reaching webhook endpoints without user cookies. Protected by raw-byte `X-Hub-Signature-256` HMAC-SHA256 verification, payload cap (`256 KB`), strict `X-GitHub-Delivery` database deduplication, canonical repository verification, and zero direct execution of payload commands or clone URLs.
2. **Untrusted CI Runner / Bearer Client Boundary (`/api/v1/ci/**`)**: Stateless opaque bearer credentials (`dsp_m_*`) mapped cleanly to a single `(organizationId, integrationId, projectId)`. Separated completely from session cookies and CSRF routes via an `@Order(1)` Spring Security filter chain.
3. **Browser Session Boundary (`/api/v1/integrations/**`, `/api/v1/pipeline-executions/**`)**: Authenticated `HttpOnly` session cookies + `X-XSRF-TOKEN` + `@projectAccess` + strict RBAC (`ADMINISTRATOR`/`SECURITY_ANALYST` for credential & integration mutations).
4. **Source Repository & Scanner Execution Boundary**: Reuses Phase 2/3 `GitUrlAndSsrfValidator`, `SsrfGuardedHttpConnectionFactory`, `SourceStorageService` path containment, and `scanner-runner` pinned isolated containers (`--network=none`, `65532:65532`). Zero Docker builds, zero uploaded script execution.

## 2. Threat Scenarios & Concrete Mitigations

| Threat | Mitigation Implemented in Phase 9 |
|---|---|
| **Stolen / leaked machine bearer tokens** | `SecureRandom` 256-bit secret; only SHA-256 `token_hash` persisted; plaintext displayed once at generation/rotation; never logged, cached in browser storage, or accepted via URL query params; short configurable expiration + immediate revocation. |
| **Credential privilege escalation** | Scoped to `pipeline:trigger`, `pipeline:read`, `pipeline:cancel`, `gate:read`. Machine filter chain rejects admin, policy CRUD, exception/review approval, finding mutation, and cross-project/cross-org calls. |
| **Webhook forgery / payload tampering** | `WebhookSignatureVerifier` reads exact raw HTTP bytes and compares `sha256=<hex>` with constant-time `MessageDigest.isEqual` using AES-256-GCM decrypted integration webhook secret. Missing/malformed signatures return `401`/`403` and audit `DENIED`. |
| **Webhook replay / duplicate scans** | Unique database constraint `(integration_id, provider_delivery_id)` in `ci_webhook_deliveries` prevents concurrent or delayed duplicate deliveries from creating duplicate scans or executions. Residual note: GitHub webhook `push` events omit signed timestamps; replay protection relies on durable `X-GitHub-Delivery` deduplication plus source checksum/run deduplication. |
| **Repository impersonation / arbitrary clone SSRF** | Clone URL always resolves from server-side `ci_integrations.repository_url` (`canonical_repo_identity`), ignoring payload `clone_url`; `GitUrlAndSsrfValidator` enforces `https://github.com|gitlab.com`, port 443, public DNS/IP pinning. |
| **Commit substitution / branch bypass** | JGit checkout explicitly checks out requested 40-hex `commitSha` inside allowed `gitRef` (verified against `allowed_git_refs_json`), verifies `HEAD == commitSha`, computes deterministic SHA-256 `manifestDigest`, and rejects mismatched SHAs (`COMMIT_MISMATCH`) or refs (`REF_NOT_ALLOWED`). |
| **Source archive substitution** | Unverified archive uploads set `source_verification_status = UNVERIFIED_ARCHIVE`; gate enforcement denies protected `SOURCE_STAGE_ONLY` continuation unless verified commit identity is present. |
| **Stale gate / policy drift / revoked exception bypass** | `PipelineGateEnforcementService` revalidates live state immediately before permitting continuation (`DeploymentDecisionService`: TTL, newer scans, source checksum parity, active policy version drift, exception/approval revocation, integration disablement, credential validity). Historical `PASS` never auto-extends on polling. |
| **Pipeline execution DoS / queue exhaustion** | Fixed bounded queue & worker permits in `PipelineJobDispatcher` + sliding-window per-integration & IP rate limiter (`MachineRateLimiter`). |
| **Secret / token / internal path leakage & log injection** | `SecretRedactor` + log newline sanitization (`[\r\n] -> " "`), strict DTO whitelisting, zero stack traces or storage paths returned to CI clients. |
| **Source-to-image identity confusion** | Every gate response emits `authorizationScope = "SOURCE_STAGE_ONLY"`; `sourceChecksum` is never placed in `imageDigest`, preserving the Phase 10 boundary for Cosign/OCI digest enforcement. |
| **Untrusted GitHub workflow PR execution** | Documented least-privilege `permissions`, `push`-only / protected environment triggers, zero `pull_request_target` on untrusted fork builds, zero `${{ github.event.* }}` interpolation inside shell scripts. |

## 3. Residual Risks & Explicit Boundaries
- **GitHub `X-GitHub-Delivery` Retention & Timestamps**: GitHub webhook `push` headers do not carry an HMAC-signed timestamp; uniqueness enforcement depends on retaining delivery IDs in PostgreSQL.
- **Repository Administrator Bypass**: An organization's GitHub repository administrator can alter branch protection rules externally; DeployShield enforces gate validity server-side (`SOURCE_STAGE_ONLY`), while GitHub status check protection prevents normal PR merges.
- **Post-Source Build Mutations (TOCTOU)**: Between a Phase 9 source-stage `PASS` and runtime container deployment, build pipelines could mutate dependencies or Dockerfile outputs; Phase 10 addresses this via OCI image digest scanning, provenance verification, and Kubernetes admission webhooks.
