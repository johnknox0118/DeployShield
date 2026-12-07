# DeployShield Security Architecture (Phase 1)

## 1. Authentication & Session Cookies

- **Model**: Server-side session authentication with `HttpOnly` cookie (`DS_SESSION`), matching `src/services/http/client.ts` (`credentials: "include"`). No tokens are issued for or stored in `localStorage`/`sessionStorage`.
- **Session security**:
  - `sessionFixation().migrateSession()` prevents session fixation on login/register.
  - `maximumSessions(5)` bounds concurrent sessions per user.
  - `demo` flag on `AuthUserDto` is hardcoded to `false`; the backend exposes no `demoLogin` endpoint.
- **Environment separation**:
  - `dev` profile (`http://localhost:5173`): `DS_COOKIE_SECURE=false`, `DS_COOKIE_SAMESITE=Lax` so local HTTP dev works.
  - `prod` profile (HTTPS): `DS_COOKIE_SECURE=true`, `DS_COOKIE_SAMESITE=Strict`, `server.forward-headers-strategy=framework`, and Swagger UI / OpenAPI endpoints disabled.

## 2. CSRF Protection (`XSRF-TOKEN` / `X-XSRF-TOKEN`)

- `CookieCsrfTokenRepository.withHttpOnlyFalse()` issues a readable `XSRF-TOKEN` cookie (matching `src/services/http/client.ts` reading `document.cookie` and echoing `X-XSRF-TOKEN`).
- `CsrfCookieFilter` eagerly materializes the deferred Spring Security 6 `CsrfToken` on GET requests (such as `/api/v1/health` and `/api/v1/auth/me`) so the cookie exists before the SPA sends `POST /api/v1/auth/login` or `/register`.
- `SpaCsrfTokenRequestHandler` handles raw header values from JavaScript `fetch()` while preserving XOR masking for form submissions.

## 3. Credentialed CORS

- Explicit allowed origins configured via `deployshield.cors.allowed-origins` (`DS_CORS_ALLOWED_ORIGINS`, defaulting to `http://localhost:5173` in `dev` and required with no default in `prod`).
- Wildcard `*` is never used alongside `allowCredentials = true`.
- Allowed headers are restricted to `Content-Type`, `Accept`, `X-XSRF-TOKEN`, `X-Requested-With`.

## 4. Password Hashing & Identity Integrity

- Passwords are hashed using `BCryptPasswordEncoder(12)`.
- Public registration (`POST /api/v1/auth/register`) unconditionally assigns `Role.DEVELOPER` server-side; client-supplied roles are never accepted.
- Login errors return generic `401` (`Invalid email or password.`) without enumerating whether an email exists.

## 5. Server-Side RBAC & Multi-Tenant Ownership

- Frontend `can()` checks (`src/app/permissions.ts`) are UX-only.
- Spring Security enforces route-level authentication on `/api/v1/**` (only `/api/v1/health`, `/api/v1/auth/login`, `/api/v1/auth/register` are `permitAll()`).
- `/api/v1/admin/**` requires `ROLE_ADMINISTRATOR`.
- Method-level `@EnableMethodSecurity` and `ProjectAccessGuard` (`@PreAuthorize("@projectAccess.canAccess(#projectId, authentication)")`) enforce organization ownership for all project-scoped operations.

## 6. Sanitized Error Responses & Security Headers

- `server.error.include-stacktrace: never`, `include-message: never`, `include-binding-errors: never`.
- `GlobalExceptionHandler`, `RestAuthenticationEntryPoint`, and `RestAccessDeniedHandler` emit only `{ code, message, fieldErrors }`. Stack traces, SQL states, and exception class names are never serialized.
- Security response headers: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.

## 7. Audit Logging

- `AuditService` records security events (`AUTH_LOGIN`, `AUTH_REGISTER`, `AUTH_LOGOUT`, and `ACCESS_DENIED` / failed logins) in `audit_events` using `Propagation.REQUIRES_NEW` so denied attempts persist even when a transaction rolls back.

## 8. Untrusted Source & Scanner Isolation Rules (Phase 2 Implemented + Phase 3 Guardrails)

- **ZIP Uploads (`ZipSourceIngestionService`)**: Streaming extraction with Apache Commons Compress `ZipFile` verifying actual read bytes (max 50 MB compressed, 250 MB extracted, 25 MB/file, 5,000 files, max depth 20, compression ratio guard, 60s timeout), rejecting ZIP Slip (`..`), absolute/drive/UNC paths, Unix symlinks, encrypted entries, case-colliding duplicate paths, Windows reserved filenames, and nested archives.
- **Public HTTPS Git Imports (`GitSourceIngestionService`)**: Shallow JGit `depth=1` clone with `GitUrlAndSsrfValidator` + `SsrfGuardedHttpConnectionFactory` enforcing exact host allowlist (`github.com`, `gitlab.com`), `https://` port 443 only, no embedded credentials, no proxies, disabled automatic redirects with validated 3xx Location targets, and connection-time DNS resolution + IP pinning blocking loopback, RFC1918, link-local/IMDS (`169.254.169.254`), CGNAT, ULA, and IPv4-mapped IPv6 addresses.
- **Non-execution & Storage Isolation (`SourceStorageService`)**: Extracted files reside under UUID-keyed `storage/sources/{orgId}/{projectId}/{sourceId}/` outside web roots; no uploaded `Dockerfile` is built, no code is executed, and `/var/run/docker.sock` is never mounted.
- **Explicit Admin Bootstrap (`AdminBootstrapRunner`)**: Opt-in via `DEPLOYSHIELD_BOOTSTRAP_ADMIN_EMAIL` and `DEPLOYSHIELD_BOOTSTRAP_ADMIN_PASSWORD` (>= 12 chars); no default admin password exists. Self-demotion, self-disable, cross-org administration, and demoting/disabling the last active administrator are blocked server-side.

## 9. Dependency Security & Scanner Supply Chain Audit

- **Frontend production dependencies (`npm audit --omit=dev`)**: **0 vulnerabilities**. Upgraded `react-router-dom` (`6.30.6 -> 7.18.7`), `zod` (`3.25.76 -> 4.6.7`), `@hookform/resolvers` (`3.9.0 -> 7.0.10`), and `react-hook-form` (`7.53.0 -> 7.66+`) with full `typecheck`, `vitest`, production `build`, and `playwright` regression verification. Six dev-only advisories (`vitest`, `tinypool`, `vite`, `esbuild`) apply strictly to local test/build tooling and are absent from shipped production assets (`dist/`).
  - Audited resolved direct + transitive runtime Maven BOM (`cyclonedx-maven-plugin` across 100 runtime JARs including `jgrapht-core:1.5.3`) using offline Trivy `0.77.0`:
  - Remediated `CVE-2025-4949` (`MEDIUM`, JGit -> `7.8.1.202611041320-r`).
  - Upgraded Spring Boot parent (`3.4.3 -> 3.5.16`) and pinned maintained overrides (`tomcat.version=10.1.62`, `jackson-bom.version=2.21.9`, `postgresql.version=42.7.15`, `commons-lang3.version=3.20.0`, `log4j2.version=2.25.6`), eliminating **97 of 99** resolved transitive CVEs with **0 new CVEs introduced in Phase 4**.
  - Remaining 2 Spring Framework `6.2.19` advisories (`CVE-2026-47884` on `XsltView`, `CVE-2026-47890` on SSE HTML view fragments) require Spring Framework `7.0.9` / Spring Boot `4.x`; neither feature is used in DeployShield's JSON `@RestController` / `SseEmitter` architecture.
- **Public Registration Tenant Isolation**: Public self-registration (`/api/v1/auth/register`) allocates an isolated dedicated `Organization` per user (`OrganizationService.createTenantOrganizationForUser`), preventing unrelated public registrants from viewing or modifying existing tenant workspaces.
- **Intelligence Feed SSRF & Resilience (`IntelligenceHttpClient`)**: External provider requests (`CISA_KEV`, `FIRST_EPSS`, `NVD`, `OSV`) enforce HTTPS-only endpoints, reject private/loopback/link-local targets on initial and up to 2 redirect hops, bound responses at 25 MB, honor HTTP `429 Retry-After`, and keep tenant findings strictly isolated from global reference caches.
- **Scanner runtime & external execution boundary**: `backend` contains zero Docker CLI/`ProcessBuilder` calls; all Trivy container launches are isolated inside `scanner-runner/` behind shared-token authentication and strict path/action validation, running pinned `aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` (`--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network=none --user 65532:65532`). See [SCANNER_SECURITY_MODEL.md](SCANNER_SECURITY_MODEL.md).
- **Phase 5 Contextual Risk Safety**: `StaticDeploymentContextExtractor` parses manifests strictly as static text/YAML (`SafeYamlParser`, symlink rejection, `SourceStorageService` path containment) without running `docker build`, `docker run`, or uploaded code. Unconfigured projects default `AssetContextEntity` to `UNKNOWN` (never inferred from project name). `REVIEWER` cannot mutate asset contexts or profiles, and `@projectAccess.canAccess` + organization scoping enforce multi-tenant isolation across all risk endpoints.
- **Phase 6 Security Graph Safety & Evidence Integrity**: `GraphTopologyExtractor` reuses `SafeYamlParser` + `SourceStorageService` path containment cleanly (`0` `ProcessBuilder` calls in `backend/src/main/java`), enforces `SecretRedactor.redactText` on secret node labels and evidence summaries, preserves explicit uncertainty (`AMBIGUOUS`, `UNKNOWN`, `INFERRED_DEFAULT`, `POTENTIAL`) without fabricating unmatched selector routes, caps graph traversal (`MAX_DEPTH=7`, `MAX_PATHS=50`, `MAX_TIME_MS=1500`), requires `@projectAccess.canAccess` + organization ID scoping on every graph/node/edge/path/compare endpoint, and enforces `DEVELOPER`/`SECURITY_ANALYST`/`ADMINISTRATOR` + CSRF on `/security-graph/regenerate`.
- **Phase 7 Remediation Safety, Read-Only Diffs & Verification Integrity**: `SafeConfigDiffGenerator` and `RemediationRecommendationService` never modify uploaded source files, fabricate missing fixed versions (`FIX_NOT_AVAILABLE`), or leak raw secret tokens (`SecretRedactor` verified in PostgreSQL integration & unit suites). `WhatIfSimulationService` executes strictly on immutable context copies without mutating baseline `Finding`, `RiskEvaluationRun`, or `SecurityGraphSnapshot` rows or inflating `evidenceCoveragePercent`. `RemediationPlanService` blocks manual `VERIFIED` status overrides (`400 VERIFICATION_REQUIRED`), and `RemediationVerificationService` flags deleted manifests or narrowed scanner coverage as `INCONCLUSIVE` and secret removals as `MANUAL_VERIFICATION_REQUIRED`. All mutating routes require `DEVELOPER`/`SECURITY_ANALYST`/`ADMINISTRATOR`, valid CSRF tokens, and strict organization/project isolation.
- **Phase 8 Policy Engine Safety, Separation of Duties & Gate Integrity**: `PolicyValidationService` strictly enforces allowlisted `pr-v1.0` rule types (`31`), typed operators, 50-rule/64 KB limits, and rejects arbitrary script/SpEL expressions. `PolicyVersionService` seals activated policy versions as immutable (`409` on mutation) and `PolicyPrecedenceResolver` prevents project policies from weakening mandatory organization controls. `SecretPolicyEvaluator` & `PolicyEvaluationService` sanitize all outputs via `SecretRedactor` and fail closed (`UNKNOWN`/`REVIEW_REQUIRED`/`BLOCK`) on missing evidence or truncated graphs. `PolicyExceptionService` and `PolicyApprovalService` prohibit self-approval (`SELF_APPROVAL_FORBIDDEN`) and exceptions on non-exceptionable rules, require second-person `SECURITY_ANALYST`/`REVIEWER`/`ADMINISTRATOR` approval, and immediately invalidate dependent `PASS` decisions upon revocation, expiration, scan/checksum drift, or policy activation without rewriting historical decision records. All Phase 8 mutating routes enforce `@projectAccess` + org isolation, CSRF, and RBAC.
- **Phase 9 CI/CD Isolation, Machine Auth & Source-Stage Boundary**: `SecurityConfig` separates stateless `/api/v1/ci/**` (`@Order(1)`, `MachineAuthenticationFilter` disabled from root servlet chain via `FilterRegistrationBean`, ignoring browser cookies and query tokens) from raw-body HMAC `/api/v1/webhooks/**` (`@Order(2)`) and browser session/CSRF (`/api/v1/**`, `@Order(3)`). Machine tokens use 256-bit `SecureRandom` entropy hashed at rest with SHA-256; webhook secrets use AES-256-GCM; webhook payloads are size-bounded before JSON parsing; Git clones ignore untrusted payload URLs and verify exact commit reachability via `RevWalk.isMergedInto`; and `PipelineGateEnforcementService` fails closed (`SOURCE_STAGE_ONLY`) across non-`PASS`, `REVIEW_REQUIRED`, `STALE`, `EXPIRED`, `INVALIDATED`, `UNVERIFIED_ARCHIVE`, or `DISABLED` states.
