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

## 8. Untrusted Source & Scanner Isolation Rules (Phase 2/3 Guardrails)

- Uploaded ZIP archives must never be executed or extracted with unsafe paths (zip-slip/zip-bomb bounds required in Phase 2).
- Uploaded `Dockerfile`s must never be automatically built (`docker build`).
- The web application must never mount or expose `/var/run/docker.sock`.
- Repository URLs must pass strict `https://` allow-list and SSRF/private-IP blocking before any `git clone` in an isolated worker.

## 9. Frontend Dependency Security Review (`npm audit --omit=dev`)

Observed via `npm audit --omit=dev` against `package-lock.json`:

| Package | Installed | Advisories | Actual Exposure in v2.2 | Upgrade Strategy |
|---|---|---|---|---|
| `react-router` / `react-router-dom` | `6.30.6` | `GHSA-wrjc-x8rr-h8h6` (mod), `GHSA-337j-9hxr-rhxg` (mod), `GHSA-7m2v-44vx-v55w` (mod), `GHSA-x8j4-g9rr-8j87` (high) | **Low**: Client-side SPA only (SSR `deserializeErrors` unused); all `<Link>`/`<Navigate>`/`useNavigate` targets in `src/` are static literals or internal template IDs; `redirect()` unused; short static routes evaluated in browser. | Major upgrade to `react-router-dom@^7.18.7` in a dedicated frontend upgrade PR after validating v7 future-flag behavior and re-running Vitest + all 20 Playwright E2E tests. |
| `zod` | `3.25.76` | `GHSA-mrhx-c7xc-m3w5` (high: memory exhaustion on oversized constrained collections) | **Negligible / None**: All Zod schemas in `AuthPages.tsx`, `ProjectPages.tsx`, and `ScanPages.tsx` validate only short scalar strings and one boolean (`z.array`/`z.set`/`z.map`/`z.record` are not used). | Major upgrade to `zod@^4.6.7` alongside compatible `@hookform/resolvers` upgrade, followed by full `typecheck`, `vitest`, `build`, and Playwright E2E regression run. |
