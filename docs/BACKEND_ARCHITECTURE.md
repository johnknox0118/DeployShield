# DeployShield Backend Architecture (Phase 1)

## 1. Architectural Style

DeployShield's backend is structured as a **Spring Boot 3.4.3 / Java 21 modular monolith** under `backend/src/main/java/com/deployshield`. Each domain capability has an explicit package boundary with clear ownership rules and `package-info.java` documentation, backed by a single ACID PostgreSQL database managed by Flyway.

Why a modular monolith for Phase 1:
- Enforces strict module separation (auth, tenancy, projects, scans, findings, SBOM, risk, graph, remediation, policy, deployment gates, reporting, notifications, audit, admin) without premature distributed-systems operational overhead.
- Supports atomic transactional writes across scan results, findings, risk scores, and audit logs.
- Preserves clean adapter boundaries (`scanner`, `deployment`, `report`) so asynchronous scan workers (e.g., Trivy) can later run in isolated worker processes or containers without exposing Docker sockets to the web tier.

## 2. Technology Stack (`backend/pom.xml`)

| Component | Version / Starter | Purpose |
|---|---|---|
| Java | 21 | LTS runtime & records/pattern matching |
| Spring Boot | `3.4.3` | Web, Security, Data JPA, Validation, Actuator |
| Build Tool | Maven + Maven Wrapper `3.3.2` (`only-script`) | Reproducible builds via `./mvnw` / `mvnw.cmd` |
| Database | PostgreSQL (driver via Spring Boot BOM) | Primary relational store |
| Migrations | `flyway-core` + `flyway-database-postgresql` | Versioned DDL migrations (`V1__initial_schema.sql`) |
| API Docs | `springdoc-openapi-starter-webmvc-ui` `2.8.5` | OpenAPI 3 specification & dev Swagger UI (disabled in `prod`) |
| Testing | JUnit 5, Mockito, Spring Security Test, MockMvc | Controller contract, security, and unit tests |

## 3. Package Boundaries (`com.deployshield.*`)

| Package | Phase 1 Status | Responsibility |
|---|---|---|
| `common` | Implemented | `BaseEntity`, `Environment`, `ApiErrorResponse`, domain exceptions, `GlobalExceptionHandler`, `HealthController` (`GET /api/v1/health`) |
| `config` | Implemented | `SecurityConfig`, `CorsProperties`, `CookieProperties`, `AppProperties`, `SpaCsrfTokenRequestHandler`, `CsrfCookieFilter`, `RestAuthenticationEntryPoint`, `RestAccessDeniedHandler`, `OpenApiConfig` |
| `organization` | Implemented | `Organization` entity, `OrganizationRepository`, `OrganizationService` (tenant ownership root) |
| `user` | Implemented | `User` entity, `Role` enum, `UserRepository` |
| `auth` | Implemented | `AuthController`, `AuthService`, `DeployShieldPrincipal`, `DeployShieldUserDetailsService`, `LoginRequest`, `RegisterRequest`, `AuthUserDto` |
| `audit` | Implemented | `AuditEvent` entity, `AuditResult`, `AuditEventRepository`, `AuditService` (`REQUIRES_NEW` audit persistence) |
| `project` | Schema + Guard Implemented | `Project`, `ProjectSource`, repositories, `ProjectAccessGuard` (`@projectAccess` SpEL ownership check); REST endpoints planned for Phase 2 |
| `scanner` | Schema Implemented | `Scan`, `ScanStatus`, `ScanRepository`; scan execution, SSE streaming, and sandboxed Trivy integration planned for Phase 2/3 |
| `finding` | Schema Implemented | `Finding`, `Severity`, `FindingType`, `FindingStatus`, `FindingRepository`; REST endpoints planned for Phase 2/3 |
| `sbom` | Schema Implemented | `SbomComponent`, `DependencyType`, `SbomComponentRepository`; CycloneDX ingestion planned for Phase 3 |
| `risk` | Schema Implemented | `RiskAssessment`, `RiskAssessmentRepository`; contextual risk engine planned for Phase 4 |
| `graph` | Schema Implemented | `GraphNodeEntity`, `GraphEdgeEntity`, enums, repositories; security graph builder planned for Phase 4 |
| `remediation` | Schema Implemented | `RemediationActionEntity`, `RemediationEffort`, `RemediationState`, repository; remediation planner planned for Phase 4 |
| `policy` | Schema Implemented | `PolicyEntity`, `PolicyRepository`; policy CRUD planned for Phase 5 |
| `deployment` | Schema Implemented | `GateEvaluationEntity`, `GateResult`, `GateEvaluationRepository`; deployment gate engine planned for Phase 5 |
| `report` | Schema Implemented | `ReportEntity`, `ReportFormat`, `ReportRepository`; report export planned for Phase 5 |
| `notification` | Schema Implemented | `NotificationEntity`, `NotificationRepository`; alert dispatch planned for Phase 5 |
| `admin` | Boundary Defined | Package contract documented (`ROLE_ADMINISTRATOR` enforced on `/api/v1/admin/**` in `SecurityConfig`); user/audit/scanner-health endpoints planned for Phase 2/5 |

> Per Phase 1 scope rules, no placeholder REST controllers or fake mock services were added to unimplemented domain modules.

## 4. Frontend Connectivity Architecture

- `src/services/adapters/index.ts` selects `SpringDeployShieldApi` when `VITE_USE_BACKEND=true`, otherwise `MockDeployShieldApi`.
- `src/services/http/client.ts` targets `VITE_API_BASE_URL` (default `/api/v1`), sends `credentials: "include"`, and echoes `XSRF-TOKEN` cookie as `X-XSRF-TOKEN` on non-safe methods.
- `vite.config.ts` proxies `/api` to `VITE_DEV_PROXY_TARGET` (default `http://localhost:8080`) during local Vite development so cookies remain same-origin on `http://localhost:5173`.
- Cross-origin requests from `http://localhost:5173` are also permitted via `DS_CORS_ALLOWED_ORIGINS` with `allowCredentials=true`.
