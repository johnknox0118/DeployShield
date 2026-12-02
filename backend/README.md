# DeployShield Backend (Phase 1 Foundation)

Java 21 + Spring Boot 3.4 modular monolith providing the security, persistence, Flyway schema, and health foundation for DeployShield.

## Prerequisites

- **Java JDK 21** (Eclipse Temurin 21 or equivalent)
- **PostgreSQL 16** (or Docker + Docker Compose using the root `docker-compose.yml`)
- **Maven**: optional — use the included Maven Wrapper (`./mvnw` / `mvnw.cmd`) once Java 21 is on `PATH`.

## Configuration

Copy `backend/.env.example` to `backend/.env` (or export environment variables in your shell). Never commit `.env` files or hardcoded passwords.

Required variables:

| Variable | Description | Example |
|---|---|---|
| `DB_URL` | PostgreSQL JDBC URL | `jdbc:postgresql://localhost:5432/deployshield` |
| `DB_USERNAME` | PostgreSQL username | `deployshield` |
| `DB_PASSWORD` | PostgreSQL password (required, no default) | — |
| `SPRING_PROFILES_ACTIVE` | `dev` (localhost HTTP) or `prod` (HTTPS) | `dev` |
| `DS_CORS_ALLOWED_ORIGINS` | Explicit allowed frontend origins | `http://localhost:5173` |
| `DS_COOKIE_SECURE` | `false` on HTTP localhost, `true` in production HTTPS | `false` |
| `DS_COOKIE_SAMESITE` | Cookie `SameSite` policy (`Lax` or `Strict`) | `Lax` |

## Local Startup

1. Start PostgreSQL from the repository root:
   ```bash
   cp .env.example .env
   # Edit .env and set POSTGRES_PASSWORD
   docker compose up -d
   ```
2. Export backend variables (PowerShell example):
   ```powershell
   $env:DB_URL = "jdbc:postgresql://localhost:5432/deployshield"
   $env:DB_USERNAME = "deployshield"
   $env:DB_PASSWORD = "<your-local-password>"
   $env:SPRING_PROFILES_ACTIVE = "dev"
   ```
3. Build and run unit tests:
   ```bash
   cd backend
   ./mvnw test       # Windows: .\mvnw.cmd test
   ```
4. Start Spring Boot:
   ```bash
   ./mvnw spring-boot:run   # Windows: .\mvnw.cmd spring-boot:run
   ```
5. Verify health:
   ```bash
   curl -i http://localhost:8080/api/v1/health
   ```
6. Connect the frontend in backend mode (from repository root):
   ```powershell
   $env:VITE_USE_BACKEND = "true"
   npm run dev
   ```

## Phase 1 Endpoints

- `GET /api/v1/health` — verifies database connectivity (`SELECT 1`) and returns `{ status, version, checkedAt }`.
- `POST /api/v1/auth/register` — registers a `Developer` account with BCrypt password hashing and establishes an `HttpOnly` session cookie.
- `POST /api/v1/auth/login` — authenticates credentials and establishes an `HttpOnly` session cookie.
- `GET /api/v1/auth/me` — returns the authenticated `AuthUser` (`demo: false`) or `401` (`UNAUTHENTICATED`).
- `POST /api/v1/auth/logout` — invalidates the server session and clears cookies (`204`).
- `GET /actuator/health` — infrastructure readiness endpoint.
