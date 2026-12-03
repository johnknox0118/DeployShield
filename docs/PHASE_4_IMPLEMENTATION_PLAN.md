# DeployShield — Phase 4 Implementation Plan

## 1. Current State Verified (Post `phase-3-checkpoint`, Commit `a1dc64f`)

- **Phase 3 Security Closure Complete**:
  - `deployshield-scanner-runner` runs strictly outside the Spring Boot web JVM on loopback HTTP (`X-DeployShield-Runner-Token`) with strict structural path/scanner validation and zero `ProcessBuilder`/Docker access inside `backend/`.
  - Public `/api/v1/auth/register` creates an isolated tenant `Organization` per user (`OrganizationService.createTenantOrganizationForUser`).
  - `backend/pom.xml` upgraded to `spring-boot-starter-parent` `3.5.16` with maintained overrides (`tomcat 10.1.62`, `jackson 2.21.9`, `postgresql 42.7.15`, `commons-lang3 3.20.0`, `log4j2 2.25.6`, `jgit 7.8.1`), eliminating 97 of 99 transitive CVEs on resolved runtime JARs.
- **Current Database & Findings/SBOM Model (`V1`..`V3`)**:
  - `findings`: persisted normalized/deduplicated records keyed by `fingerprint = SHA-256(sourceId, ...)`, missing cross-revision `comparison_key`, CVSS authority/score fields, PURL, CWE IDs, and review audit history. Currently `FindingStatus` is `{OPEN, ACCEPTED, RESOLVED, FALSE_POSITIVE}`.
  - `sbom_artifacts` & `sbom_components`: stores CycloneDX file SHA-256 + flat components (`name`, `version`, `ecosystem`, `dependency_type`, `license`, `parent_component`), missing CycloneDX `serialNumber`, tool metadata, `purl`/`bom-ref`/`cpe`/`hashes`, license source/expressions, dependency edge tables, `UNKNOWN` relationship confidence, and explicit `component_vulnerabilities` join mappings.

## 2. Phase 4 Scope & Architecture Boundaries

Phase 4 transforms persisted scans, findings, and SBOM artifacts into a verifiable **Vulnerability and Software Supply Chain Intelligence Platform** while strictly deferring contextual risk scoring, attack graphs, remediation simulation, and deployment gates to Phases 5–7.

### 2.1 Modular Backend Subsystems
1. **`com.deployshield.intelligence`**:
   - Provider SPI (`IntelligenceProvider`) with independent public providers: `TRIVY` (offline from scan artifacts), `CISA_KEV`, `FIRST_EPSS`, `NVD`, and `OSV`.
   - SSRF/timeout/size-bounded HTTP sync (`IntelligenceHttpClient`), atomic local cache files (`storage/intel-cache/{provider}`), retry with exponential backoff + HTTP 429 rate-limit handling, concurrent sync lock, and `IntelligenceHealthService`.
   - `VulnerabilityEnrichmentService` & `VulnerabilityIntelligenceService`: computes live/cached enrichment view for CVE findings preserving scanner severity separately from external advisory severity (`REJECTED`/`DISPUTED`/`WITHDRAWN` respected; missing CVSS/EPSS explicitly `null`/unknown; KEV distinguished across `LISTED`, `NOT_LISTED`, `UNAVAILABLE_OR_STALE`).
2. **`com.deployshield.sbom` & `com.deployshield.packageidentity`**:
   - Canonical PURL & coordinate parser (`PackageIdentityService`) normalizing Maven, npm, PyPI, Go, NuGet, and OS ecosystems cleanly without cross-ecosystem collisions.
   - `SbomService` extension + idempotent startup/on-demand Phase 3 artifact backfill extracting `serialNumber`, tool metadata, `purl`, `bom-ref`, `cpe`, hashes, SPDX licenses + sources, and explicit CycloneDX `dependencies[]` edges into `sbom_dependency_edges`.
   - `VulnerabilityCorrelationService`: maps vulnerabilities strictly by PURL/BOM-ref or exact `(ecosystem, name, version)` coordinate into `component_vulnerabilities`, isolating ambiguous/unmatched findings separately.
   - `DependencyGraphService` (powered by `org.jgrapht:jgrapht-core` `1.5.3`): cycle-safe directed graph computation, BFS shortest path from root, depth labeling where supported, and explicit `incompleteGraph` marking when CycloneDX edges are absent.
3. **`com.deployshield.comparison`, `finding`, & `analytics`**:
   - `ScanComparisonService`: stable cross-revision `comparison_key` comparing two same-project scans while reporting scanner/DB/rule version drift and refusing false remediation claims on failed/partial scans.
   - `FindingService` & `FindingReviewHistory`: role-gated transitions across `{OPEN, UNDER_REVIEW, REVIEWED, ACCEPTED, RESOLVED, FALSE_POSITIVE}`, mandatory justification for `FALSE_POSITIVE`/`ACCEPTED`, optional `scope`/`expiresAt`, immutable scanner evidence, and audit logging.
   - `SupplyChainAnalyticsService`: database-backed project and scan analytics (KEV count, EPSS coverage, fix availability states, license inventory, direct/transitive/unknown counts, historical trend).

## 3. Planned Flyway `V4` Migration & APIs

- **Flyway `V4__phase4_supply_chain_intelligence.sql`**: adds global intelligence tables (`vulnerability_metadata`, `vulnerability_aliases`, `kev_catalog_entries`, `intelligence_provider_status`, `intelligence_sync_history`), extends `findings`, `sbom_artifacts`, `sbom_components`, and adds `package_identities`, `sbom_dependency_edges`, `component_vulnerabilities`, `finding_review_history`, and `scan_comparisons`.
- **REST Endpoints (`/api/v1`)**:
  - `GET /findings/{id}/intelligence`, `POST /findings/{id}/review`, `GET /findings/{id}/history`
  - `GET /projects/{projectId}/components`, `GET /projects/{projectId}/components/{componentId}`, `GET /projects/{projectId}/dependency-graph`, `GET /projects/{projectId}/licenses`
  - `GET /projects/{projectId}/sbom/artifacts`, `GET /projects/{projectId}/sbom/artifacts/{artifactId}/download`
  - `GET /projects/{projectId}/scans/compare?baselineScanId=...&targetScanId=...`, `GET /analytics`
  - `GET /admin/intelligence-health`, `POST /admin/intelligence/sync`

## 4. Acceptance & Verification Gates

- Real PostgreSQL integration against `deployshield_test` with Flyway `V1..V4` (`ddl-auto: validate`).
- Deterministic unit tests using captured public JSON samples + isolated live provider smoke tests + browser Playwright E2E in both demo and live backend modes + research dataset JSON/CSV artifact export under `research-dataset/`.
