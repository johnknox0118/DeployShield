# Policy Evidence & Freshness Model

## 1. Canonical Evidence Collection (`PolicyEvidenceCollector`)
Policy evaluation strictly aggregates real, tenant-verified Phase 3–7 database artifacts for a single candidate scan (`scanId`) within `organizationId` and `projectId` — never fabricating container digests, mixing unrelated projects, or substituting `0` for absent telemetry.

Collected inputs:
- **Source & Scan (`ProjectSource`, `Scan`)**: verifies lifecycle state (`COMPLETED` vs `FAILED`/`CANCELLED`/`RUNNING`/`TIMED_OUT`), source SHA-256 checksum parity, core analyzer completion (`Vulnerabilities`, `Misconfigurations`, `Secrets`, `SBOM`), and scan age in hours against injectable UTC `Clock`.
- **Normalized Active Findings (`Finding`)**: excludes `FALSE_POSITIVE` and approved `ACCEPTED` risk records where appropriate while retaining active findings and raw severities cleanly.
- **Vulnerability Intelligence (`VulnerabilityMetadataEntity`, `KevCatalogEntryEntity`, `IntelligenceProviderStatusEntity`)**: records explicit `kevFeedPopulated` & `epssFeedPopulated` booleans. If feeds or per-CVE EPSS metrics are absent, rules emit `UNKNOWN` rather than asserting `epss = 0` or `kev = false`.
- **Supply Chain (`SbomArtifact`, `SbomComponent`, `DependencyGraphDto`)**: verifies CycloneDX SBOM presence and flags partial/incomplete dependency DAGs.
- **Contextual Risk & Graph (`RiskEvaluationRunEntity`, `ProjectRiskSummaryEntity`, `FindingRiskAssessmentEntity`, `SecurityGraphSnapshotEntity`, `PathRiskAssessmentEntity`)**: binds exclusively to `scan.id`; truncated or failed graph snapshots prevent `BLOCK_EXPOSED_VULN_WORKLOAD_PATH` from silently passing (`UNKNOWN`).

## 2. Decision Freshness & Automatic Invalidation (`DeploymentDecisionService`)
Every `GET /deployment-candidates/{candidateId}/eligibility` or `GET /projects/{projectId}/deployment-decisions` request verifies live state against `VALID` decisions without altering the historical `decision` field (`PASS`/`BLOCK`/`REVIEW_REQUIRED`):
1. `STALE` / `EXPIRED`: `validUntil <= clock.instant()` (`24h` default TTL or bounded by earliest applied exception expiration).
2. `STALE` / Checksum Drift: source SHA-256 digest changed relative to candidate `sourceChecksum`.
3. `STALE` / Newer Completed Scan: a newer `COMPLETED` scan completed after candidate `scanId`.
4. `INVALIDATED` / Policy Version Drift: active policy version IDs for `(projectId, environment)` differ from `decision.policyVersionsJson`.
5. `INVALIDATED` / Exception Expiration or Revocation: any exception in `appliedExceptionsJson` is no longer `APPROVED` or has expired.
6. `INVALIDATED` / Approval Revocation: revoking an approved `PolicyApprovalRequestEntity` marks dependent `VALID` approvals `INVALIDATED` immediately (`eligible = false`).
