# Phase 9 CI/CD Enforcement Research Evaluation & Performance Report

## 1. Controlled Evaluation Methodology

- **Test Harness**: `PipelineResearchEvaluationTest` executing `research-dataset/phase9_ci_gate_vectors.json` (`18` curated scenarios) plus full-stack validation inside `Phase9PostgresIntegrationTest`.
- **Category Separation** (never collapsed into a single undifferentiated pass metric):
  1. **Enforcement Correctness (`11/11`)**: `PASS`, `BLOCK`, `REVIEW_REQUIRED`, `UNVERIFIED_ARCHIVE`, `VERIFICATION_FAILED`, commit `MISMATCH`, `DISABLED`/`REVOKED` integration, ineligible `PASS`, lingering blocking violations, unresolved manual review requirements.
  2. **Drift & Expiry Invalidation (`3/3`)**: Policy drift (`STALE`), decision TTL expiration (`EXPIRED`), exception revocation (`INVALIDATED`).
  3. **Authentication & Scope Rejection (`3/3`)**: Tampered HMAC-SHA256 / invalid machine token rejection, browser cookie rejection on `/api/v1/ci/**`, cross-integration isolation.
  4. **Technical Fail-Closed (`1/1`)**: Backend unavailability and malformed gate schema handling returning non-zero exit codes in `deployshield-gate.mjs`.
- **Result File**: `research-dataset/results/phase9_evaluation_results.json` (`18/18`, `100.0%`, `0` false allows).

## 2. Micro-Benchmark Latency (`PipelinePerformanceBenchmarkTest`)

Executed across `10,000` measured iterations following a `500`-iteration JVM JIT warmup (`research-dataset/results/phase9_performance_results.json`):

- **Machine Token SHA-256 + Constant-Time Verification**: `5.315 µs` avg
- **Webhook Raw-Byte HMAC-SHA256 Verification**: `5.698 µs` avg
- **Deterministic Continuation Truth-Table Rule**: `66.17 ns` avg

## 3. Limitations & External Validation Scope

Controlled vector accuracy confirms fail-closed correctness across engineered scenarios and local PostgreSQL/JGit/Trivy integration flows. External GitHub Actions runner validation (`LIVE_CI_VALIDATION_PENDING`) remains dependent on external repository secret binding and internet-reachable HTTPS endpoint exposure.
