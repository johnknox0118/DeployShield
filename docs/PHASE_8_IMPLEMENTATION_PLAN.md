# DeployShield — Phase 8 Implementation Plan: Context-Aware Security Policy Engine & Deployment Gate

## 1. Existing Baseline Inspection
- **Existing V1 Tables (`V1__initial_schema.sql`)**:
  - `policies`: lightweight organization-scoped table (`policy_code`, `name`, `description`, `severity`, `blocking`, `environment_scope`, `threshold`, `enabled`) mapped by `com.deployshield.policy.PolicyEntity` + `PolicyRepository`. Preserved untouched for backward compatibility.
  - `gate_evaluations`: lightweight evaluation log (`project_id`, `scan_id`, `environment`, `result` in `PASS|WARN|FAIL`, `explanation`, `rules_json`, `evaluated_at`) mapped by `com.deployshield.deployment.GateEvaluationEntity` + `GateEvaluationRepository` + `GateResult`. Preserved untouched.
- **Existing Frontend Placeholders**:
  - [PolicyPages.tsx](file:///c:/Users/HP/Desktop/final%20year%20project/src/features/policies/PolicyPages.tsx): `PoliciesPage` (`"Demo policies — stored in frontend state only."`) and `PolicyGatePage` (`"Demo evaluation of mock findings — no deployment is actually blocked or allowed."`) backed only by `mockApi.ts` even though `springApi.ts` already stubs `GET /policies`, `PATCH /policies/{id}`, and `POST /policy-gates/evaluate`.
  - Preserved cleanly when `isDemoMode() === true`, while backend mode delegates to dedicated live Phase 8 views.

---

## 2. Architecture & Component Separation
Clear separation across four independent responsibilities under `com.deployshield.policy` and `com.deployshield.deployment` (or unified `com.deployshield.policy` package + backward-compatible `GateResult`):
1. **Policy Definition & Versioning**: `PolicyRuleRegistry` (`pr-v1.0`, typed catalog + operator allowlist + standards mapping + payload bounds), `PolicyTemplateService` (9 configurable baseline templates), `SecurityPolicyService` & `PolicyVersionService` (draft, edit, validate, activate, deactivate, archive, compare, restore; optimistic concurrency locking via `@Version`).
2. **Scope, Precedence & Contradiction Resolution**: `PolicyScopeResolver` & `PolicyPrecedenceResolver` (`ORGANIZATION` → `PROJECT` → `ENVIRONMENT` across `DEVELOPMENT`, `TESTING`, `STAGING`, `PRODUCTION`; organization mandatory rules cannot be weakened by project rules; stricter project additions compose cumulatively; explicit conflict detection).
3. **Canonical Evidence Collection & Domain Evaluators**:
   - `PolicyEvidenceCollector` (validates same organization, project, source SHA-256 checksum compatibility, scan completion/age, intelligence freshness, DCRS run/assessments, security graph snapshot/completeness, SBOM completeness, and rescan verification runs via injectable `java.time.Clock`).
   - `EvidenceCompletenessEvaluator`, `VulnerabilityPolicyEvaluator`, `ConfigurationPolicyEvaluator`, `SecretPolicyEvaluator`, `SupplyChainPolicyEvaluator`, `ContextualRiskPolicyEvaluator`, `SecurityGraphPolicyEvaluator`.
4. **Gate Decision Engine, Candidate Binding, Exceptions & Approvals**:
   - `DeploymentCandidateService` (source-revision & checksum-bound immutable candidates; explicitly states `"SOURCE_REVISION"` when no verified image digest exists).
   - `PolicyEvaluationService` & `DeploymentGateService` (`gate-v1.0` deterministic evaluation returning `PASS`, `BLOCK`, `REVIEW_REQUIRED`, writing immutable `policy_evaluation_runs`, `policy_rule_results`, `policy_violation_evidence`, `deployment_gate_evaluations`, `deployment_gate_decisions`, `deployment_decision_history`).
   - `DeploymentDecisionService` (server-side freshness/validity checks marking expired/outdated candidates `STALE`/`INVALIDATED` without mutating historical decision snapshots).
   - `PolicyExceptionService` (controlled temporary exceptions `REQUESTED`/`APPROVED`/`REJECTED`/`EXPIRED`/`REVOKED`, blocking self-approval & non-exceptionable mandatory overrides).
   - `PolicyApprovalService` (authorized review workflow resolving review-only / missing-evidence rules when explicitly permitted by policy; never overrides mandatory blocking violations).
   - `PolicySimulationService` (isolated non-authoritative dry-run against historical scans & version comparison).
   - `PolicyAnalyticsService`, `PolicyController`, `DeploymentGateController`.

*Explicit Scope Boundary*: Phase 8 produces authoritative deployment gate decisions and eligibility (`eligible = true` strictly for valid current `PASS`). Actual CI/CD pipeline webhooks and container registry/runtime admission enforcement are explicitly deferred to **Phase 9**.

---

## 3. Safe Typed Rule Schema & Supported Rule Catalog (`pr-v1.0`)
No user-supplied JavaScript, SpEL, Python, or shell evaluation exists. Rules use validated JSON arrays/objects persisted in `security_policy_rules`:
- **Supported Operators**: `EQ`, `NEQ`, `LT`, `LTE`, `GT`, `GTE`, `CONTAINS`, `NOT_CONTAINS` (validated against `RuleValueType`: integer, decimal, boolean, string list).
- **Resource & Payload Bounds**: Max `50` rules per policy version, max `64 KB` JSON payload per version, max `25` target string items per list rule, max `2500 ms` soft budget per gate evaluation (`PARTIAL` / `EVALUATION_ERROR` logged if exceeded).
- **24+ Supported Evidence-Backed Rules**:
  - *Vulnerability*: `MAX_CRITICAL_VULNERABILITIES`, `MAX_HIGH_VULNERABILITIES`, `MAX_CVSS_SCORE`, `MAX_EPSS_SCORE`, `BLOCK_CISA_KEV_VULNERABILITIES`, `BLOCK_FIXABLE_HIGH_CRITICAL_VULNS`, `DISALLOW_VULNERABLE_PACKAGE`, `MAX_UNRESOLVED_MANDATORY_FINDINGS`
  - *Configuration*: `BLOCK_PRIVILEGED_CONTAINER`, `BLOCK_ROOT_EXECUTION`, `BLOCK_PRIVILEGE_ESCALATION`, `BLOCK_EXCESSIVE_CAPABILITIES`, `BLOCK_HOST_NETWORKING`, `BLOCK_SENSITIVE_HOST_MOUNT`, `BLOCK_DOCKER_SOCKET_MOUNT`, `DISALLOW_UNNECESSARY_EXPOSURE`
  - *Secret*: `BLOCK_CONFIRMED_SECRETS`, `REVIEW_UNCERTAIN_SECRETS` (non-exceptionable for critical confirmed credentials when policy marks `exceptionEligible = false`)
  - *Supply Chain*: `REQUIRE_SBOM_ARTIFACT`, `REQUIRE_COMPLETE_DEPENDENCY_GRAPH`, `DISALLOW_COMPONENT_NAME`
  - *Contextual Risk (`DCRS v1.0`)*: `MAX_PROJECT_DCRS_SCORE`, `MAX_FINDING_DCRS_UPPER_BOUND`, `MIN_RISK_EVIDENCE_COVERAGE`
  - *Security Graph (`srg-v1.0` / `pp-v1.0`)*: `MAX_POTENTIAL_PATH_PRIORITY`, `BLOCK_EXPOSED_VULN_WORKLOAD_PATH`, `REQUIRE_COMPLETE_SECURITY_GRAPH`
  - *Freshness & Completeness*: `REQUIRE_COMPLETED_SCAN`, `MAX_SCAN_AGE_HOURS`, `REQUIRE_SCANNER_SUCCESS`, `REQUIRE_RISK_ASSESSMENT`, `REQUIRE_GRAPH_SNAPSHOT`

---

## 4. `gate-v1.0` Decision Algorithm & Missing Evidence Semantics
Rule outcomes: `SATISFIED`, `VIOLATED`, `UNKNOWN`, `NOT_APPLICABLE`, `EVALUATION_ERROR`.
Every rule declares `enforcementMode` (`ENFORCE`, `MONITOR`, `ADVISORY`) and `missingEvidenceBehavior` (`BLOCK`, `REVIEW_REQUIRED`, `ALLOW_WITH_WARNING`).

Deterministic Gate Decision Order:
1. Validate organization/project ownership & candidate binding (`sourceId`, `sourceSha256`, `scanId`, `environment`).
2. Resolve effective active policies for `(orgId, projectId, environment)` ordered `ORGANIZATION` → `PROJECT`, enforcing non-weakening invariants.
3. If zero active enforceable policy rules exist → **`REVIEW_REQUIRED`** (`eligible = false`).
4. Collect & verify evidence against injectable clock (`CURRENT`, `STALE`, `INCOMPLETE`, `FAILED`, `UNAVAILABLE`, `INCOMPATIBLE`).
5. Evaluate each effective rule against collected evidence and apply valid non-expired `APPROVED` exception overrides **only** if `exceptionEligible = true` and scope matches candidate/finding/rule.
6. Compute resolution:
   - **`BLOCK`** (`eligible = false`): At least one unresolved `ENFORCE` rule returned `VIOLATED`, OR returned `UNKNOWN`/`EVALUATION_ERROR` with `missingEvidenceBehavior = BLOCK` (note: even if concurrent `UNKNOWN` / `REVIEW_REQUIRED` conditions exist, both are preserved in explanations and final decision is `BLOCK`).
   - **`REVIEW_REQUIRED`** (`eligible = false`): Zero `BLOCK` conditions exist, AND at least one `ENFORCE` rule returned `UNKNOWN` (`missingEvidenceBehavior = REVIEW_REQUIRED`), or `EVALUATION_ERROR`, or an explicit policy review condition remains unapproved for this candidate+policy version set.
   - **`PASS`** (`eligible = true`): Zero `BLOCK` conditions and zero unresolved `REVIEW_REQUIRED` conditions; any remaining `MONITOR` / `ADVISORY` violations remain visibly logged in `advisoryCount`.

---

## 5. Flyway V8 Database Migration Plan (`V8__phase8_policy_engine.sql`)
Preserves `V1`–`V7` intact and adds normalized tables with strict `organization_id` ownership, foreign keys, check constraints, and covering indexes:
- `security_policies`, `security_policy_versions`, `security_policy_rules`, `security_policy_assignments`
- `deployment_candidates`
- `policy_evaluation_runs`, `policy_rule_results`, `policy_violation_evidence`
- `policy_exceptions`, `policy_exception_history`
- `policy_approval_requests`, `policy_approval_decisions`
- `policy_simulation_runs`
- `deployment_gate_evaluations`, `deployment_gate_decisions`, `deployment_decision_history`

---

## 6. Research & Validation Plan
- **Controlled Vectors (`research-dataset/phase8_policy_vectors.json`)**: `12+` independently labeled `SYNTHETIC_CONTROLLED` scenarios plus `6` held-out fixtures verifying 6 gate baselines (`RAW_SEVERITY_GATE`, `CVSS_THRESHOLD_GATE`, `KEV_ONLY_GATE`, `CONFIGURATION_RULE_GATE`, `CONTEXTUAL_RISK_GATE`, `PROPOSED_CONTEXT_AWARE_POLICY_GATE`).
- **Benchmarks**: Cold JIT warmup + repeated runs across `(10, 50, 100, 500, 1000)` findings x `(5, 20, 50, 100)` rules logging min/avg/median/p95/max latencies, JVM heap delta, and PostgreSQL relation footprints.
- **Verification**: Full backend/runner/live-intel tests, Flyway V8 migration integration test, PostgreSQL constraints, Vitest suite, demo Playwright tests, and live backend `phase8-backend.spec.ts` (`BLOCK` → remediate → rescan → `PASS` + invalidation + expired exception + cross-tenant isolation).
