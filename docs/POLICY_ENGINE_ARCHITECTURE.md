# Policy Engine Architecture (`gate-v1.0`)

## 1. Purpose & Design Principles
Phase 8 introduces DeployShield's typed, evidence-grounded **Context-Aware Security Policy Engine** (`com.deployshield.policy`, engine version `gate-v1.0`, rule registry `pr-v1.0`) on top of immutable Phase 1–7 artifacts.

Core invariants enforced across backend and database layers:
1. **No Arbitrary Code or Expression Evaluation**: Rules select strictly from an explicit allowlist of typed rule types (`PolicyRuleRegistry`) and bounded typed operators (`EQ`, `NEQ`, `LT`, `LTE`, `GT`, `GTE`, `CONTAINS`, `NOT_CONTAINS`). SpEL, Groovy, OGNL, regex-DoS, and script payloads are rejected at validation time (`PolicyValidationService`).
2. **Immutable Activated Policy Versions**: Activating a version seals `rules_payload_json`, `immutable_checksum` (SHA-256), and normalized `security_policy_rules`. Updates to non-`DRAFT` versions fail with `409 Conflict`; changes clone into a new draft (`restore`).
3. **Fail-Closed & Honest Missing Evidence**: Missing scan, intelligence (KEV/EPSS), DCRS risk runs, SBOM artifacts, or truncated security graphs never silently become safe defaults (`0`, `false`, or `PASS`). Instead, rules emit `UNKNOWN` and resolve per rule configuration (`BLOCK`, `REVIEW_REQUIRED`, or explicit advisory). Zero active matching policies resolve to `REVIEW_REQUIRED`, never implicit `PASS`.
4. **Candidate-Bound Eligibility & Invalidations**: Decisions are bound to `(organizationId, projectId, scanId, sourceChecksum, environment, policyVersionIds)`. Drift in active policy versions, newer project scans, source checksum mismatch, elapsed TTL (`24h`), or revoked/expired exceptions immediately invalidates deployment eligibility (`INVALIDATED` / `STALE` / `EXPIRED`) while preserving the immutable historical gate record.
5. **Strict Boundary Prior to Phase 9**: Phase 8 computes authoritative deployment readiness decisions via API/UI (`eligible: true/false`); it does **not** invoke external cluster controllers, CI/CD webhooks, or runtime admission hooks (reserved for Phase 9).

## 2. Backend Module Layout (`com.deployshield.policy`)
- **Configuration & Enums**: `PolicyClockConfig` (injectable UTC `Clock`), `PolicyScope`, `PolicyStatus`, `PolicyEnforcementMode`, `PolicyOperator`, `PolicyRuleCategory`, `MissingEvidenceBehavior`, `PolicyRuleOutcome`, `GateDecisionType`, `EvidenceFreshnessState`, `DecisionValidityStatus`, `PolicyExceptionStatus`, `ApprovalRequestStatus`.
- **Entities & Repositories (`V8__phase8_policy_engine.sql`)**: 16 normalized PostgreSQL tables + 16 JPA repositories in `PolicyRepositories.java`.
- **Authoring & Resolution**: `PolicyRuleRegistry`, `PolicyValidationService`, `PolicyTemplateService`, `SecurityPolicyService`, `PolicyVersionService`, `PolicyScopeResolver`, `PolicyPrecedenceResolver`.
- **Evidence & Evaluators**: `PolicyEvidenceCollector`, `PolicyEvalMath`, `EvidenceCompletenessEvaluator`, `VulnerabilityPolicyEvaluator`, `ConfigurationPolicyEvaluator`, `SecretPolicyEvaluator`, `SupplyChainPolicyEvaluator`, `ContextualRiskPolicyEvaluator`, `SecurityGraphPolicyEvaluator`.
- **Orchestration & Governance**: `PolicyEvaluationService`, `DeploymentCandidateService`, `DeploymentGateService`, `DeploymentDecisionService`, `PolicyExceptionService`, `PolicyApprovalService`, `PolicySimulationService`, `PolicyAnalyticsService`, `PolicyController`, `DeploymentGateController`.
