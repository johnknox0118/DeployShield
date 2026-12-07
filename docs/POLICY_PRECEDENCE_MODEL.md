# Policy Precedence & Non-Weakening Model

## 1. Scope Hierarchy
`PolicyScopeResolver` collects all `ACTIVE` policies in the caller's organization (`organizationId`) whose `activeVersionId` is non-null (`ACTIVE` version), matching:
1. **Organization-wide policies** (`scope = ORGANIZATION`): match any project in the organization (or optional specific project) whose `environmentScope` is `ALL` or equals the target deployment environment (`DEVELOPMENT`, `TESTING`, `STAGING`, `PRODUCTION`).
2. **Environment-scoped baselines** (`scope = ENVIRONMENT`): match target environment across organization/project.
3. **Project-scoped policies** (`scope = PROJECT`): match strictly `policy.projectId == candidate.projectId` and target environment.

Deterministic ordering places `ORGANIZATION` mandatory policies first, followed by `ENVIRONMENT`, followed by `PROJECT`, and sorts lexicographically by `policyKey` for tie-breaking.

## 2. Non-Weakening Guarantees (`PolicyPrecedenceResolver`)
Combined effective policies execute under **strict logical conjunction (AND)** with mandatory non-weakening guarantees:
- **Rule Mode Lock**: If an active mandatory `ORGANIZATION` policy includes a rule of `ruleType` under `ENFORCE`, a `PROJECT`-scoped rule of the same `ruleType` configured as `MONITOR` or `ADVISORY` **cannot downgrade or suppress** the organization rule. Both rules remain visible in `effectiveRules`, and `conflictsDetected` records `RETAINED_STRICTER_ORG_RULE`.
- **Numeric Threshold Non-Weakening**: If a `PROJECT` rule specifies a looser numeric cap (e.g., `MAX_CRITICAL_VULNERABILITIES <= 5` vs mandatory org `<= 0`, or lower `MIN_RISK_EVIDENCE_COVERAGE >= 20` vs org `>= 50`), `PolicyPrecedenceResolver` flags `RETAINED_STRICTER_ORG_THRESHOLD` in `conflictsDetected`. Because combined rules require ALL `ENFORCE` rules to hold, the tighter organization limit governs gate eligibility (`BLOCK`).
- **Exception Eligibility Lock**: For registry controls marked `defaultExceptionEligible = false` (such as `BLOCK_CONFIRMED_SECRETS`, `BLOCK_PRIVILEGED_CONTAINER`, `BLOCK_DOCKER_SOCKET_MOUNT`, `REQUIRE_COMPLETED_SCAN`), `SecurityPolicyService` permanently coerces `exceptionEligible = false` regardless of client request overrides.
