# Policy Exceptions & Manual Review Approval Workflow

## 1. Bounded Temporary Policy Exceptions (`PolicyExceptionService`)
Temporary exceptions provide an auditable, time-bounded risk mitigation workflow without modifying underlying findings or disabling security scanners:
- **Strict Scope & Duration**: Duration is capped strictly between **1 and 90 days** (`DEFAULT_DURATION_DAYS = 14`, `MAX_DURATION_DAYS = 90`). Requires an explicit justification (`>= 8` characters), optional compensating controls, supporting evidence, and binding to `(projectId, ruleCode)` plus optional `(policyId, candidateId, findingId)`.
- **Non-Exceptionable Rule Lock**: Rules marked mandatory non-exceptionable in `PolicyRuleRegistry` (including `BLOCK_CONFIRMED_SECRETS`, `REVIEW_UNCERTAIN_SECRETS`, `BLOCK_PRIVILEGED_CONTAINER`, `BLOCK_SENSITIVE_HOST_MOUNT`, `BLOCK_DOCKER_SOCKET_MOUNT`, `REQUIRE_COMPLETED_SCAN`, `REQUIRE_SCANNER_SUCCESS`, `REQUIRE_RISK_ASSESSMENT`, `REQUIRE_SBOM_ARTIFACT`) reject exception creation immediately (`400 NON_EXCEPTIONABLE_RULE`).
- **Separation of Duties (SoD)**: `approveException` strictly rejects requests where `exc.getRequestedByUserId().equals(principal.getUserId())` (`SELF_APPROVAL_FORBIDDEN`), and requires role `SECURITY_ANALYST`, `REVIEWER`, or `ADMINISTRATOR`.
- **Gate Bound & Revocation**: Applying an approved exception caps the resulting gate decision `validUntil` at `min(decidedAt + 24h, exception.expiresAt)`. Revoking an exception transitions any dependent active `VALID` decisions to `INVALIDATED` and sets `eligible = false` while appending immutable rows in `policy_exception_history` and `deployment_decision_history`.

## 2. Candidate-Bound Manual Review Approvals (`PolicyApprovalService`)
Manual review requests (`PENDING` -> `APPROVED` / `REJECTED` / `REVOKED` / `EXPIRED`) resolve `REVIEW_REQUIRED` holds **only when zero blocking violations exist**:
- Bounded window: **1 to 168 hours** (`DEFAULT_DURATION_HOURS = 48`).
- Strictly bound to `(candidateId, policyVersionsSnapshot)`. Any policy change (`v1.0 -> v2.0`) invalidates prior approval scope.
- Enforces Separation of Duties (`SELF_APPROVAL_FORBIDDEN` for self-approval) and automatically invalidates dependent `VALID` decisions if revoked.
