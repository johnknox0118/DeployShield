# Phase 7 — Remediation Plan Workflow

`RemediationPlanService` manages persistent auditable plans across `remediation_plans`, `remediation_plan_items`, and `remediation_status_history`.

## Lifecycle States (`RemediationPlanStatus`)
`PROPOSED` → `PLANNED` → `IN_PROGRESS` → `READY_FOR_VERIFICATION` → (`VERIFIED` | `VERIFICATION_FAILED` via `RemediationVerificationService` only) | `DEFERRED` | `REJECTED` | `ARCHIVED`.

## Integrity Controls
1. **Manual Self-Verification Blocked (`VERIFICATION_REQUIRED`)**: Calling `PATCH /api/v1/remediation-plans/{planId}/items/{itemId}` with `status = VERIFIED` raises `400 BadRequestException ("Items cannot be manually set to VERIFIED without running rescan verification.")`.
2. **Organization-Scoped Assignees**: Assignee lookup enforces matching `organizationId` so cross-tenant user UUIDs cannot be linked.
3. **Immutable Status History**: Every plan creation, item addition, status update, archival, and verification transition appends an immutable entry in `remediation_status_history` recording `from_status`, `to_status`, `changed_by_email`, `note`, and timestamp.
4. **RBAC Enforcement**: Mutating plan endpoints require `DEVELOPER`, `SECURITY_ANALYST`, or `ADMINISTRATOR` roles and valid CSRF tokens; `REVIEWER` receives `403 Forbidden`.
