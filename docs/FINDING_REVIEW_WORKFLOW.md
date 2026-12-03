# Governed Finding Review & Audit Workflow (Phase 4)

## State Lifecycle (`FindingStatus`)

- `OPEN`
- `UNDER_REVIEW`
- `REVIEWED`
- `ACCEPTED` (risk acceptance)
- `RESOLVED`
- `FALSE_POSITIVE`

## Governance Rules (`FindingService.reviewFinding`)

1. **RBAC Enforcement**: `POST /api/v1/findings/{id}/review` and `PATCH /api/v1/findings/{id}` allow only `SECURITY_ANALYST`, `REVIEWER`, and `ADMINISTRATOR`. `DEVELOPER` receives HTTP `403 Forbidden`.
2. **Mandatory Justification**: Transitions to `ACCEPTED` or `FALSE_POSITIVE` require a non-blank `justification` of at least `8` characters (`INVALID_JUSTIFICATION` -> HTTP `400 Bad Request`).
3. **Scope & Expiration**: Reviewers may attach an applicability `scope` (e.g., `project-wide`, `dev-only`) and optional ISO timestamp `expiresAt`.
4. **Immutable Audit Trail**: Every transition inserts a row into `finding_review_history` (`from_status`, `to_status`, `reviewer_user_id`, `reviewer_email`, `justification`, `scope`, `expires_at`, `reviewed_at`) AND writes an `AuditEvent` (`FINDING_STATUS_UPDATED`).
5. **History Retrieval**: `GET /api/v1/findings/{id}/history` returns reverse-chronological review entries scoped by `organization_id`.
