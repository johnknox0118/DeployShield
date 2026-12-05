# Phase 7 — Remediation Action & Dependency Model

## Action Types (`RemediationActionType`)
`UPGRADE_COMPONENT`, `UPDATE_BASE_IMAGE`, `REMOVE_UNUSED_DEPENDENCY`, `REMOVE_UNNECESSARY_EXPOSURE`, `CONFIGURE_NON_ROOT_USER`, `DISABLE_PRIVILEGED_MODE`, `RESTRICT_CAPABILITIES`, `RESTRICT_HOST_MOUNT`, `ENABLE_SECURITY_CONTROL`, `ROTATE_CREDENTIAL`, `REMOVE_HARDCODED_SECRET`, `REVIEW_CONFIGURATION`, `APPLY_VENDOR_MITIGATION`.

## Effort Scale (`RemediationEffort`)
- **`LOW`** (`1` point in optimizer)
- **`MEDIUM`** (`2` points in optimizer)
- **`HIGH`** (`4` points in optimizer)

## Read-Only Textual Config Previews (`SafeConfigDiffGenerator`)
- Generates non-mutating unified diffs (`available`, `originalSnippet`, `proposedSnippet`, `unifiedDiff`) for Dockerfiles, Docker Compose YAML, Kubernetes YAML, and dependency manifests.
- Original files under `SourceStorageService` remain strictly untouched; users may download `.patch` previews via `GET /api/v1/remediations/{id}/patch`.

## Inter-Action Dependencies (`RemediationActionDependencyEntity`)
Detected automatically by `RemediationConflictService` and persisted in `remediation_action_dependencies`:
- **`CONFLICTS_WITH`**: Mutually exclusive actions on the same component (e.g., upgrading vs removing the same library).
- **`DUPLICATES`**: Multiple actions pointing at identical `findingId`.
- **`OVERLAPS_WITH`**: Shared component across multiple CVEs or multiple actions mutating identical manifest file & action type.
- **`REQUIRES`**: Removing a hardcoded secret requires external credential revocation (`ROTATE_CREDENTIAL`).
