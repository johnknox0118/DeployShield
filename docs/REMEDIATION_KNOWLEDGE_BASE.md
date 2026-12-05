# Phase 7 — Remediation Knowledge Base (`rk-v1.0`)

`RemediationRuleRegistry` and `RemediationKnowledgeBaseService` maintain deterministic, versioned rules seeded idempotently into `remediation_rules` and `remediation_rule_versions`.

## Baseline Rule Catalog (`rk-v1.0` — 13 Rules)

| Rule Code | Category | Default Action Type | Default Effort | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `REM-VULN-UPGRADE` | `VULNERABILITY` | `UPGRADE_COMPONENT` | `LOW` | Direct vulnerable component upgrade using offline Trivy/advisory fixed version |
| `REM-VULN-NOFIX` | `VULNERABILITY` | `APPLY_VENDOR_MITIGATION` / manual | `HIGH` | Explicit `FIX_NOT_AVAILABLE` manual triage queue when no upstream patch exists |
| `REM-DEP-TRANSITIVE-PARENT` | `VULNERABILITY` | `UPGRADE_COMPONENT` | `MEDIUM` | Upgrade direct CycloneDX parent dependency or constrain lockfile override |
| `REM-DEP-REMOVE` | `VULNERABILITY` | `REMOVE_UNUSED_DEPENDENCY` | `MEDIUM` | Remove unreferenced vulnerable package (`CONFLICTS_WITH` component upgrade) |
| `REM-DOCKER-PIN-IMAGE` | `MISCONFIGURATION` | `UPDATE_BASE_IMAGE` | `LOW` | Pin `:latest` base image references to explicit digest/version tag |
| `REM-DOCKER-NONROOT` | `MISCONFIGURATION` | `CONFIGURE_NON_ROOT_USER` | `MEDIUM` | Add explicit unprivileged `USER` directive to Dockerfile |
| `REM-COMPOSE-PRIVILEGED` | `MISCONFIGURATION` | `DISABLE_PRIVILEGED_MODE` | `LOW` | Set `privileged: false` in Docker Compose service definitions |
| `REM-COMPOSE-SOCKET-MOUNT` | `MISCONFIGURATION` | `RESTRICT_HOST_MOUNT` | `MEDIUM` | Remove or isolate `/var/run/docker.sock` and sensitive host bind mounts |
| `REM-COMPOSE-EXPOSURE` | `MISCONFIGURATION` | `REMOVE_UNNECESSARY_EXPOSURE` | `LOW` | Bind host ports to `127.0.0.1` or internal Docker networks |
| `REM-K8S-PRIVILEGE-CTX` | `MISCONFIGURATION` | `RESTRICT_CAPABILITIES` | `MEDIUM` | Enforce `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, drop capabilities |
| `REM-K8S-HOSTNS` | `MISCONFIGURATION` | `DISABLE_PRIVILEGED_MODE` | `MEDIUM` | Disable `hostNetwork`, `hostPID`, and `hostIPC` in Pod specs |
| `REM-K8S-NET-CONTROL` | `MISCONFIGURATION` | `ENABLE_SECURITY_CONTROL` | `MEDIUM` | Apply read-only root filesystem and Kubernetes `NetworkPolicy` / resource limits |
| `REM-SECRET-ROTATE` | `SECRET` | `ROTATE_CREDENTIAL` | `HIGH` | Revoke externally exposed secret and scrub literal (`MANUAL_REVIEW_REQUIRED`) |
| `REM-CFG-MANUAL` | `MISCONFIGURATION` | `REVIEW_CONFIGURATION` | `HIGH` | Conservative manual architectural review fallback (`MANUAL_REVIEW_REQUIRED`) |

*(Note: 13 active rules in `RemediationRuleRegistry.baselineRules()` excluding deprecated aliases; `RemediationUnitTest` asserts `hasSize(13)`.)*
