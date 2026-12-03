# DeployShield Custom Static Security Rule Catalog (`1.0.0`)

Engine: `deployshield-static-rules` (`StaticRuleScanner`) using bounded stage-aware Dockerfile parsing and `SnakeYAML SafeConstructor` (`maxAliasesForCollections=25`, `nestingDepthLimit=30`, `allowDuplicateKeys=false`, `maxBytes=2MB`).

## Dockerfile Rules (`DockerfileRuleDetector`)

| Rule ID | Severity | Title | Known Limitations |
|---|---|---|---|
| `DS-DOCKER-001` | `HIGH` | Final stage runs explicitly as root user (`USER root` / `0`) | Does not trace entrypoint scripts dropping privileges at runtime. |
| `DS-DOCKER-002` | `MEDIUM` | Final stage lacks explicit non-root `USER` directive | Upstream base image inherited `USER` is not fetched in static mode. |
| `DS-DOCKER-003` | `MEDIUM` | Base `FROM` uses unpinned or `:latest` tag | Variable tags (`${TAG}`) excluded conservatively; `scratch` and stage aliases exempt. |
| `DS-DOCKER-004` | `MEDIUM` | `ADD` fetches remote HTTP/HTTPS URL | Local archive extraction not flagged as remote fetch. |
| `DS-DOCKER-005` | `LOW` | Final stage lacks `HEALTHCHECK` | Informational best-practice observation (K8s probes may live in manifests). |
| `DS-DOCKER-006` | `MEDIUM` | World-writable `chmod 777` / `a+rwx` in `RUN` | Static instruction text matching only. |
| `DS-DOCKER-007` | `HIGH` | Sensitive credential `ARG` or `ENV` value (redacted) | Excludes empty defaults and common placeholders. |
| `DS-DOCKER-008` | `HIGH` | Remote script piped into `sh`/`bash` (`curl\|wget ... \| sh`) | Indirect multi-line script files outside inline `RUN` AST scope. |

## Docker Compose Rules (`DockerComposeRuleDetector`)

| Rule ID | Severity | Title |
|---|---|---|
| `DS-COMP-001` | `CRITICAL` | Service sets `privileged: true` |
| `DS-COMP-002` | `CRITICAL` | Service mounts Docker daemon socket (`docker.sock`) |
| `DS-COMP-003` | `HIGH` | Service bind-mounts sensitive host path (`/`, `/etc`, `/root`, `/proc`, `/sys`, `/var/run`) |
| `DS-COMP-004` | `HIGH` | Service uses `network_mode: host` |
| `DS-COMP-005` | `HIGH` | Service uses `pid: host` |
| `DS-COMP-006` | `HIGH` | Service grants dangerous Linux capabilities (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`) |
| `DS-COMP-007` | `MEDIUM` | Service sets `user: "0"` or `user: "root"` (ignores unresolved `${VAR}`) |
| `DS-COMP-008` | `LOW` | Service publishes ports on all interfaces (`0.0.0.0` or omitted loopback bind IP) |
| `DS-COMP-009` | `LOW` | Service omits memory/CPU resource limits |

## Kubernetes Rules (`KubernetesRuleDetector`)

Covers multi-document YAML across `Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `Job`, and `CronJob` (`containers` + `initContainers`):

| Rule ID | Severity | Title |
|---|---|---|
| `DS-K8S-001` | `CRITICAL` | Container sets `securityContext.privileged: true` |
| `DS-K8S-002` | `HIGH` | Pod or container sets `runAsUser: 0` |
| `DS-K8S-003` | `HIGH` | Container sets `allowPrivilegeEscalation: true` |
| `DS-K8S-004` | `HIGH` | Pod enables `hostNetwork: true` or `hostPID: true` |
| `DS-K8S-005` | `HIGH` | Pod mounts sensitive `hostPath` volume |
| `DS-K8S-006` | `HIGH` | Container requests dangerous Linux `capabilities.add` |
| `DS-K8S-007` | `MEDIUM` | Container uses unpinned or `:latest` image tag |
| `DS-K8S-008` | `LOW` | Container lacks `readOnlyRootFilesystem: true` |
| `DS-K8S-009` | `MEDIUM` | Container lacks explicit non-root enforcement (`runAsNonRoot: true`) |
| `DS-K8S-010` | `LOW` | Container omits `resources.requests` or `resources.limits` |
