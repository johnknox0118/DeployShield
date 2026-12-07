# DeployShield Final Security Threat Model (Phases 1–10)

## 1. Architecture Trust Boundaries & Assets

DeployShield protects source code archives/Git repositories, vulnerability/threat intelligence state, CI/CD machine credentials, container artifact manifests/digests/layers, cryptographic Cosign trust keys, Kubernetes admission decisions, and user/organization audit records across **five strict trust boundaries**:

| Trust Boundary | Untrusted Input | Security Controls Enforced |
|---|---|---|
| **TB1: Browser Session UI ↔ Spring Boot REST API (`/api/v1/**`)** | HTTP forms, filters, pagination, report requests | `HttpOnly` + `SameSite=Lax` session cookies, Cookie-based `X-XSRF-TOKEN` CSRF verification, `@PreAuthorize` RBAC (`ADMINISTRATOR`, `SECURITY_ANALYST`, `REVIEWER`, `DEVELOPER`), organization ID scoping on every query (`organizationId`) |
| **TB2: CI/CD Runners & GitHub Webhooks (`/api/v1/ci/**`, `/api/v1/webhooks/**`)** | Webhook JSON payloads, CI machine bearer tokens | Dedicated stateless Spring Security chains (`@Order(1)`, `@Order(2)`), constant-time SHA-256 machine token lookup (`MachineAuthenticationFilter`), HMAC-SHA256 webhook verification with replay dedup (`ci_webhook_deliveries`), AES-256-GCM at-rest webhook secret encryption, strict `MachineScope` enforcement, no browser session cookies accepted |
| **TB3: Spring Boot JVM ↔ Isolated `scanner-runner` (`127.0.0.1:8091` / `scanner-runner:8091`)** | Trivy DB updates, filesystem scans, OCI tar image scans, Cosign signatures/attestations | Zero `ProcessBuilder` / Docker socket in main backend JVM; mutual shared token `X-DeployShield-Runner-Token`; strict UUID/regex path containment (`RunnerPathValidator`) blocking path traversal & symlinks; Trivy runs inside `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --user 65532:65532` containers; Cosign invoked strictly with digest-pinned `@sha256` refs and allowlisted flags |
| **TB4: Backend ↔ External / Local OCI Registries (`OciRegistryClient`)** | Remote/private OCI manifests, config & layer blobs | Strict HTTPS default + SSRF DNS/IP validation blocking loopback/private ranges unless explicitly configured (`LOCAL_DEV` + `allowPrivateNetwork`); **cloud metadata IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) unconditionally blocked**; bounded streaming sizes; independent byte-level SHA-256 verification of manifest, `Docker-Content-Digest`, config, and every layer (`DIGEST_MISMATCH` fails closed) |
| **TB5: Kubernetes `kube-apiserver` ↔ `/internal/admission/v1/validate`** | Kubernetes `AdmissionReview v1` workload manifests | Dedicated stateless `@Order(0)` filter (`ClusterAdmissionAuthFilter`) authenticating cluster bearer tokens (`dsk8s_*`, SHA-256 hashed at rest, query string tokens rejected); TLS `https://` `ValidatingWebhookConfiguration` (`failurePolicy: Fail`, `sideEffects: NoneOnDryRun`); bounded DB validation (`<1s`); system namespaces (`kube-system` etc.) exempted cleanly |

---

## 2. STRIDE Threat & Mitigation Matrix

| Threat | Category | Mitigation Verified in DeployShield |
|---|---|---|
| **Cross-tenant data access** | Information Disclosure / EoP | `organizationId` checked on every repository/service lookup (`ProjectAccessGuard`, `ContainerArtifactRepository.findByIdAndOrganizationId`, `KubernetesClusterRepository.findByIdAndOrganizationId`) |
| **Tag mutability / TOCTOU registry swap (`:latest` overwrite)** | Tampering | `OciReferenceParser` flags `TAG_ONLY_UNPINNED`; `ArtifactAuthorizationService` & `KubernetesAdmissionService` reject non-digest-pinned images in staging/production/admission; `OciRegistryClient` hashes received bytes against pinned `sha256` |
| **Using `SOURCE_STAGE_ONLY` PASS to bypass image/signature gates** | Elevation of Privilege | `AuthorizationScope.SOURCE_STAGE_ONLY` is constrained in DB (`chk_ci_exec_scope`) and explicitly rejected by `KubernetesAdmissionService`, which accepts only `AuthorizationScope.ARTIFACT_DEPLOYMENT` (`chk_art_auth_scope`) |
| **Revoked Cosign key or stale/expired scan still admitted** | Tampering / Repudiation | `TrustPolicyService.rotateVersion`/`revoke` immediately invalidates `VALID` authorizations; `ArtifactAuthorizationService.checkLiveDeploymentEligibility` verifies live trust checksum drift, TTL, and scan age at admission time |
| **Exposed credentials inside scanned layers/SAST/logs** | Information Disclosure | `SecretRedactor.redactText` neutralizes URLs, Bearer tokens, PEM keys, `ghp_`/`glpat-`/`AKIA` tokens before persistence; registry & webhook secrets AES-256-GCM encrypted; CI & cluster tokens SHA-256 hashed |
| **CSV Formula Injection in exported reports** | Tampering | `ReportGenerationService.csvCell` prefixes values beginning with `=`, `+`, `-`, `@`, `\t`, `\r` with `'` |
| **Container breakout / privileged pod escalation** | Elevation of Privilege | `KubernetesAdmissionService` inspects `containers[]`, `initContainers[]`, `ephemeralContainers[]` rejecting `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID`/`hostIPC`, dangerous Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `ALL`), and `/var/run/docker.sock` / sensitive `hostPath` mounts |

---

## 3. Residual Risks & Operational Guidance

1. **Docker Socket Inside `scanner-runner`**: Intentionally isolated exclusively to `scanner-runner` (never mounted in main backend). Production hardening can swap Docker CLI for rootless Podman/BuildKit daemonless execution.
2. **Spring Framework 6.2.19 CVEs (`CVE-2026-47884`, `CVE-2026-47890`)**: Triaged — `3.5.16` is the latest OSS Spring Boot 3.5.x release; affected `XsltView` / SSE HTML fragment views are not used in DeployShield's REST JSON + SSE endpoints. Planned remediation is commercial Spring Boot 3.5 LTS or Spring Boot 4.x upgrade.
3. **Private-Network Registry Opt-In**: `DEPLOYSHIELD_ALLOW_PRIVATE_REGISTRY` defaults `false` in `application.yml`; enable strictly when operating against controlled cluster/local registries in isolated networks.
