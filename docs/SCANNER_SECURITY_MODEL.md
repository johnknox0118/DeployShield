# DeployShield Scanner Security & Isolation Model (Phase 3)

## 1. Non-Negotiable Constraints Enforced

- **No uploaded code execution**: Archives and Git repositories are analyzed strictly as static files.
- **No `docker build` / `docker run` of user targets**: Uploaded Dockerfiles and Compose stacks are never built or started.
- **No Docker socket in web tier or scan workers**: Neither Spring Boot containers nor Trivy containers mount `/var/run/docker.sock`.
- **No user-controlled CLI flags or image refs**: Target scanner sets (`vuln`, `misconfig`, `secret`), image digest (`aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`), mount paths, and resource caps are controlled exclusively server-side.

## 2. Out-of-Process Scanner Boundary (`deployshield-scanner-runner`)

To ensure the Spring Boot web application has **zero direct access to the Docker daemon**, all container invocations reside exclusively inside the standalone `scanner-runner/` Java module (`com.deployshield.runner.ScannerRunnerMain`), outside the Spring Boot web classpath and JVM (`0` `ProcessBuilder` / `docker` CLI calls in `backend/src/main/java`):

1. **Authenticated Loopback Boundary**: `TrivyScannerAdapter` and `ScannerDbUpdateService` communicate via `ScannerRunnerClient` over loopback HTTP (`127.0.0.1:8091`) presenting an explicit shared token (`X-DeployShield-Runner-Token`, constant-time compared via `MessageDigest.isEqual`).
2. **Strict Structural Validation (`RunnerPathValidator`)**: The runner only accepts allowlisted actions (`health`, `scan`, `sbom`, `update-db`, `cancel/{scanId}`), validated UUID `scanId`, relative managed subpaths (`sources/{orgId}/{projectId}/{sourceId}`, `scan-work/{scanId}` verified via realpath/symlink checks against `DEPLOYSHIELD_STORAGE_ROOT`), and allowlisted scanner identifiers (`vuln`, `misconfig`, `secret`). Arbitrary images, CLI flags, bind mounts, shell strings, or host paths return HTTP `400`.
3. **Container Runtime Hardening (`DockerTrivyExecutor`)**: Every Trivy container launched by the runner enforces:

| Control | Flag / Setting | Purpose |
|---|---|---|
| Immutable root FS | `--read-only` | Prevents persistence or tampering inside the scanner container |
| Dropped capabilities | `--cap-drop=ALL` + `--security-opt=no-new-privileges:true` | Removes kernel privilege escalation paths |
| Non-root user | `--user 65532:65532` | Avoids root UID execution inside the worker namespace |
| Offline network isolation | `--network=none --offline-scan --skip-db-update --skip-java-db-update` | Eliminates egress/exfiltration paths during untrusted source scans |
| Process & resource limits | `--pids-limit=128 --cpus=1.5 --memory=1024m --memory-swap=1024m` | Contains fork/memory exhaustion from malicious inputs |
| Ephemeral non-exec tmp | `--tmpfs /tmp:rw,noexec,nosuid,size=256m` | Prevents executable drops into `/tmp` |
| Read-only target mount | `--mount type=bind,src=<sourceDir>,dst=/scan/input,readonly` | Guarantees scanner cannot modify stored source trees |
| Deterministic termination | `--name deployshield-trivy-<shortId>` + `docker rm -f` + `destroyForcibly()` | Enforces immediate cancellation and timeout cleanup across the runner boundary |

## 3. Trust Boundary & Residual Host Risks

- Splitting `deployshield-scanner-runner` from `deployshield-backend` prevents web-tier request handlers or Spring web components from invoking arbitrary Docker commands. Verified across Phase 3 & Phase 4 (`2/2` runner tests pass; `0` `ProcessBuilder` / `docker` CLI hits in `backend/src/main/java`).
- **Residual risks documented**:
  1. The dedicated `scanner-runner` OS account/service requires access to the local container runtime to launch hardened `aquasec/trivy` workers.
  2. In multi-node production deployments, run `scanner-runner` on an isolated single-purpose scanning host with gVisor/Kata runtime isolation.
  3. Bounded `workDir` (`storage/scan-work/{scanId}`) and JSON output size limits (`25 MB`) guard host disk and heap against oversized reports.
