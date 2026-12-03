# Controlled Security Test Fixture Catalog (`test-projects/`)

Detailed baseline and security fixture expectations are maintained in [test-projects/README.md](../test-projects/README.md).

## Phase 3 Fixture Summary

- **Insecure Container Stack (`insecure-container-stack/`)**: Intentionally violates Dockerfile (`latest`, inline `ARG` password, remote `ADD`, `chmod 777`, `curl | sh`, `USER root`, missing `HEALTHCHECK`), Compose (`privileged: true`, `/var/run/docker.sock`, `/etc` mount, `network_mode: host`, `pid: host`, `SYS_ADMIN`, `user: 0:0`, `0.0.0.0`, no limits), and Kubernetes (`privileged`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `hostNetwork`, `hostPID`, `docker.sock` hostPath, `NET_ADMIN`, `:latest`, writable root FS, no limits).
- **Hardened Secure Baseline (`hardened-secure/`)**: Properly pinned multi-stage non-root hardened configs producing **0** false-positive custom rule alerts.
- **Multi-stage & Malformed (`multistage-and-malformed/`)**: Tests builder-vs-runtime Dockerfile stage reset, multi-document K8s `CronJob` + `DaemonSet`, and safe malformed YAML handling (`DS-YAML-PARSE`).
- **Synthetic Secrets (`synthetic-secrets/`)**: Contains strictly inert placeholder strings verifying secret rule detection and 100% value redaction before storage.
- **Language Dependency Manifests (`mixed-project/`, `python-pip/`, `node-npm/`, `java-maven/`)**: Verified against Trivy `0.77.0` offline DB (`trivy-db:2`) and CycloneDX SBOM component extraction.
