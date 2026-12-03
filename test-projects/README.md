# Controlled Synthetic Test Fixtures (`test-projects/`)

All fixtures here are synthetic, non-executable, and contain zero real credentials or malware.

## Phase 2 & Phase 3 Expected Inventory and Security Expectations

| Fixture Directory | Expected Inventory & Security Detections | Expected Non-Findings / Limitations |
|---|---|---|
| `docker-basic/` | `Dockerfile` (`CONTAINER`) -> `DS-DOCKER-002` (`MEDIUM`, missing explicit non-root `USER`), `DS-DOCKER-005` (`LOW`, missing `HEALTHCHECK`) | No `CRITICAL` violations; base tag `21-jre-alpine` is pinned by tag (not `:latest`). |
| `compose-stack/` | `docker-compose.yml` (`CONTAINER`) -> `DS-COMP-008` (`LOW`, unip-scoped `8080:80`), `DS-COMP-009` (`LOW`, missing limits) | No `privileged`, `docker.sock`, or host namespace findings. |
| `k8s-manifests/` | `k8s/deployment.yaml`, `k8s/service.yaml` (`CONTAINER`) -> `DS-K8S-008`, `DS-K8S-009`, `DS-K8S-010` | No privileged / root UID 0 / hostPath findings. |
| `java-maven/` | `pom.xml` (`DEPENDENCY`), `App.java` (`OTHER`) | Unresolved parent properties without lockfile rely on POM metadata only. |
| `node-npm/` | `package.json`, `package-lock.json` (`DEPENDENCY`) | Evaluated via Trivy offline DB + CycloneDX SBOM component extraction. |
| `python-pip/` | `pyproject.toml`, `requirements.txt` (`DEPENDENCY`) | Pinned `requirements.txt` evaluated against current Trivy offline DB snapshot. |
| `mixed-project/` | Multi-category (`Dockerfile`, `compose.yaml`, `requirements.txt`, `package.json`, `ci.yml`, `main.tf`, `.env.example`, `sbom.cdx.json`) -> Trivy CVEs on `requirements.txt`, misconfigs on `Dockerfile`/`compose.yaml`, CycloneDX SBOM | Database-dependent CVE counts vary across Trivy vulnerability DB snapshots. |
| `insecure-container-stack/` | `Dockerfile` (`DS-DOCKER-001,003,004,005,006,007,008` / Trivy `DS*`), `docker-compose.yml` (`DS-COMP-001..009`), `k8s/deployment.yaml` (`DS-K8S-001..010` / Trivy `KSV*`) | Trivy and custom rule equivalents deduplicate deterministically; build arg secret value is redacted. |
| `hardened-secure/` | Multi-stage hardened `Dockerfile`, locked-down `docker-compose.yml`, Pod Security Restricted `k8s-deployment.yaml` | **0** custom rule violations across Dockerfile, Compose, and Kubernetes. |
| `multistage-and-malformed/` | Multi-stage `Dockerfile` (root builder + `USER 65532:65532` distroless final stage), multi-doc `k8s-multidoc.yaml` (`CronJob` + `DaemonSet`), malformed `broken-compose.yaml` | Multi-stage builder emits **0** `DS-DOCKER-001/002` false positives; malformed YAML emits `DS-YAML-PARSE` `INFO` notice instead of crashing. |
| `synthetic-secrets/` | Inert public doc AWS example key / header (`secrets.env`) | Raw matched credential strings MUST be redacted and absent from DB/logs/DTOs. |
| `unsupported-only/` | `README.txt`, `notes.md` (`OTHER`) -> 0 findings cleanly reported with disclaimer | Zero findings reflects rule/DB scope only, never an absolute security guarantee. |
| `invalid-archives/corrupt.zip` | Invalid archive rejected in Phase 2 (`INVALID_ZIP_ARCHIVE`) | Rejected prior to extraction. |
