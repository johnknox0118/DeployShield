# Controlled Synthetic Test Fixtures (`test-projects/`)

All fixtures here are synthetic, non-executable, and contain zero real credentials or malware.

## Expected Static Inventory by Fixture

| Fixture Directory | Expected Files & Categories |
|---|---|
| `docker-basic/` | `Dockerfile` (`CONTAINER`) |
| `compose-stack/` | `docker-compose.yml` (`CONTAINER`) |
| `k8s-manifests/` | `k8s/deployment.yaml` (`CONTAINER`), `k8s/service.yaml` (`CONTAINER`) |
| `java-maven/` | `pom.xml` (`DEPENDENCY`), `src/main/java/App.java` (`OTHER`) |
| `node-npm/` | `package.json` (`DEPENDENCY`), `package-lock.json` (`DEPENDENCY`) |
| `python-pip/` | `pyproject.toml` (`DEPENDENCY`), `requirements.txt` (`DEPENDENCY`) |
| `mixed-project/` | `Dockerfile` (`CONTAINER`), `compose.yaml` (`CONTAINER`), `package.json` (`DEPENDENCY`), `requirements.txt` (`DEPENDENCY`), `.github/workflows/ci.yml` (`CI_CD`), `infra/main.tf` (`IAC`), `.env.example` (`ENV_CONFIG`), `sbom.cdx.json` (`SBOM`) |
| `unsupported-only/` | `README.txt` (`OTHER`), `notes.md` (`OTHER`) |
| `invalid-archives/corrupt.zip` | Small invalid `.zip` payload used to verify `INVALID_ZIP_ARCHIVE` rejection |

> Bounded path-traversal (`../evil`, absolute paths, Windows drive/UNC paths, symlinks, duplicate case-colliding entries, nested archives, depth/count/size limits) are generated programmatically in unit/integration tests using `ZipArchiveOutputStream` so no unsafe binary archives are stored on disk.
