# Controlled Security Test Fixture Catalog (`test-projects/`)

Detailed baseline and security fixture expectations are maintained in [test-projects/README.md](../test-projects/README.md).

## Phase 3 Fixture Summary

- **Insecure Container Stack (`insecure-container-stack/`)**: Intentionally violates Dockerfile (`latest`, inline `ARG` password, remote `ADD`, `chmod 777`, `curl | sh`, `USER root`, missing `HEALTHCHECK`), Compose (`privileged: true`, `/var/run/docker.sock`, `/etc` mount, `network_mode: host`, `pid: host`, `SYS_ADMIN`, `user: 0:0`, `0.0.0.0`, no limits), and Kubernetes (`privileged`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `hostNetwork`, `hostPID`, `docker.sock` hostPath, `NET_ADMIN`, `:latest`, writable root FS, no limits).
- **Hardened Secure Baseline (`hardened-secure/`)**: Properly pinned multi-stage non-root hardened configs producing **0** false-positive custom rule alerts.
- **Multi-stage & Malformed (`multistage-and-malformed/`)**: Tests builder-vs-runtime Dockerfile stage reset, multi-document K8s `CronJob` + `DaemonSet`, and safe malformed YAML handling (`DS-YAML-PARSE`).
- **Synthetic Secrets (`synthetic-secrets/`)**: Contains strictly inert placeholder strings verifying secret rule detection and 100% value redaction before storage.
- **Language Dependency Manifests (`mixed-project/`, `python-pip/`, `node-npm/`, `java-maven/`)**: Verified against Trivy `0.77.0` offline DB (`trivy-db:2`) and CycloneDX SBOM component extraction.

## Phase 4 Controlled Supply Chain Fixtures

- **Maven Supply Chain (`maven-supplychain/pom.xml`)**: Synthetic Maven manifest referencing `log4j-core:2.14.1`, `commons-text:1.9`, and `jackson-databind:2.13.4` for PURL/coordinate extraction and enrichment validation.
- **npm Supply Chain (`npm-supplychain/package.json`, `package-lock.json`)**: Lockfile fixture exercising direct vs transitive package parsing.
- **Cross-Ecosystem Collision (`cross-ecosystem-collision/`)**: Declares `yaml` and `semver` in both `package.json` (`npm`) and `requirements.txt` (`pypi`) to verify strict ecosystem isolation (`PackageIdentityService`, `VulnerabilityCorrelationService`).
- **Cyclic & Incomplete SBOM (`incomplete-sbom-and-cycles/cyclonedx-cycles.json`)**: Valid synthetic CycloneDX 1.5 BOM containing an `alpha -> beta -> alpha` cycle and disconnected `gamma` component to test `CycleDetector` and `incompleteGraph = true` preservation.
- **Scan Revision Comparison Pair (`comparison-rev1/pom.xml`, `comparison-rev2/pom.xml`)**: Baseline vs patched/added dependency manifests driving deterministic finding and SBOM component diffs across live scans.

## Phase 5 Controlled Contextual Risk Fixtures
- **High CVSS Restricted Sandbox (`risk-high-cvss-restricted/`)**: Maven `log4j-core:2.14.1` paired with non-root `USER 1001` Dockerfile, read-only/dropped-cap internal Compose `expose: 8080`, and deny-all K8s `NetworkPolicy`.
- **Moderate CVSS Exposed Gateway (`risk-moderate-kev-public/`)**: `lodash:4.17.20` paired with `USER root` Dockerfile, public Kubernetes `Ingress` (`checkout.example.com`), and `LoadBalancer` Service.
- **Ambiguous Multi-Service Stack (`risk-ambiguous-multiservice/`)**: Competing public frontend (`ports: "80:80"`) and hardened internal worker (`expose: "9090"`) with `shared-util` SBOM triggering `AMBIGUOUS` correlation.
- **K8s Selector Match & Orphan Mismatch (`graph-k8s-selector-mismatch/`)**: Matching `web-ingress -> web-svc (LoadBalancer) -> web-frontend` alongside unmatched `orphan-svc (app: non-existent-app)` and hardened `internal-worker` verifying zero fabricated `ROUTES_TO` edges.
- **Compose Privileged & Docker Socket Stack (`graph-compose-privileged-mounts/`)**: Public `edge-proxy` (`8080:8080`) `depends_on` `app-core` (`privileged: true`, `/var/run/docker.sock`) plus implicit-root `Dockerfile`.
- **Multi-Service Templated Ambiguity (`graph-ambiguous-multiservice/`)**: Dual K8s deployments (`auth-gateway`, `billing-worker`) with `${REGISTRY_HOST}` templated image ref triggering `UNKNOWN` / `AMBIGUOUS_ASSOCIATION` and `PARTIAL` completeness.

## Phase 7 Controlled Remediation & Rescan Verification Fixtures
- **Vulnerable Direct Dependency + Root Container (`remed-vulnerable-fixed/`)**: `log4j-core` `2.14.1` + `commons-text` `1.9` in `pom.xml`, implicit root Dockerfile, and `8080:8080` Compose exposure.
- **Verified Hardened Dependency + Non-Root Container (`remed-vulnerable-verified/`)**: Corrected revision (`log4j-core` `2.24.3`, `commons-text` `1.12.0`, `USER appuser`, `127.0.0.1:8080:8080`) for rescan verification.
- **Compose Privileged & Socket Baseline (`remed-compose-exposure/`)** and **Hardened Revision (`remed-compose-hardened/`)**: Before/after `privileged: true`, `/var/run/docker.sock`, `:latest` base image, and host-port binding pairs validating `VERIFIED_RESOLVED_WITHIN_SCAN_SCOPE`.
- **Synthetic Secret Redaction & Safe Fallback Fixture (`remed-no-fix-and-secret/`)**: Synthetic documentation key (`AKIAIOSFODNN7EXAMPLE`) enforcing strict redaction and `MANUAL_VERIFICATION_REQUIRED`.
- **Phase 8 Policy Clean Pass (`policy-clean-pass/`)**: Hardened multi-stage/distroless non-root Dockerfile, bound loopback Compose service, and patched `log4j-core 2.24.3` yielding clean `PASS` eligibility.
- **Phase 8 Policy KEV Block (`policy-kev-block/`)**: Vulnerable `log4j-core 2.14.1` triggering offline Trivy critical findings and policy `BLOCK`.
- **Phase 8 Policy Missing Evidence (`policy-missing-evidence/`)**: Plain markdown documentation lacking container/dependency manifests triggering fail-closed `UNKNOWN` / `REVIEW_REQUIRED`.
- **Phase 8 Policy Secret Block (`policy-secret-block/`)**: Synthetic AWS inert test placeholder (`AKIAIOSFODNN7EXAMPLE`) triggering redacted non-exceptionable secret `BLOCK`.
- **Phase 8 Policy Privileges Block (`policy-privileges-block/`)**: Privileged container, host networking, Docker socket mount, and wildcard port triggering configuration `BLOCK`.
