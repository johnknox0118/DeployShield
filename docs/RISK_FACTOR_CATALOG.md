# Risk Factor Catalog (Phase 5 DCRS v1.0)

Each of the 8 DCRS factors (`RiskFactorKey`) is evaluated independently onto `[0, 1]` with explicit provenance and state (`KNOWN`, `UNKNOWN`, `NOT_APPLICABLE`, `STALE`, `CONFLICTING`):

1. **`VULNERABILITY_SEVERITY` (`VulnerabilitySeverityEvaluator`)**
   - Uses NVD / Scanner / OSV CVSS base score `/ 10.0`.
   - Flags `CONFLICTING` when authoritative CVSS scores diverge by `>= 2.0`, selecting conservative maximum score.
   - Falls back cleanly to scanner ordinal severity (`CRITICAL=0.90`, `HIGH=0.72`, `MEDIUM=0.50`, `LOW=0.28`, `INFO=0.12`). Returns `UNKNOWN` if `Severity.UNKNOWN`.
2. **`EPSS_PROBABILITY` (`ExploitationIntelligenceEvaluator`)**
   - `NOT_APPLICABLE` for non-CVE findings (`MISCONFIGURATION`, `SECRET`, etc.).
   - Piecewise monotonic mapping of FIRST EPSS probability `[0, 1]` onto `[0.10, 0.95]`.
   - Marks `STALE` if EPSS provider sync or metadata timestamp is `> 7 days` old; `UNKNOWN` when EPSS score is absent.
3. **`KEV_EVIDENCE` (`ExploitationIntelligenceEvaluator`)**
   - `NOT_APPLICABLE` for non-CVE findings.
   - `1.0000` (`KNOWN` or `STALE`) when CVE is present in CISA Known Exploited Vulnerabilities catalog (highlighting ransomware campaign use if known).
   - `0.0000` when CISA KEV catalog is locally synced and CVE is absent.
   - `UNKNOWN` when CISA KEV catalog has never been synced/populated.
4. **`DEPLOYMENT_EXPOSURE` (`DeploymentExposureEvaluator`)**
   - Reads correlated `EXPOSURE` `DeploymentEvidenceEntity` entries extracted statically by `StaticDeploymentContextExtractor`:
     - Kubernetes external `Ingress` (`0.95`) / `LoadBalancer` or `NodePort` (`0.92`) / `ClusterIP` (`0.25`)
     - Docker Compose public port binding (`0.82`) / `localhost`-only (`0.22`) / internal `expose:` (`0.28`)
     - Dockerfile `EXPOSE` declared port (`0.45`, `POTENTIAL` certainty — metadata only)
   - Flags `CONFLICTING` if correlated across ambiguous multi-service manifests (`public` vs `internal`). Returns `UNKNOWN` when absent.
5. **`CONTAINER_PRIVILEGE` (`ContainerPrivilegeEvaluator`)**
   - Evaluates static runtime privilege signals (`PRIVILEGE` evidence domain):
     - Compose/K8s `privileged: true` (`0.98`)
     - K8s `hostNetwork` / `hostPID` (`0.90`), Compose `network_mode: host` (`0.85`), `cap_add` (`0.82`)
     - Dockerfile `USER root` / `USER 0` (`0.90`, `CONFIRMED`)
     - Dockerfile missing `USER` instruction (`0.68`, `INFERRED_DEFAULT`)
     - Non-root Dockerfile `USER <uid>` (`0.15`, `CONFIRMED`)
   - Returns `UNKNOWN` when no container privilege configuration exists.
6. **`DEPENDENCY_CONTEXT` (`DependencyContextEvaluator`)**
   - Evaluates CycloneDX dependency graph depth from `DependencyGraphService`:
     - Direct (`depth <= 1`): `0.90`
     - Transitive depth 2: `0.65`, depth 3: `0.45`, depth >= 4: `0.30`
     - Shared dependency across multiple parents: `+0.10` (capped at `1.00`)
   - Returns `NOT_APPLICABLE` for non-package findings; explicitly returns `UNKNOWN` on incomplete graphs lacking root paths.
7. **`ASSET_CRITICALITY` (`AssetCriticalityEvaluator`)**
   - Weighted composite strictly from authorized owner-configured `asset_contexts`: Environment Tier (`35%`), Business Criticality (`30%`), Data Sensitivity (`20%`), Service Tier (`15%`).
   - Returns `UNKNOWN` when unconfigured (`configuredAt == null`) or attributes remain `UNKNOWN` — never infers production tier from project name.
8. **`SECURITY_CONTROL_WEAKNESS` (`SecurityControlEvaluator`)**
   - Inverse of detected static hardening controls (`NetworkPolicy`, K8s `securityContext` `runAsNonRoot` / `readOnlyRootFilesystem` / `allowPrivilegeEscalation: false`, Compose `read_only` + `cap_drop=ALL`, Dockerfile non-root user) combined with upstream patch availability (`fixAvailable`).
   - **Mandatory Safety Guard:** When CISA KEV active exploitation is confirmed (`kevListed == true`), normalized control weakness never drops below `0.55` so controls cannot zero out actively exploited threats.
