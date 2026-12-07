# DeployShield — Viva & Defense Q&A Preparation

**Q1: Why is `SOURCE_STAGE_ONLY` strictly separated from `ARTIFACT_DEPLOYMENT`?**
A: Source-stage scanning only validates files checked out at a Git commit. Between source test PASS and Kubernetes deployment, the container build can pull vulnerable OS packages (`alpine`/`openssl` base layers), swap mutable `:latest` tags, omit Cosign signatures, or have credentials injected into image layers. DeployShield enforces database check constraints (`chk_ci_exec_scope` vs `chk_art_auth_scope`) so `KubernetesAdmissionService` rejects any source-stage decision attempting to authorize a cluster deployment.

**Q2: How does DeployShield guarantee the Spring Boot backend cannot be tricked into running arbitrary Docker/shell commands (RCE)?**
A: The Spring Boot backend JVM mounts zero Docker sockets and invokes zero `ProcessBuilder` commands. All Trivy filesystem scans, Trivy OCI image scans, and Cosign verifications execute across a token-authenticated HTTP boundary (`X-DeployShield-Runner-Token`) inside `scanner-runner`, where `RunnerPathValidator` enforces strict UUID + regex path containment under `sources/`, `artifacts/`, and `artifact-work/`, and Trivy containers launch with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --user 65532:65532`.

**Q3: Why verify manifest, config, and layer SHA-256 digests directly from streamed bytes instead of trusting registry headers alone?**
A: Trusting only `Docker-Content-Digest` or a mutable tag exposes a TOCTOU tampering vector. `OciRegistryClient` computes independent SHA-256 digests over every streamed manifest, config, and layer blob and aborts immediately with `DIGEST_MISMATCH` / `BLOB_DIGEST_MISMATCH` if even one byte differs.

**Q4: What happens if DeployShield backend is temporarily unreachable while a Kubernetes Pod is created?**
A: Our `ValidatingWebhookConfiguration` configures `failurePolicy: Fail` on protected workload namespaces while explicitly excluding `kube-system`, `kube-public`, `kube-node-lease`, and `deployshield-system`. That ensures strict **fail-closed security** for application deployments without risking cluster control-plane lockups. Clusters can also toggle into `AUDIT` mode via RBAC-controlled APIs to emit Kubernetes `warnings[]` and persist `AUDITED_ALLOW_WITH_VIOLATION` events during phased rollouts.

**Q5: How do you prevent Kubernetes webhook latency from breaching `timeoutSeconds`?**
A: `KubernetesAdmissionService` never clones Git repositories, runs Trivy, builds tarballs, or calls external NVD/EPSS/Rekor APIs synchronously during an `AdmissionReview`. Instead, image scanning, Cosign verification, and risk/policy evaluation happen asynchronously beforehand, issuing bounded-TTL `ARTIFACT_DEPLOYMENT` authorizations (`artifact_deployment_authorizations`). The webhook executes strictly in-memory pod-spec checks + indexed PostgreSQL revalidation in milliseconds.

**Q6: What makes DCRS v1.0 & policy gates better than a simple CVSS >= 9.0 threshold?**
A: On our 64-scenario evaluation (including 28 held-out scenarios), a naive `CVSS >= 9.0` filter achieved only `F1 = 0.1176` (`0.0909` held-out) with `27.3%–30.0%` False Positive Rate on patched/non-KEV findings while missing `92.9%–94.4%` of unsafe deployments (unsigned images, mutable tags, exposed secrets, privileged pods, stale authorizations). DeployShield achieved `Precision = 1.0`, `Recall = 1.0`, and `0%` Critical Miss Rate across all 64 scenarios, and leave-one-out ablation confirmed every security control contributes measurably (`9.5%–19.1%` miss rate spike when any single layer is removed).

**Q7: How do you protect compliance & CSV exports against security bugs?**
A: PDF reports are rendered programmatically via Apache PDFBox from persisted PostgreSQL evidence (no headless browser SSRF risks) and honestly report `EVIDENCE_AVAILABLE`, `PARTIAL_EVIDENCE`, `NOT_ASSESSED` alongside an explicit evidence disclaimer rather than claiming legal compliance certification. CSV cells sanitize leading `=`, `+`, `-`, `@`, `\t`, `\r` characters (`csvCell`) to block spreadsheet formula injection.
