# DeployShield — Final Year Project Presentation & Demo Guide

## 1. Title & Problem Statement
- **Title**: DeployShield: A Context-Aware Container Security and Automated Deployment Risk Prevention Platform for DevSecOps Environments
- **Core Problem**: Traditional CI/CD security tools produce noisy flat CVE lists (ignoring exploitability like CISA KEV / EPSS and deployment context), fail to verify artifact integrity from source commit to container digest, and do not enforce live policy decisions at Kubernetes admission time.

## 2. 10-Phase Incremental Architecture
1. **Phases 1–2 (Foundation & Ingestion)**: RBAC, CSRF/session security, multi-tenant organization isolation, PostgreSQL + Flyway, safe ZIP anti-zip-slip ingestion, SSRF-guarded Git import.
2. **Phases 3–4 (Scanning & Supply Chain)**: Out-of-process isolated `scanner-runner` (`--network=none --cap-drop=ALL`), pinned Trivy `0.77.0`, 27 static Java AST/regex rules, CycloneDX SBOM + NVD/KEV/EPSS/OSV intelligence + scan diffs.
3. **Phases 5–7 (Contextual Risk, Graph & Remediation)**: Explainable **DCRS v1.0** scoring with uncertainty bounds, bounded **SRG (`srg-v1.0`)** exposure-to-finding graph analysis, deterministic what-if remediation simulator & bounded greedy optimizer.
4. **Phases 8–9 (Policy Engine & CI/CD Source Gate)**: Versioned declarative rule engine (`pr-v1.0`/`pr-v2.0`), approval/exception workflows with separation of duties, HMAC webhooks, scoped machine bearer tokens (`SOURCE_STAGE_ONLY`), fail-closed Node CI client.
5. **Phase 10 (Artifacts, Cosign Attestation & Live Kubernetes Admission)**:
   - SHA-256 verified OCI manifest/config/layer acquisition (`OciRegistryClient`) & offline Trivy image scanning + CycloneDX source-vs-image SBOM diff
   - Cryptographic Cosign signature & signed SLSA/in-toto provenance verification (`SignatureVerificationService`, `ProvenanceVerificationService`)
   - Strict separation between `SOURCE_STAGE_ONLY` and `ARTIFACT_DEPLOYMENT` authorizations
   - Real Kubernetes `ValidatingAdmissionWebhook` (`admission.k8s.io/v1`) inspecting `containers`, `initContainers`, `ephemeralContainers`, workload security invariants, and live revalidation in `<1s`
   - Real downloadable PDF (Apache PDFBox), CSV (formula-safe), JSON, and CycloneDX reports + scheduled scans & continuous reassessment.

## 3. Suggested 10–12 Slide Outline
1. Title, Motivation & Real-World Supply-Chain Threat Landscape
2. Gap Analysis: Why Flat CVSS & Tag-Only Deployments Fail
3. High-Level Security Architecture & Five Trust Boundaries
4. Context-Aware Risk Engine (DCRS v1.0) & Uncertainty Bounds
5. Evidence-Based Security Relationship Graph (`srg-v1.0`) & Remediation Optimizer
6. End-to-End Provenance Chain: Commit -> Source Gate (`SOURCE_STAGE_ONLY`) -> OCI Digest -> Cosign -> Provenance -> `ARTIFACT_DEPLOYMENT`
7. Isolated Scanner Execution Boundary (`scanner-runner` vs Backend Zero-CLI Invariant)
8. Real Kubernetes `ValidatingAdmissionWebhook` Enforcement (`ENFORCE` vs `AUDIT` vs `kube-system` exemption)
9. Experimental Evaluation (64-Scenario Research Results + Ablation Study)
10. Performance Benchmarks, Automated Test Coverage & Enterprise Hardening
11. Live End-to-End Demonstration Walkthrough (Demonstrations A–G)
12. Honest Limitations, Future Work (eBPF/Runtime Sensor, Spring 4.x), & Conclusion
