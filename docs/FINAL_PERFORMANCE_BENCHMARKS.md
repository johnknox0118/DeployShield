# DeployShield End-to-End Performance Benchmarks (Measured Live Telemetry)

All measurements below were captured directly on the Windows 11 host workstation running PostgreSQL 16 (`deployshield-postgres`), isolated `scanner-runner` (`8091`), Spring Boot 3.5.16 backend (`8080`), local OCI `registry:2` (`localhost:5050`), Trivy `0.77.0` (`--network=none`), Sigstore Cosign `v3.1.6`, and `kind v0.33.0` (`Kubernetes v1.37.0`).

---

## 1. End-to-End Artifact Security & Attestation Pipeline

| Pipeline Stage | Observed Duration (ms) | Notes |
|---|---|---|
| OCI Acquisition + Byte-Level SHA-256 Manifest/Blob Verification + Isolated Trivy Image Scan + CycloneDX Image SBOM | **4,850 ms** | `clean-service@sha256:c1a0e600...` (Alpine 3.20 base image) |
| Cryptographic Cosign Signature Verification (`COSIGN_KEY`, isolated runner) | **687 ms** | `cosign verify` against digest-pinned registry reference |
| Signed SLSA v1.0 In-Toto Provenance Attestation Verification (`slsaprovenance1`) | **670 ms** | Subject digest + commit SHA matching + DSSE decode |

---

## 2. Live Kubernetes `ValidatingAdmissionWebhook` (`admission.k8s.io/v1`) Latency

Measured across **20 consecutive `POST /internal/admission/v1/validate` requests** with active cluster bearer authentication, pod-spec/volume security inspection, and live PostgreSQL `ARTIFACT_DEPLOYMENT` authorization + trust-policy drift check:

| Metric | Observed Latency (ms) | Target Budget | Result |
|---|---|---|---|
| **Minimum** | **22.75 ms** | < 1,000 ms | **PASS** |
| **Median (P50)** | **29.05 ms** | < 1,000 ms | **PASS** |
| **95th Percentile (P95)** | **36.85 ms** | < 1,000 ms | **PASS** |
| **Maximum** | **36.85 ms** | < 1,000 ms | **PASS** |

Raw sample distribution (ms): `22.75, 23.01, 23.04, 27.09, 27.10, 27.18, 27.34, 27.44, 28.59, 28.93, 29.05, 30.43, 30.90, 31.31, 32.00, 32.27, 32.69, 34.19, 36.36, 36.85`.

---

## 3. Architecture Design Rationale Behind `< 40 ms` Admission Time

Because expensive artifact acquisition (`~4.8s`), offline Trivy scanning, and Cosign verification (`~0.7s`) execute asynchronously prior to admission and persist signed `ARTIFACT_DEPLOYMENT` authorizations, Kubernetes admission evaluates purely in-memory container security invariants and indexed PostgreSQL checks within ~29–37 ms, avoiding webhook timeouts even on busy clusters.
