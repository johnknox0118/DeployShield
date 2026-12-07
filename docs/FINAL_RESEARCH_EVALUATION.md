# DeployShield Final Research Evaluation (Phases 5–10)

## 1. Methodology & Ground-Truth Protocol

This report summarizes quantitative experimental evaluation results directly measured via deterministic JUnit harnesses across:
1. **Phase 5 DCRS v1.0 Risk Ranking & Abstention Corpus** (`research-dataset/phase5_risk_vectors.json` — `ResearchEvaluationHarnessTest.java`)
2. **Phase 10 End-to-End Supply-Chain, Artifact & Kubernetes Admission Corpus** (`research-dataset/phase10/scenarios.json`, `64` scenarios: `36` Development + `28` frozen Held-Out — `Phase10ResearchEvaluationTest.java`, saved verbatim in `research-dataset/phase10/evaluation_results.json`)

> [!NOTE]
> All scenarios are **controlled synthetic evaluation vectors** designed to test concrete DevSecOps failure modes without fabricated live telemetry.

---

## 2. Phase 10 Comparative Results (64 Scenarios: 36 Dev / 28 Held-Out)

| Model / Enforcement Strategy | Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | FPR | Critical Miss Rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Baseline-1: Naive CVSS >= 9.0 Only** | ALL | 64 | 3 | 6 | 16 | 39 | 0.3333 | 0.0714 | 0.1176 | 0.2969 | 0.2727 | 0.9286 |
| **Baseline-2: Critical Count > 0 Only** | ALL | 64 | 3 | 0 | 22 | 39 | 1.0000 | 0.0714 | 0.1333 | 0.3906 | 0.0000 | 0.9286 |
| **Baseline-3: Source-Stage Gate Only** | ALL | 64 | 3 | 0 | 22 | 39 | 1.0000 | 0.0714 | 0.1333 | 0.3906 | 0.0000 | 0.9286 |
| **Proposed: DeployShield Full Context** | ALL | 64 | 42 | 0 | 22 | 0 | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.0000** |
| Baseline-1: Naive CVSS >= 9.0 Only | HELD_OUT | 28 | 1 | 3 | 7 | 17 | 0.2500 | 0.0556 | 0.0909 | 0.2857 | 0.3000 | 0.9444 |
| Baseline-3: Source-Stage Gate Only | HELD_OUT | 28 | 1 | 0 | 10 | 17 | 1.0000 | 0.0556 | 0.1053 | 0.3929 | 0.0000 | 0.9444 |
| **Proposed: DeployShield Full Context** | **HELD_OUT** | 28 | 18 | 0 | 10 | 0 | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.0000** |

### Why Naive Baselines Fail
1. **Naive CVSS Only** triggers **27.3% False Positives** (ALL) / **30.0% FPR** (Held-Out) on benign patched/non-KEV high-CVSS findings while missing **92.9%–94.4%** of supply-chain/runtime risks (unsigned artifacts, mutable tags, exposed secrets, privileged containers, hostPath `docker.sock` mounts, stale authorizations).
2. **Source-Stage-Only Gate** verifies only commit-time SAST/FS scanning (`SOURCE_STAGE_ONLY`) and misses build-stage image CVEs, mutable tag swaps, unsigned/tampered images, and unsafe Kubernetes Pod manifests (`Critical Miss Rate = 0.9286–0.9444`).

---

## 3. Leave-One-Control-Out Ablation Study (All 64 Scenarios)

| Variant | TP | FN | Precision | Recall | F1 | Accuracy | Critical Miss Rate |
|---|---|---|---|---|---|---|---|
| **Full DeployShield System** | 42 | 0 | 1.0000 | 1.0000 | **1.0000** | **1.0000** | **0.0000** |
| Without Immutable Digest Pin Check | 38 | 4 | 1.0000 | 0.9048 | 0.9500 | 0.9375 | 0.0952 |
| Without Cosign Signature Verification | 35 | 7 | 1.0000 | 0.8333 | 0.9091 | 0.8906 | 0.1667 |
| Without Signed SLSA Provenance Check | 35 | 7 | 1.0000 | 0.8333 | 0.9091 | 0.8906 | 0.1667 |
| Without KEV/EPSS & Freshness Drift Control | 35 | 7 | 1.0000 | 0.8333 | 0.9091 | 0.8906 | 0.1667 |
| Without Kubernetes Workload Hardening | 34 | 8 | 1.0000 | 0.8095 | 0.8947 | 0.8750 | 0.1905 |

Removing **any single defense layer** immediately introduces non-zero critical miss rates (`9.52%` to `19.05%`), validating defense-in-depth across digest verification, cryptographic signing, provenance attestation, intelligence/freshness drift, and cluster admission control.

---

## 4. Threats to Validity & Honest Limitations

- Controlled synthetic datasets eliminate noisy production labeling ambiguity but cannot claim zero false negatives on novel zero-day kernel exploits or runtime container escapes.
- Static + image analysis remains bounded to declared images, CycloneDX dependencies, KEV/EPSS feeds, and Kubernetes `AdmissionReview` specs; runtime eBPF syscall inspection is outside scope.
