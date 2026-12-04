# Baseline Comparison Report (Phase 5 DCRS Evaluation)

Generated strictly from `ResearchEvaluationHarnessTest` execution on `research-dataset/phase5_risk_vectors.json` (output persisted at `research-dataset/results/phase5_evaluation_results.json`, `recordOrigin = SYNTHETIC_CONTROLLED`, `scenarioCount = 12`, total evaluation batch runtime `75 ms`).

## 1. Strategy Comparison vs Independent Ground-Truth Triage Rankings

| Strategy | Precision@5 | Recall@5 | NDCG@5 | NDCG@10 | Spearman $\rho$ | Kendall $\tau$ | Pairwise Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `RAW_SEVERITY` | 0.800 | 0.667 | 0.691 | 0.848 | 0.616 | 0.538 | 0.769 |
| `CVSS_ONLY` | 0.600 | 0.500 | 0.662 | 0.846 | 0.455 | 0.354 | 0.677 |
| `EPSS_KEV_ONLY` | 1.000 | 0.833 | 0.964 | 0.966 | 0.693 | 0.569 | 0.785 |
| **`DCRS_V1_0` (Baseline)** | **1.000** | **0.833** | **0.949** | **0.980** | **0.936** | **0.846** | **0.923** |
| `PROFILE_EXPLOIT_HEAVY` | 0.800 | 0.667 | 0.850 | 0.963 | 0.892 | 0.785 | 0.892 |
| `PROFILE_EXPOSURE_HEAVY` | 1.000 | 0.833 | 0.985 | 0.985 | 0.968 | 0.908 | 0.954 |

### Key Analytical Takeaways

- **CVSS-Only Underperforms Context (`0.455` $\rho$ vs `0.936` $\rho$):** `SCN-06` (`CVSS 9.1` restricted internal `ClusterIP` + `NetworkPolicy` + non-root dev sandbox) drops from `CRITICAL` to `LOW` (`37.03`), while `SCN-01` (`CVSS 6.8` + CISA KEV + public `Ingress` + root production container) elevates to `CRITICAL` (`87.05`).
- **EPSS+KEV-Only Misses Non-CVE & Runtime Context (`0.693` $\rho$):** Ties all non-CVE secrets/misconfigurations (`SCN-05`, `SCN-09`) to zero regardless of public ingress or privileged containers. `DCRS_V1_0` improves overall pairwise ranking accuracy from `78.5%` to `92.3%` (`NDCG@10: 0.980`).

## 2. Leave-One-Factor-Out Ablation

| Variant | Precision@5 | NDCG@5 | Spearman $\rho$ | Kendall $\tau$ | Pairwise Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `WITHOUT_DEPLOYMENT_EXPOSURE` | 0.800 | 0.850 | 0.885 | 0.754 | 0.877 |
| `WITHOUT_VULNERABILITY_SEVERITY` | 1.000 | 0.940 | 0.917 | 0.815 | 0.908 |
| `WITHOUT_SECURITY_CONTROL_WEAKNESS` | 1.000 | 0.940 | 0.917 | 0.815 | 0.908 |
| `WITHOUT_CONTAINER_PRIVILEGE` | 1.000 | 0.940 | 0.936 | 0.846 | 0.923 |
| `WITHOUT_EPSS_PROBABILITY` | 1.000 | 0.949 | 0.936 | 0.846 | 0.923 |
| `WITHOUT_DEPENDENCY_CONTEXT` | 1.000 | 0.949 | 0.936 | 0.846 | 0.923 |
| `WITHOUT_ASSET_CRITICALITY` | 1.000 | 0.949 | 0.936 | 0.846 | 0.923 |
| `WITHOUT_KEV_EVIDENCE` | 1.000 | 0.965 | 0.968 | 0.877 | 0.938 |

Removing `DEPLOYMENT_EXPOSURE` produces the largest accuracy drop across all top-5 metrics (`Precision@5: 1.000 -> 0.800`, `Pairwise Accuracy: 0.923 -> 0.877`).

## 3. Missing-Evidence Sensitivity Curve

| Masked Factors | Mean Evidence Coverage (%) | Mean Uncertainty Width (`U - L`) | Abstained (`INSUFFICIENT_CONTEXT`) |
| :---: | :---: | :---: | :---: |
| 0 | 90.42 | 9.58 | 1 (`SCN-12`) |
| 2 | 76.79 | 23.21 | 1 |
| 4 | 52.56 | 47.44 | 1 |
| 6 | 36.99 | 63.01 | 1 |
