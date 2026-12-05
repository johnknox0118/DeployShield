# Phase 7 — Research Evaluation Report

Controlled evaluation executed via [RemediationResearchEvaluationTest.java](file:///c:/Users/HP/Desktop/final%20year%20project/backend/src/test/java/com/deployshield/remediation/RemediationResearchEvaluationTest.java) over [phase7_remediation_vectors.json](file:///c:/Users/HP/Desktop/final%20year%20project/research-dataset/phase7_remediation_vectors.json) (`recordOrigin: SYNTHETIC_CONTROLLED`, `liveIntelligenceMixed: false`). Machine-readable results are stored in [phase7_evaluation_results.json](file:///c:/Users/HP/Desktop/final%20year%20project/research-dataset/results/phase7_evaluation_results.json).

## Dataset & Ground-Truth Composition (`10` Scenarios, `15` Actions)
Scenarios span KEV exposed vs non-KEV restricted CVEs (`RSCN-01`), no-fix vulnerability safety (`RSCN-02`), transitive parent upgrade (`RSCN-03`), incomplete CycloneDX SBOM handling (`RSCN-04`), Docker Compose privileged/socket/non-root hardening (`RSCN-05`), Kubernetes `hostNetwork` (`RSCN-06`), AWS secret redaction & manual revocation (`RSCN-07`), mutually exclusive package upgrade vs removal conflict (`RSCN-08`), uncertain missing-context & negative-delta tolerance (`RSCN-09`), and multi-action budget prioritization (`RSCN-10`).

## Faithfulness & Safety Metrics
- `ruleMatchAccuracy`: **1.0000** (`15 / 15`)
- `applicabilityAccuracy`: **1.0000** (`15 / 15`)
- `fixVersionCorrectness`: **1.0000** (zero fabricated fixes for unpatched CVEs)
- `conflictDetectionRecall`: **1.0000** (`CONFLICTS_WITH` detected without double counting)
- `invariantViolations`: **0** (zero raw secret token leaks, zero invented fixed versions)
- `evaluationDurationMs`: **163.31 ms**

## Five-Baseline Prioritization Comparison (`K = 5`)

| Strategy | Precision@5 | NDCG@5 | Pairwise Accuracy |
| :--- | :---: | :---: | :---: |
| `RAW_SEVERITY_FIRST` | `0.6000` | `0.5841` | `0.3333` |
| `CVSS_FIRST` | `0.4000` | `0.4890` | `0.0000` |
| `KEV_PRIORITY_FIRST` | `0.4000` | `0.6654` | `0.6667` |
| `CONTEXTUAL_RISK_FIRST` | `1.0000` | `1.0000` | `1.0000` |
| `PROPOSED_CONTEXTUAL_REMEDIATION_PRIORITY` (`rp-v1.0`) | `0.8000` | `0.9165` | `1.0000` |

### Critical Interpretation
`CONTEXTUAL_RISK_FIRST` scores `1.0000` P@5 while `PROPOSED_CONTEXTUAL_REMEDIATION_PRIORITY` (`rp-v1.0`) scores `0.8000` P@5 (`0.9165` NDCG@5) and `1.0000` pairwise accuracy because `RSCN-07` assigns high baseline DCRS (`88.0`) to a hardcoded secret (`MANUAL_REVIEW_REQUIRED`), whereas `rp-v1.0` intentionally uses Track B for manual/unpatched items so simulation-backed executable fixes rank at the top of the action queue while preserving exposed secrets in manual triage. Meanwhile, raw CVSS (`0.0000` pairwise accuracy) and raw Severity (`0.3333`) misrank high-CVSS unexposed items ahead of exposed CISA KEV vulnerabilities.
