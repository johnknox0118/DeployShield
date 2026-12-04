# Research Evaluation Methodology (Phase 5)

## 1. Dataset Design & Isolation

- Evaluation runs over `research-dataset/phase5_risk_vectors.json` (`datasetVersion: 2.0.0`, `recordOrigin: SYNTHETIC_CONTROLLED`, `liveIntelligenceMixed: false`).
- Contains 12 controlled scenarios (`SCN-01`..`SCN-12`) covering moderate-CVSS KEV internet exposures, high-CVSS isolated internal sandboxes, stale KEV snapshots, missing EPSS feeds, conflicting NVD vs OSV CVSS scores, incomplete/cyclic dependency graphs, multi-service ambiguity, config-only findings, secret leaks, and total context starvation.
- Gold priority rankings (`goldRank`) and urgency labels (`goldUrgent`) are assigned independently from domain security triage principles rather than tuning to DCRS weights.

## 2. Evaluated Strategies & Protocols (`ResearchEvaluationHarnessTest`)

1. **Baselines**:
   - `RAW_SEVERITY`: Scanner ordinal tiers (`CRITICAL=90`, `HIGH=70`, `MEDIUM=50`, `LOW=25`, `UNKNOWN=0`).
   - `CVSS_ONLY`: Normalized CVSS `0–100` (with 50% ordinal fallback for non-CVE config/secret findings).
   - `EPSS_KEV_ONLY`: Exploit feed ranking (`KEV=70 + 30 * EPSS`) ignoring deployment exposure, privilege, and asset criticality.
   - `DCRS_V1_0`: Proposed full 8-factor `default-research-v1` baseline.
2. **Weight Sensitivity Variants**: `PROFILE_EXPLOIT_HEAVY` and `PROFILE_EXPOSURE_HEAVY`.
3. **Leave-One-Factor-Out Ablation**: Re-runs DCRS removing each individual factor weight and renormalizing the remaining 7 weights.
4. **Missing-Evidence Degradation Curve**: Drops `0`, `2`, `4`, and `6` contextual factors progressively to measure coverage decline, interval widening, and abstention behavior.

## 3. Evaluation Metrics

- `Precision@5`, `Recall@5`
- Normalized Discounted Cumulative Gain: `NDCG@5`, `NDCG@10`
- Rank Correlation & Concordance: Spearman $\rho$, Kendall $\tau$, and Pairwise Concordance Accuracy.
