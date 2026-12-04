# Risk Confidence & Uncertainty Design

## 1. Separation from Statistical Calibration

A score of `74.3 / 100` in DCRS v1.0 does **not** mean "a 74.3% statistical probability of breach." DeployShield separates:
1. **Priority Magnitude (`contextualRiskScore`)**: Weighted linear aggregation over known applicable evidence (`0–100`).
2. **Evidence Completeness (`evidenceCoveragePercent`)**: Percentage of applicable factor weight backed by observed (`KNOWN`, `STALE`, or `CONFLICTING`) evidence.
3. **Worst/Best-Case Bounds (`[lowerBoundScore, upperBoundScore]`)**: Interval computed by substituting `0.0` vs `1.0` for every `UNKNOWN` applicable factor across applicable weight $A$.

## 2. Missing-Evidence Behavior & Abstention Threshold

- As unknown weight $W_{\text{unknown}}$ grows, $U - L = 100 \times \frac{W_{\text{unknown}}}{A}$ widens linearly.
- In controlled degradation testing (`ResearchEvaluationHarnessTest`, `phase5_risk_vectors.json`), dropping `0 -> 2 -> 4 -> 6` factors monotonically widened mean interval width from `9.58 -> 23.21 -> 47.44 -> 63.01` while mean coverage declined from `90.42% -> 76.79% -> 52.56% -> 36.99%`.
- When `evidenceCoveragePercent < minEvidenceCoverage` (default `30.00%`), as demonstrated by scenario `SCN-12` (`5.00%` coverage, `[5.00, 100.00]`), the engine sets `contextualRiskScore = null` and `riskClassification = INSUFFICIENT_CONTEXT`.

## 3. Staleness & Source Conflict Propagation

- Stale CISA KEV / FIRST EPSS snapshots (`> 7 days`) do not fail scoring offline; they continue scoring while recording factor keys into `stale_factors_json` and noting staleness in explanations.
- Divergent CVSS authorities (`>= 2.0`) or ambiguous public/internal multi-service mappings populate `conflicting_factors_json` (`CONFLICTING` state) for transparent human triage.
