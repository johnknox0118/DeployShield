# Risk Aggregation Design (Phase 5)

## 1. Non-Diluting Tail-Weighted Project Index (`RiskAggregationService`)

Pure arithmetic averaging allows 200 low-severity findings (`10–15`) to dilute a single actively exploited critical KEV finding (`92`) down to a low project score. Conversely, raw maximum loses multi-risk density when an application has several critical/high exposures.

DeployShield uses deterministic **tail-weighted aggregation**:
1. **Governance Exclusion**: `ACCEPTED`, `FALSE_POSITIVE`, and `RESOLVED` findings are excluded from active aggregation while keeping explicit exclusion counters (`acceptedExcludedCount`, `falsePositiveExcludedCount`).
2. **Duplicate Fingerprint Grouping**: Remaining active findings sharing the same normalized `fingerprint` collapse into their highest DCRS group score (`duplicateGroupCount` recorded) so identical package findings across repeated paths are not double-counted.
3. **Project Risk Index Formula**: Let $\{r_1 \ge r_2 \ge \dots \ge r_m\}$ be deduplicated active finding scores (using `upperBoundScore` fallback only if an active finding abstained, so risk isn't hidden silently):
   $$\text{ProjectRiskIndex} = 0.65 \cdot r_1 + 0.35 \cdot \frac{1}{\min(5, m)} \sum_{k=1}^{\min(5, m)} r_k$$
   Bounded cleanly onto `[0.00, 100.00]`.

## 2. Portfolio Analytics (`RiskAnalyticsService`)

Aggregates the latest completed `ProjectRiskSummaryEntity` and per-finding assessments per organization, reporting:
- `assessedFindingsCount` & classification distribution (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `MINIMAL`, `INSUFFICIENT_CONTEXT`)
- `promotedAboveScannerSeverityCount` & `demotedBelowScannerSeverityCount` (quantifying contextual reprioritization relative to scanner ordinal severity)
- `averageEvidenceCoverage`
