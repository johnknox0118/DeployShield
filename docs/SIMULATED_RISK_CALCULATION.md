# Phase 7 — Simulated Risk Calculation (`sim-dcrs-v1.0`)

`SimulatedRiskAssessmentService` reuses DCRS v1.0 (`RiskFactorExtractor`, `ContextualRiskEngine`, `RiskAggregationService`) in isolated memory maps without writing to Phase 5 tables.

## Scientific Invariants Enforced
1. **No Coverage Inflation**: Hypothetical selection of a remediation action never turns `UNKNOWN` evidence into `KNOWN` context purely to make scores look artificially confident (`cappedProjectedCoverage = projectedCov.min(baselineCov)`).
2. **Factor-Level Isolation**:
   - Upgradable vulnerabilities and resolvable misconfigurations with `simulationSupported = true` reset `VULNERABILITY_SEVERITY` to `0.0000` in the cloned finding copy and exclude the resolved clone from active risk index aggregation.
   - Manifest hardening actions (`DISABLE_PRIVILEGED_MODE`, `CONFIGURE_NON_ROOT_USER`, `RESTRICT_CAPABILITIES`, `RESTRICT_HOST_MOUNT`, `REMOVE_UNNECESSARY_EXPOSURE`) lower matching `CONTAINER_PRIVILEGE` or `DEPLOYMENT_EXPOSURE` factors **only** when those factors were already `KNOWN`.
3. **Negative Delta Honesty**: `deltaRisk = baselineRiskIndex - projectedRiskIndex` is **not** clamped at `0`. If updated baseline context or simulated changes cause projected risk to exceed baseline risk, negative `deltaRisk` is preserved and reported transparently.
4. **Uncertainty Interval Preservation**: Conservative interval bounds `[lowerReduction, upperReduction]` track `baselineLow - projectedHigh` and `baselineHigh - projectedLow`, warning users whenever `lowerReduction < 0`.
