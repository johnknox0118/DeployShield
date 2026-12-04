# Risk Scoring Profile Governance & Versioning Design

## 1. Profile Schema (`risk_scoring_profiles` & `risk_profile_versions`)

- Supports system baseline profiles (`organization_id IS NULL`) and tenant-scoped custom profiles (`organization_id = <org>`).
- Each profile maintains immutable numbered versions (`1.0.0`, `2.0.0`, ...) containing:
  - 8-factor weights (`weights_json`)
  - 5-tier classification thresholds (`thresholds_json`)
  - Per-category applicability lists (`category_applicability_json`)
  - Minimum coverage abstention threshold (`min_evidence_coverage`)
  - `change_note` and creator email audit trail

## 2. Baseline Immutability & Server Validation

1. **System Research Baseline Protection**: `default-research-v1` (seeded in Flyway V5 with `immutable_baseline = TRUE`, `system_baseline = TRUE`) cannot be modified or overwritten (`409 CONFLICT` / `IMMUTABLE_BASELINE_PROFILE` enforced in `RiskProfileService` and verified in `Phase5PostgresIntegrationTest`).
2. **Weight Sum Enforcement**: `RiskProfileService.validateWeightsAndThresholds` verifies all 8 `RiskFactorKey` weights lie in `[0, 1]` and sum to `1.00` (`±0.005` tolerance).
3. **Threshold Monotonicity**: Thresholds must strictly satisfy `100 >= CRITICAL > HIGH > MEDIUM > LOW > 0`.
4. **Historical Reproducibility**: Every `risk_evaluation_runs` record captures `profile_id`, `profile_version_id`, `profile_key`, `profile_version_label`, `algorithm_version`, and `intel_snapshot_at` so past assessments always reflect the exact configuration used when computed.
