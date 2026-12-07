# Policy Versioning & Isolated Dry-Run Simulation

## 1. Immutable Policy Versioning (`PolicyVersionService`)
- Creating a `SecurityPolicyEntity` automatically creates editable `v1.0` (`PolicyStatus.DRAFT`) with normalized rows in `security_policy_rules`, canonical JSON in `rules_payload_json`, and a deterministic SHA-256 `immutable_checksum`.
- Updating a `DRAFT` version (`PATCH /api/v1/policies/{policyId}/versions/{versionId}`) recomputes `immutable_checksum` and replaces normalized draft rule rows.
- Activating a version (`POST /api/v1/policies/{policyId}/activate`) seals the version as `ACTIVE` (demoting any prior `ACTIVE` version of that policy to `INACTIVE`). Any subsequent edit attempt to a non-`DRAFT` version is rejected with `409 IMMUTABLE_POLICY_VERSION`.
- Historical versions can be compared (`GET /api/v1/policies/{policyId}/versions/compare`) returning exact `addedRuleCodes`, `removedRuleCodes`, and `modifiedRuleCodes`, or cloned safely into a new `DRAFT` version (`POST /api/v1/policies/{policyId}/versions/{versionId}/restore`).

## 2. Isolated Draft Policy Simulation (`PolicySimulationService`)
`POST /api/v1/projects/{projectId}/policy-simulations` evaluates draft rules (`draftVersionId` or `adHocRules`) against real persisted scan evidence without:
- activating any draft policy,
- applying temporary exceptions silently,
- mutating any `deployment_gate_evaluations` or `deployment_gate_decisions`, or
- marking a candidate eligible (`authoritative: false` always returned and stored in `policy_simulation_runs`).

Every response optionally compares `simulatedDecision` against an active `baselineVersionId` (`baselineDecision`) and attaches explicit per-rule delta outcomes (`ruleComparisons`) alongside scope limitations.
