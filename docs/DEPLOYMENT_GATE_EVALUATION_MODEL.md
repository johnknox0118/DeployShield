# Deployment Gate Evaluation Model (`gate-v1.0`)

## 1. Authoritative Decision Outcomes (`GateDecisionType`)
Every candidate evaluation in `DeploymentGateService` records an immutable `deployment_gate_evaluations` snapshot and an auditable `deployment_gate_decisions` state transition:
- **`PASS` (`eligible = true` while `validityStatus == VALID`)**:
  - At least 1 active matching policy rule was evaluated (`totalRules > 0`),
  - Zero unresolved `ENFORCE` violations remain (`blockingViolations == 0`),
  - Zero `REVIEW_REQUIRED` / `UNKNOWN` mandatory review holds remain (`reviewRequirements == 0` and `unknownBlockingOrReview == 0` and `errorCount == 0`), OR any pending manual-review holds (with **zero** `BLOCK` violations) are resolved by a non-expired, non-revoked candidate-bound `PolicyApprovalRequestEntity` matching exact evaluated `policyVersionIds`.
- **`BLOCK` (`eligible = false`)**:
  - One or more `ENFORCE` rules evaluated to `VIOLATED` without an eligible valid exception, OR an `ENFORCE` rule evaluated to `UNKNOWN` with `missingEvidenceBehavior == BLOCK`.
  - **Dominance rule**: If even one mandatory `BLOCK` violation exists, manual reviews and advisories CANNOT downgrade `BLOCK` to `REVIEW_REQUIRED` or `PASS`.
- **`REVIEW_REQUIRED` (`eligible = false`)**:
  - Zero active matching policies apply for `(projectId, environment)` (`totalRules == 0` — fail-closed no-implicit-pass rule), OR
  - Zero blocking violations exist, and at least one `ENFORCE` rule requires evidence verification (`UNKNOWN` + `REVIEW_REQUIRED`) or hit an `EVALUATION_ERROR` / execution cap without an approved candidate-bound manual review.

## 2. Resource Bounds & Isolation
- `PolicyEvaluationService.MAX_EVALUATION_MS = 2500L` caps synchronous evaluation loop runtime; breaching the budget triggers `truncatedEvaluation = true` + `EVALUATION_ERROR` -> `REVIEW_REQUIRED` (fail-safe non-pass).
- Violations keep at most `25` redacted `PolicyViolationEvidenceEntity` citations per rule result.
- When `decision != PASS` and `scanId != null`, `DeploymentGateService` automatically links up to 10 prioritized Phase 7 `RemediationRecommendationEntity` corrective actions matching the violated `findingId`s (`#rank [ruleCode] title`).
