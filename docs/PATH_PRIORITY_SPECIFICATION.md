# Path Priority Specification (`pp-v1.0`)

`PathPriorityService` computes deterministic review priority scores (`0.00`–`100.00`) for every discovered `PotentialSecurityPath` while strictly avoiding factor double-counting:

1. **Primary Anchor (`maxUniqueFindingDcrs`)**: Takes the maximum quantified Phase 5 DCRS contextual score (`contextual_risk_score`) across **unique `findingId`** nodes along the path. Repeating or chaining multiple lower findings never inflates the score multiplicatively.
2. **Non-DCRS Fallback**: Paths terminating at `PRIVILEGE_CONTEXT` or `HOST_RESOURCE` without a finding anchor fall back to deterministic severity/privilege ordinal scoring (`CRITICAL = 82.00`, `HIGH = 65.00`, `MEDIUM = 45.00`, `LOW = 22.00`). If any encountered finding lacks a point DCRS estimate (`insufficientContext = true`), the tier is classified as `INSUFFICIENT_CONTEXT`.
3. **Certainty & Relationship Coverage**: Computes `relationship_coverage_percent` from `CONFIRMED` / `POTENTIAL` / `INFERRED_DEFAULT` edge ratio and aggregates `overall_certainty` (`UNKNOWN` > `AMBIGUOUS` > `POTENTIAL` > `CONFIRMED`).
4. **Deterministic Tie-Breaking**: Sorts paths strictly by: `priorityScore DESC`, `kevFindingCount DESC`, `relationshipCoveragePercent DESC`, shortest `hopCount ASC`, and `canonicalPathKey ASC`.
