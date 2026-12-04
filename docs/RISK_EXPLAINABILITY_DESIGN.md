# Risk Explainability Design (Phase 5)

## 1. Zero-LLM Deterministic Explainability (`RiskExplanationService`)

DeployShield generates human-readable explanations strictly from persisted factor evidence without external LLMs or probabilistic hallucinations:
- **Outcome Headline**: States assigned classification (`CRITICAL`–`MINIMAL`), DCRS point score `/ 100`, `[lowerBound, upperBound]` uncertainty interval, `evidenceCoveragePercent%`, and original scanner baseline severity — or explicitly announces `INSUFFICIENT_CONTEXT` abstention when coverage `< minEvidenceCoverage`.
- **Primary Drivers**: Lists the top 3 active known/stale/conflicting contributing factors (`normalizedValue >= 0.60`) ordered descending by `weightedContribution`, citing exact factor reasons (e.g., CISA KEV listing, public Kubernetes Ingress, non-root Dockerfile hardening, production tier).
- **Evidence Gaps &Warnings**: Enumerates `missingFactors`, `staleFactors`, and `conflictingFactors`.
- **Honest Scope Reminder**: Appends explicit disclaimer: `"Static analysis only; runtime exploitability and actual network reachability have not been verified."`

## 2. Per-Factor Audit & UI Transparency

- Persisted row-by-row in `risk_factor_assessments` and returned by `GET /api/v1/findings/{findingId}/risk`.
- Displayed identically in:
  1. `RiskPage` Breakdown Drawer (`FindingBreakdownPanel`)
  2. `FindingsPage` `Context` Tab (replacing the pre-Phase 5 placeholder in backend mode while preserving illustrative labels in demo mode)
