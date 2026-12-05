# Phase 7 — Remediation Evidence Model

Every persisted recommendation in `remediation_recommendations` is accompanied by structured evidence records (`remediation_recommendation_evidence`) and explicit applicability classification (`RemediationApplicability`).

## Applicability States
- **`APPLICABLE`**: Direct fix version confirmed in offline Trivy/advisory feeds or unambiguous static manifest rule on an identified line/file.
- **`CONDITIONALLY_APPLICABLE`**: Action depends on runtime topology or dependency resolution (e.g., transitive package upgraded via parent, incomplete CycloneDX dependency DAG, removing external port exposure, or configuring non-root `USER`).
- **`MANUAL_REVIEW_REQUIRED`**: Secret credentials (where deletion from Git does not revoke live keys) and general policy rules (`REM-CFG-MANUAL`).
- **`FIX_NOT_AVAILABLE`**: Vulnerability has `fixAvailable = false` or blank `fixedVersion` in offline Trivy DB/cached feeds. DeployShield strictly prohibits fabricating a patched version.
- **`INSUFFICIENT_CONTEXT`**: Configuration finding without an associated manifest file path (`affectedFile == null`).

## Secret Redaction & Traceability Guarantees
- `SecretRemediationProvider` passes titles, summaries, and lines exclusively through `SecretRedactor`.
- `remediation_recommendation_evidence` stores `evidence_kind`, `source_file`, `line_start`, `certainty` (`CONFIRMED`, `UNKNOWN`), and human-readable `summary` traceable back to `findings.id`, `scan_id`, `risk_run_id`, and `graph_snapshot_id`.
