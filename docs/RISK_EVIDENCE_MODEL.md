# Risk Evidence Model (Phase 5)

## 1. Evidence States (`RiskEvidenceState`)

DeployShield strictly distinguishes missing data from low risk via 5 mutually exclusive factor evidence states stored in `risk_factor_assessments.evidence_state`:

| State | Meaning | Inclusion in Point Score ($K$) | Inclusion in Coverage ($E$) | Effect on Uncertainty $[L, U]$ |
| :--- | :--- | :--- | :--- | :--- |
| `KNOWN` | Verified evidence extracted from scanner, intelligence feed, manifest, graph, or asset owner. | Included | Included | Contributes fixed mass |
| `STALE` | Cached feed/metadata older than staleness threshold (`> 7d` KEV/EPSS, `> 30d` CVSS). | Included (with stale warning) | Included | Highlighted in `staleFactors` |
| `CONFLICTING` | Divergent authoritative sources (e.g., NVD vs OSV CVSS `>= 2.0`, or ambiguous public/internal services). | Conservative upper signal | Included | Highlighted in `conflictingFactors` |
| `UNKNOWN` | No authoritative data available (`normalizedValue = null`). | **Excluded** (never guessed as 0) | Treated as missing weight ($W_{\text{unknown}}$) | **Widens** $[L, U]$ upper bound |
| `NOT_APPLICABLE` | Outside finding category scope (e.g., EPSS/KEV on Dockerfile misconfigs). | **Excluded** from numerator & denominator | **Excluded** from applicable weight ($A$) | None |

## 2. Static Deployment Evidence Persistence (`deployment_evidence`)

- Populated solely via safe static inspection (`StaticDeploymentContextExtractor`, `MAX_MANIFEST_BYTES = 512 KB`, symlinks rejected, YAML parsed via `SafeYamlParser` with recursion & alias limits).
- Never executes `docker build`, `docker run`, or uploaded code.
- Preserves evidence domain (`EXPOSURE`, `PRIVILEGE`, `CONTROL`), certainty (`CONFIRMED`, `POTENTIAL`, `INFERRED_DEFAULT`, `UNKNOWN`), file path, line range, resource kind, and extraction timestamp.

## 3. Finding-to-Context Correlation (`finding_context_correlations`)

Maps findings to SBOM components and static deployment evidence through ordered attribution confidence tiers:
- `HIGH`: `DIRECT_FILE_PATH` or `SERVICE_DIRECTORY_PROXIMITY`
- `MEDIUM`: `SERVICE_NAME_MATCH`, `SINGLE_WORKLOAD_INFERRED`, or `SBOM_COMPONENT_ONLY`
- `AMBIGUOUS`: `PROJECT_SHARED_AMBIGUOUS` when multiple unrelated deployment services exist in the repository without explicit workload ownership.
