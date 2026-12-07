# Policy Engine Research Evaluation Report

## 1. Experimental Protocol & Dataset Provenance
- **Dataset**: [phase8_policy_vectors.json](file:///c:/Users/HP/Desktop/final%20year%20project/research-dataset/phase8_policy_vectors.json)
- **Origin**: `SYNTHETIC_CONTROLLED` (`liveIntelligenceMixed: false`)
- **Harness**: [PolicyResearchEvaluationTest.java](file:///c:/Users/HP/Desktop/final%20year%20project/backend/src/test/java/com/deployshield/policy/PolicyResearchEvaluationTest.java) (`engineVersion: gate-v1.0`, `ruleRegistryVersion: pr-v1.0`)
- **Scenarios**: 18 independently specified scenarios (`12` `PRIMARY` design cases + `6` `HELD_OUT` split cases) spanning clean hardened workloads, critical/KEV vulnerabilities, high-CVSS non-exploitable/contained findings, privileged container misconfigurations, confirmed synthetic secret exposure, missing EPSS intelligence, missing DCRS runs, truncated security graphs, failed/stale scans, bounded active vs expired exceptions, non-exceptionable secrets, approved manual reviews, disallowed SBOM components, mandatory organization precedence non-weakening, and zero-policy fail-closed behavior.
- **Results Artifact**: [phase8_evaluation_results.json](file:///c:/Users/HP/Desktop/final%20year%20project/research-dataset/results/phase8_evaluation_results.json) (executed in `117 ms`).

## 2. Six-Baseline Quantitative Comparison

| Gate Strategy | Exact Agreement | Block Precision | Block Recall | Block F1 | False-Pass Count | False-Pass Rate | `REVIEW_REQUIRED` Decisions |
|---|---:|---:|---:|---:|---:|---:|---:|
| `RAW_SEVERITY_GATE` | `0.3889` (`7/18`) | `1.0000` | `0.3000` | `0.4615` | `11` | `0.6111` | `0` |
| `CVSS_THRESHOLD_GATE` (`>= 7.0`) | `0.2778` (`5/18`) | `0.6000` | `0.3000` | `0.4000` | `11` | `0.6111` | `0` |
| `KEV_ONLY_GATE` | `0.3889` (`7/18`) | `1.0000` | `0.3000` | `0.4615` | `11` | `0.6111` | `0` |
| `CONFIGURATION_RULE_GATE` | `0.2778` (`5/18`) | `1.0000` | `0.1000` | `0.1818` | `13` | `0.7222` | `0` |
| `CONTEXTUAL_RISK_GATE` (`DCRS >= 65`) | `0.6111` (`11/18`) | `1.0000` | `0.7000` | `0.8235` | `7` | `0.3889` | `0` |
| `PROPOSED_CONTEXT_AWARE_POLICY_GATE` | **`1.0000` (`18/18`)** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`0`** | **`0.0000`** | **`4`** |

Held-out split (`6` `HELD_OUT` scenarios `H01`–`H06`): Proposed gate achieved **`6/6` (`1.0000`)** exact agreement, **`0`** false passes, **`1.0000`** block precision/recall/F1, and `1` `REVIEW_REQUIRED` (`H06_ZERO_ACTIVE_POLICIES_REVIEW_REQUIRED`).

## 3. Analytical Takeaways & Limitations
- Single-dimension gates fail dangerously by producing `0.3889`–`0.7222` false-pass rates whenever risk crosses domains (e.g., privileged containers with 0 CVEs, disallowed components, expired exceptions, missing EPSS/DCRS/truncated graphs, or failed scans).
- `CVSS_THRESHOLD_GATE` additionally incurred false blocks (`precision 0.6000`) by blocking contained non-KEV low-EPSS vulnerabilities (`S04_HIGH_CVSS_CONTAINED_PASS`) and ignoring bounded approved exceptions (`S12_BOUNDED_VALID_EXCEPTION_PASS`).
- **Scope Limitations**: All 18 dataset vectors are controlled synthetic scenarios validating policy rule faithfulness rather than empirical zero-day prediction in production environments; EPSS/KEV coverage reflects local snapshot feeds (`FIRST_EPSS`, `CISA_KEV`) rather than live external queries during gating.
