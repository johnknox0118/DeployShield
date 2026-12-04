# DCRS v1.0 Algorithm Specification

## 1. Objective

Given a normalized security finding $f$, cached vulnerability intelligence, static deployment manifest evidence, authorized asset criticality metadata, and CycloneDX dependency graph context, DCRS v1.0 computes a transparent, reproducible prioritization score $S \in [0, 100]$, lower/upper uncertainty interval $[L, U]$, classification $C$, and evidence coverage percentage $E$.

## 2. Factor Weights (Default Research Baseline `default-research-v1`, `1.0.0`)

| Factor Key | Label | Default Weight ($w_i$) |
| :--- | :--- | :--- |
| `VULNERABILITY_SEVERITY` | Vulnerability Severity | `0.25` |
| `EPSS_PROBABILITY` | EPSS Exploitation Probability | `0.15` |
| `KEV_EVIDENCE` | Known Exploitation Evidence (KEV) | `0.15` |
| `DEPLOYMENT_EXPOSURE` | Deployment Exposure | `0.15` |
| `CONTAINER_PRIVILEGE` | Container Privilege Level | `0.10` |
| `DEPENDENCY_CONTEXT` | Dependency Context | `0.05` |
| `ASSET_CRITICALITY` | Asset Criticality | `0.10` |
| `SECURITY_CONTROL_WEAKNESS` | Security Control Weakness | `0.05` |
| **Total** | | **1.00** |

## 3. Category Applicability

Only category-relevant factors enter applicable weight $A$:
- `VULNERABILITY`: All 8 factors (`A <= 1.00`)
- `MISCONFIGURATION` / `POLICY`: `VULNERABILITY_SEVERITY`, `DEPLOYMENT_EXPOSURE`, `CONTAINER_PRIVILEGE`, `ASSET_CRITICALITY`, `SECURITY_CONTROL_WEAKNESS`
- `SECRET`: `VULNERABILITY_SEVERITY`, `DEPLOYMENT_EXPOSURE`, `ASSET_CRITICALITY`, `SECURITY_CONTROL_WEAKNESS`
- `LICENSE`: `VULNERABILITY_SEVERITY`, `DEPENDENCY_CONTEXT`, `ASSET_CRITICALITY`

## 4. Mathematical Formulation (`ContextualRiskEngine`)

For each applicable factor $i$ with normalized value $v_i \in [0, 1]$:
- Let $K = \sum_{i \in \text{Known} \cup \text{Stale} \cup \text{Conflicting}} w_i \cdot \text{clamp}_{[0,1]}(v_i)$
- Let $W_{\text{known}} = \sum_{i \in \text{Known} \cup \text{Stale} \cup \text{Conflicting}} w_i$
- Let $W_{\text{unknown}} = \sum_{i \in \text{Unknown}} w_i$
- Let $A = W_{\text{known}} + W_{\text{unknown}}$

1. **Evidence Coverage ($E$):**
   $$E = 100 \times \frac{W_{\text{known}}}{A}$$
2. **Uncertainty Interval ($[L, U]$):** (`RiskUncertaintyService`)
   $$L = 100 \times \frac{K}{A}, \qquad U = 100 \times \frac{K + W_{\text{unknown}}}{A}$$
3. **Abstention Guard (`insufficientContext`):**
   If $W_{\text{known}} \le 0$ OR $E < \text{minEvidenceCoverage}$ (default `30.00%`), DCRS **abstains**:
   `contextualRiskScore = null`, `riskClassification = INSUFFICIENT_CONTEXT`.
4. **Point Score ($S$) when sufficient:**
   $$S = \text{clamp}_{[0, 100]}\left(100 \times \frac{K}{W_{\text{known}}}\right)$$
   Note: Under partial missing context ($W_{\text{unknown}} > 0$ and $E \ge 30\%$), $L \le S \le U$ holds deterministically (`RiskEngineUnitTest` verified).
5. **Classification Thresholds (default profile):**
   - `CRITICAL`: $S \ge 80$
   - `HIGH`: $60 \le S < 80$
   - `MEDIUM`: $40 \le S < 60$
   - `LOW`: $20 \le S < 40$
   - `MINIMAL`: $S < 20$
