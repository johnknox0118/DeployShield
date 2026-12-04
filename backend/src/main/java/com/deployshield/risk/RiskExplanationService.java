package com.deployshield.risk;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Generates deterministic, non-LLM, evidence-backed natural-language explanations for DCRS assessments.
 */
@Service
public class RiskExplanationService {

    public String buildExplanation(
            String originalSeverity,
            BigDecimal contextualScore,
            RiskClassification classification,
            BigDecimal coveragePercent,
            BigDecimal lowerBound,
            BigDecimal upperBound,
            List<RiskDtos.FactorEvaluation> factors,
            List<String> missingFactors,
            List<String> staleFactors
    ) {
        List<String> drivers = new ArrayList<>();
        factors.stream()
                .filter(f -> f.state() == RiskEvidenceState.KNOWN || f.state() == RiskEvidenceState.CONFLICTING || f.state() == RiskEvidenceState.STALE)
                .filter(f -> f.normalizedValue() != null && f.normalizedValue().compareTo(new BigDecimal("0.60")) >= 0)
                .sorted(Comparator.comparing(RiskDtos.FactorEvaluation::weightedContribution).reversed())
                .limit(3)
                .forEach(f -> drivers.add(f.factorLabel() + " (" + f.reason() + ")"));

        StringBuilder sb = new StringBuilder();
        if (classification == RiskClassification.INSUFFICIENT_CONTEXT) {
            sb.append("Insufficient contextual evidence to assign a reliable DCRS point estimate (evidence coverage: ")
              .append(coveragePercent).append("%); baseline scanner severity is ")
              .append(originalSeverity).append(" with uncertainty bounds [")
              .append(lowerBound).append(", ").append(upperBound).append("]. ");
        } else {
            sb.append("Assigned contextual priority ").append(classification.name())
              .append(" (DCRS ").append(contextualScore).append("/100, bounds [")
              .append(lowerBound).append(", ").append(upperBound).append("], coverage ")
              .append(coveragePercent).append("%, scanner severity ").append(originalSeverity).append("). ");
        }

        if (!drivers.isEmpty()) {
            sb.append("Primary drivers: ").append(String.join("; ", drivers)).append(". ");
        }

        if (!missingFactors.isEmpty()) {
            sb.append("Unknown factors widening uncertainty: ").append(String.join(", ", missingFactors)).append(". ");
        }
        if (!staleFactors.isEmpty()) {
            sb.append("Stale intelligence/evidence flagged for: ").append(String.join(", ", staleFactors)).append(". ");
        }

        sb.append("Static analysis only; runtime exploitability and actual network reachability have not been verified.");
        return sb.toString().trim();
    }
}
