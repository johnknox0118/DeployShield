package com.deployshield.risk;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Computes transparent evidence coverage percentages over applicable factors.
 * Explicitly separates evidence completeness from statistical compromise probability.
 */
@Service
public class RiskConfidenceService {

    public record ConfidenceMetrics(
            BigDecimal applicableWeight,
            BigDecimal knownWeight,
            BigDecimal unknownWeight,
            BigDecimal evidenceCoveragePercent,
            String coverageBand
    ) {
    }

    public ConfidenceMetrics evaluate(List<RiskDtos.FactorEvaluation> factors) {
        BigDecimal applicable = BigDecimal.ZERO;
        BigDecimal known = BigDecimal.ZERO;
        BigDecimal unknown = BigDecimal.ZERO;

        for (RiskDtos.FactorEvaluation f : factors) {
            if (f.state() == RiskEvidenceState.NOT_APPLICABLE) {
                continue;
            }
            applicable = applicable.add(f.weight());
            if (f.state() == RiskEvidenceState.KNOWN || f.state() == RiskEvidenceState.CONFLICTING || f.state() == RiskEvidenceState.STALE) {
                if (f.normalizedValue() != null) {
                    known = known.add(f.weight());
                } else {
                    unknown = unknown.add(f.weight());
                }
            } else {
                unknown = unknown.add(f.weight());
            }
        }

        if (applicable.compareTo(BigDecimal.ZERO) <= 0) {
            return new ConfidenceMetrics(BigDecimal.ZERO, BigDecimal.ZERO, BigDecimal.ZERO, BigDecimal.ZERO, "INSUFFICIENT");
        }

        BigDecimal coveragePct = known.multiply(BigDecimal.valueOf(100))
                .divide(applicable, 2, RoundingMode.HALF_UP)
                .max(BigDecimal.ZERO)
                .min(BigDecimal.valueOf(100));

        String band;
        if (coveragePct.compareTo(new BigDecimal("75.00")) >= 0) {
            band = "HIGH_COVERAGE";
        } else if (coveragePct.compareTo(new BigDecimal("50.00")) >= 0) {
            band = "MODERATE_COVERAGE";
        } else if (coveragePct.compareTo(new BigDecimal("30.00")) >= 0) {
            band = "LOW_COVERAGE";
        } else {
            band = "INSUFFICIENT";
        }

        return new ConfidenceMetrics(applicable, known, unknown, coveragePct, band);
    }
}
