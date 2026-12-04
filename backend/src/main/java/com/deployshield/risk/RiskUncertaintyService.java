package com.deployshield.risk;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Calculates deterministic lower/upper DCRS uncertainty intervals over unknown applicable weights:
 * Lower bound = 100 * K / A
 * Upper bound = 100 * (K + unknownWeight) / A
 */
@Service
public class RiskUncertaintyService {

    public record UncertaintyBounds(
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            String uncertaintyBandSpan
    ) {
    }

    public UncertaintyBounds computeBounds(
            BigDecimal knownWeightedSum,
            BigDecimal applicableWeight,
            BigDecimal unknownApplicableWeight,
            Map<RiskClassification, Integer> thresholds
    ) {
        if (applicableWeight.compareTo(BigDecimal.ZERO) <= 0) {
            return new UncertaintyBounds(BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                    new BigDecimal("100.00"), "MINIMAL -> CRITICAL");
        }

        BigDecimal hundred = BigDecimal.valueOf(100);
        BigDecimal lower = knownWeightedSum.multiply(hundred)
                .divide(applicableWeight, 2, RoundingMode.HALF_UP)
                .max(BigDecimal.ZERO)
                .min(hundred);

        BigDecimal upper = knownWeightedSum.add(unknownApplicableWeight)
                .multiply(hundred)
                .divide(applicableWeight, 2, RoundingMode.HALF_UP)
                .max(lower)
                .min(hundred);

        RiskClassification lowClass = classifyNumeric(lower, thresholds);
        RiskClassification highClass = classifyNumeric(upper, thresholds);
        String span = lowClass == highClass ? lowClass.name() : (lowClass.name() + " -> " + highClass.name());
        return new UncertaintyBounds(lower, upper, span);
    }

    public static RiskClassification classifyNumeric(BigDecimal score, Map<RiskClassification, Integer> thresholds) {
        int crit = thresholds.getOrDefault(RiskClassification.CRITICAL, 80);
        int high = thresholds.getOrDefault(RiskClassification.HIGH, 60);
        int med = thresholds.getOrDefault(RiskClassification.MEDIUM, 40);
        int low = thresholds.getOrDefault(RiskClassification.LOW, 20);

        if (score.compareTo(BigDecimal.valueOf(crit)) >= 0) return RiskClassification.CRITICAL;
        if (score.compareTo(BigDecimal.valueOf(high)) >= 0) return RiskClassification.HIGH;
        if (score.compareTo(BigDecimal.valueOf(med)) >= 0) return RiskClassification.MEDIUM;
        if (score.compareTo(BigDecimal.valueOf(low)) >= 0) return RiskClassification.LOW;
        return RiskClassification.MINIMAL;
    }
}
