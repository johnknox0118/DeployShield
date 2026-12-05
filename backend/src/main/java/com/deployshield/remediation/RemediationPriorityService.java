package com.deployshield.remediation;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Comparator;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Deterministic versioned remediation prioritization (rp-v1.0):
 * Anchors priority on simulated projected DCRS delta (when available) + baseline DCRS context,
 * preserving manual-review and insufficient-context actions visibly without inventing reduction guarantees.
 */
@Service
public class RemediationPriorityService {

    public static final String PRIORITY_ALGORITHM_VERSION = "rp-v1.0";

    public record PriorityOutcome(
            BigDecimal score,
            String rationale
    ) {
    }

    public PriorityOutcome evaluateCandidate(
            CandidateRecommendation c,
            BigDecimal projectedDeltaRisk,
            int uniqueAffectedFindings
    ) {
        double baseDcrs = c.baselineDcrsScore() != null ? c.baselineDcrsScore().doubleValue() : 20.0;
        double delta = projectedDeltaRisk != null ? Math.max(0.0, projectedDeltaRisk.doubleValue()) : 0.0;
        double effortPenalty = switch (c.effort()) {
            case LOW -> 0.0;
            case MEDIUM -> 4.0;
            case HIGH -> 8.0;
        };

        double raw;
        StringBuilder why = new StringBuilder();
        if (c.manualReviewRequired() || c.applicabilityStatus() == RemediationApplicability.INSUFFICIENT_CONTEXT) {
            // Preserve visibility (especially KEV unpatched vulnerabilities and leaked credentials) without inflating speculative delta
            raw = Math.min(100.0, (0.65 * baseDcrs) + (c.kevListed() ? 18.0 : 0.0) - (0.5 * effortPenalty));
            why.append("Manual review / unpatched / insufficient context queue anchored at ")
               .append(round2(raw))
               .append(" (baseline DCRS ").append(round2(baseDcrs)).append(")");
            if (c.kevListed()) {
                why.append("; elevated due to CISA KEV active exploitation");
            }
        } else {
            // Projected delta contributes cleanly alongside baseline risk & multi-finding leverage without re-multiplying 8 DCRS weights
            double multiFindingBonus = Math.min(12.0, Math.max(0, uniqueAffectedFindings - 1) * 4.0);
            raw = Math.max(0.0, Math.min(100.0, (0.55 * baseDcrs) + (1.15 * delta) + multiFindingBonus + (c.kevListed() ? 8.0 : 0.0) - effortPenalty));
            why.append("Priority ").append(round2(raw))
               .append(" anchored on projected DCRS delta ").append(round2(delta))
               .append(" and baseline DCRS ").append(round2(baseDcrs))
               .append("; affects ").append(uniqueAffectedFindings).append(" unique finding(s), effort ").append(c.effort().name());
        }
        return new PriorityOutcome(BigDecimal.valueOf(raw).setScale(2, RoundingMode.HALF_UP), why.toString());
    }

    public void rankInPlace(List<RemediationRecommendationEntity> entities) {
        entities.sort(Comparator
                .comparing(RemediationRecommendationEntity::getPriorityScore).reversed()
                .thenComparing(RemediationRecommendationEntity::isKevListed, Comparator.reverseOrder())
                .thenComparing(e -> e.getEffort().ordinal())
                .thenComparing(RemediationRecommendationEntity::getRuleCode));
        for (int i = 0; i < entities.size(); i++) {
            entities.get(i).setPriorityRank(i + 1);
        }
    }

    private static BigDecimal round2(double v) {
        return BigDecimal.valueOf(v).setScale(2, RoundingMode.HALF_UP);
    }
}
