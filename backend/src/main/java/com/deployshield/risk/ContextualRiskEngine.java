package com.deployshield.risk;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Pure deterministic DCRS v1.0 scoring kernel:
 * DCRS = 100 * SUM(weight_i * normalized_factor_i) renormalized over known applicable weight
 * when evidence coverage satisfies profile minimum threshold.
 */
@Service
public class ContextualRiskEngine {

    private final RiskConfidenceService confidenceService;
    private final RiskUncertaintyService uncertaintyService;
    private final RiskExplanationService explanationService;

    public ContextualRiskEngine(
            RiskConfidenceService confidenceService,
            RiskUncertaintyService uncertaintyService,
            RiskExplanationService explanationService
    ) {
        this.confidenceService = confidenceService;
        this.uncertaintyService = uncertaintyService;
        this.explanationService = explanationService;
    }

    public RiskDtos.ContextualRiskOutcome evaluate(
            String findingId,
            String originalSeverity,
            String findingCategory,
            RiskDtos.ParsedProfileConfig profile,
            Map<RiskFactorKey, RiskDtos.FactorEvaluation> rawFactors,
            boolean kevListed,
            BigDecimal epssProbability,
            BigDecimal assetCriticalityScore
    ) {
        Set<RiskFactorKey> applicableKeys = profile.categoryApplicability().getOrDefault(
                findingCategory.toUpperCase(),
                profile.weights().keySet()
        );

        List<RiskDtos.FactorEvaluation> finalized = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        List<String> stale = new ArrayList<>();
        List<String> conflicting = new ArrayList<>();
        List<String> inapplicable = new ArrayList<>();

        BigDecimal knownWeightedSum = BigDecimal.ZERO;

        for (RiskFactorKey key : RiskFactorKey.values()) {
            BigDecimal weight = profile.weights().getOrDefault(key, BigDecimal.ZERO);
            if (!applicableKeys.contains(key) || weight.compareTo(BigDecimal.ZERO) <= 0) {
                inapplicable.add(key.name());
                finalized.add(new RiskDtos.FactorEvaluation(
                        key, key.getLabel(), RiskEvidenceState.NOT_APPLICABLE,
                        null, weight, BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP),
                        "Profile Applicability", null, null,
                        "Excluded for category " + findingCategory + " by scoring profile " + profile.profileKey()
                ));
                continue;
            }

            RiskDtos.FactorEvaluation input = rawFactors.get(key);
            if (input == null || input.state() == RiskEvidenceState.NOT_APPLICABLE) {
                inapplicable.add(key.name());
                finalized.add(new RiskDtos.FactorEvaluation(
                        key, key.getLabel(), RiskEvidenceState.NOT_APPLICABLE,
                        null, weight, BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP),
                        input != null ? input.evidenceSource() : "Profile Applicability",
                        input != null ? input.evidenceReference() : null,
                        input != null ? input.evidenceTimestamp() : null,
                        input != null ? input.reason() : "Factor not applicable to this finding."
                ));
                continue;
            }

            if (input.state() == RiskEvidenceState.UNKNOWN || input.normalizedValue() == null) {
                missing.add(key.name());
                finalized.add(new RiskDtos.FactorEvaluation(
                        key, key.getLabel(), RiskEvidenceState.UNKNOWN,
                        null, weight, BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP),
                        input.evidenceSource(), input.evidenceReference(), input.evidenceTimestamp(),
                        input.reason()
                ));
                continue;
            }

            BigDecimal clampedVal = clampUnit(input.normalizedValue());
            BigDecimal contrib = weight.multiply(clampedVal).setScale(4, RoundingMode.HALF_UP);
            knownWeightedSum = knownWeightedSum.add(contrib);

            if (input.state() == RiskEvidenceState.STALE) stale.add(key.name());
            if (input.state() == RiskEvidenceState.CONFLICTING) conflicting.add(key.name());

            finalized.add(new RiskDtos.FactorEvaluation(
                    key, key.getLabel(), input.state(), clampedVal, weight, contrib,
                    input.evidenceSource(), input.evidenceReference(), input.evidenceTimestamp(),
                    input.reason()
            ));
        }

        RiskConfidenceService.ConfidenceMetrics conf = confidenceService.evaluate(finalized);
        RiskUncertaintyService.UncertaintyBounds bounds = uncertaintyService.computeBounds(
                knownWeightedSum, conf.applicableWeight(), conf.unknownWeight(), profile.thresholds());

        boolean insufficient = conf.knownWeight().compareTo(BigDecimal.ZERO) <= 0
                || conf.evidenceCoveragePercent().compareTo(profile.minEvidenceCoverage()) < 0;

        BigDecimal pointScore = conf.knownWeight().compareTo(BigDecimal.ZERO) > 0
                ? knownWeightedSum.multiply(BigDecimal.valueOf(100))
                        .divide(conf.knownWeight(), 2, RoundingMode.HALF_UP)
                        .max(BigDecimal.ZERO)
                        .min(new BigDecimal("100.00"))
                : null;

        RiskClassification classification = insufficient || pointScore == null
                ? RiskClassification.INSUFFICIENT_CONTEXT
                : RiskUncertaintyService.classifyNumeric(pointScore, profile.thresholds());

        String explanation = explanationService.buildExplanation(
                originalSeverity,
                pointScore,
                classification,
                conf.evidenceCoveragePercent(),
                bounds.lowerBoundScore(),
                bounds.upperBoundScore(),
                finalized,
                missing,
                stale
        );

        return new RiskDtos.ContextualRiskOutcome(
                findingId,
                originalSeverity,
                findingCategory,
                profile.algorithmVersion(),
                profile.versionLabel(),
                insufficient ? null : pointScore,
                bounds.lowerBoundScore(),
                bounds.upperBoundScore(),
                classification,
                bounds.uncertaintyBandSpan(),
                conf.evidenceCoveragePercent(),
                insufficient,
                kevListed,
                epssProbability,
                assetCriticalityScore,
                finalized,
                missing,
                stale,
                conflicting,
                inapplicable,
                explanation
        );
    }

    private static BigDecimal clampUnit(BigDecimal v) {
        if (v.compareTo(BigDecimal.ZERO) < 0) return BigDecimal.ZERO.setScale(4, RoundingMode.HALF_UP);
        if (v.compareTo(BigDecimal.ONE) > 0) return BigDecimal.ONE.setScale(4, RoundingMode.HALF_UP);
        return v.setScale(4, RoundingMode.HALF_UP);
    }
}
