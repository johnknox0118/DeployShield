package com.deployshield.risk;

import java.math.BigDecimal;
import java.math.RoundingMode;
import org.springframework.stereotype.Component;

/**
 * Evaluates ASSET_CRITICALITY from authorized environment tier, business criticality,
 * data sensitivity, and service importance. Returns UNKNOWN when unconfigured.
 */
@Component
public class AssetCriticalityEvaluator {

    public record AssetEvaluationOutcome(
            RiskDtos.FactorEvaluation criticalityFactor,
            BigDecimal assetCriticalityScore
    ) {
    }

    public AssetEvaluationOutcome evaluate(
            AssetContextEntity assetContext,
            BigDecimal weight
    ) {
        if (assetContext == null || assetContext.getConfiguredAt() == null) {
            return new AssetEvaluationOutcome(
                    new RiskDtos.FactorEvaluation(
                            RiskFactorKey.ASSET_CRITICALITY,
                            RiskFactorKey.ASSET_CRITICALITY.getLabel(),
                            RiskEvidenceState.UNKNOWN,
                            null,
                            weight,
                            BigDecimal.ZERO,
                            "Authorized Asset Context",
                            "unconfigured",
                            null,
                            "Asset criticality, environment tier, and data sensitivity have not been configured"
                    ),
                    null
            );
        }

        Double envScore = mapEnv(assetContext.getEnvironmentTier());
        Double bizScore = mapCrit(assetContext.getBusinessCriticality());
        Double sensScore = mapSensitivity(assetContext.getDataSensitivity());
        Double tierScore = mapTier(assetContext.getServiceImportance());

        if (envScore == null && bizScore == null && sensScore == null && tierScore == null) {
            return new AssetEvaluationOutcome(
                    new RiskDtos.FactorEvaluation(
                            RiskFactorKey.ASSET_CRITICALITY,
                            RiskFactorKey.ASSET_CRITICALITY.getLabel(),
                            RiskEvidenceState.UNKNOWN,
                            null,
                            weight,
                            BigDecimal.ZERO,
                            "Authorized Asset Context",
                            "all-unknown",
                            assetContext.getConfiguredAt(),
                            "All authorized asset context attributes remain UNKNOWN"
                    ),
                    null
            );
        }

        double total = 0.0;
        double wSum = 0.0;
        if (envScore != null) { total += 0.35 * envScore; wSum += 0.35; }
        if (bizScore != null) { total += 0.30 * bizScore; wSum += 0.30; }
        if (sensScore != null) { total += 0.20 * sensScore; wSum += 0.20; }
        if (tierScore != null) { total += 0.15 * tierScore; wSum += 0.15; }

        BigDecimal combined = BigDecimal.valueOf(total / wSum).setScale(4, RoundingMode.HALF_UP);
        return new AssetEvaluationOutcome(
                new RiskDtos.FactorEvaluation(
                        RiskFactorKey.ASSET_CRITICALITY,
                        RiskFactorKey.ASSET_CRITICALITY.getLabel(),
                        RiskEvidenceState.KNOWN,
                        combined,
                        weight,
                        BigDecimal.ZERO,
                        "Authorized Asset Context (" + assetContext.getConfiguredByEmail() + ")",
                        "env=" + safeVal(assetContext.getEnvironmentTier())
                                + ", crit=" + safeVal(assetContext.getBusinessCriticality())
                                + ", sens=" + safeVal(assetContext.getDataSensitivity()),
                        assetContext.getConfiguredAt(),
                        "Environment " + safeVal(assetContext.getEnvironmentTier())
                                + ", criticality " + safeVal(assetContext.getBusinessCriticality())
                                + ", data sensitivity " + safeVal(assetContext.getDataSensitivity())
                                + ", service tier " + safeVal(assetContext.getServiceImportance())
                ),
                combined
        );
    }

    private static String safeVal(String s) {
        return s == null ? "UNKNOWN" : s;
    }

    private static Double mapEnv(String val) {
        if (val == null) return null;
        return switch (val) {
            case "PRODUCTION" -> 1.00;
            case "STAGING" -> 0.58;
            case "TESTING" -> 0.35;
            case "DEVELOPMENT" -> 0.22;
            default -> null;
        };
    }

    private static Double mapCrit(String val) {
        if (val == null) return null;
        return switch (val) {
            case "CRITICAL" -> 1.00;
            case "HIGH" -> 0.78;
            case "MEDIUM" -> 0.50;
            case "LOW" -> 0.25;
            default -> null;
        };
    }

    private static Double mapSensitivity(String val) {
        if (val == null) return null;
        return switch (val) {
            case "RESTRICTED" -> 1.00;
            case "CONFIDENTIAL" -> 0.75;
            case "INTERNAL" -> 0.42;
            case "PUBLIC" -> 0.15;
            default -> null;
        };
    }

    private static Double mapTier(String val) {
        if (val == null) return null;
        return switch (val) {
            case "TIER_1" -> 1.00;
            case "TIER_2" -> 0.60;
            case "TIER_3" -> 0.28;
            default -> null;
        };
    }
}
