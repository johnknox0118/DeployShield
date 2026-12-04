package com.deployshield.graph;

import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskUncertaintyService;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Computes versioned deterministic path priority scores (pp-v1.0) without double-counting DCRS factors
 * or multiplying scores into false compromise probabilities.
 */
@Service
public class PathPriorityService {

    public static final String PATH_ALGORITHM_VERSION = "pp-v1.0";

    private static final Map<RiskClassification, Integer> DEFAULT_THRESHOLDS = Map.of(
            RiskClassification.CRITICAL, 80,
            RiskClassification.HIGH, 60,
            RiskClassification.MEDIUM, 40,
            RiskClassification.LOW, 20,
            RiskClassification.MINIMAL, 0
    );

    public record PathPriorityOutcome(
            BigDecimal priorityScore,
            RiskClassification priorityTier,
            BigDecimal maxUniqueFindingDcrs,
            int uniqueFindingCount,
            int kevFindingCount,
            boolean hasExposureEvidence,
            boolean hasPrivilegeEvidence,
            String assetCriticalityTier,
            BigDecimal relationshipCoveragePercent,
            String overallCertainty,
            String tieBreakKey,
            String rationale
    ) {}

    public PathPriorityOutcome evaluatePath(
            String canonicalPathKey,
            List<SecurityGraphNodeEntity> pathNodes,
            List<SecurityGraphEdgeEntity> pathEdges,
            String assetCriticalityTier
    ) {
        Set<UUID> uniqueFindings = new LinkedHashSet<>();
        BigDecimal maxDcrs = null;
        BigDecimal fallbackMax = null;
        int kevCount = 0;
        boolean hasExposure = false;
        boolean hasPrivilege = false;
        boolean hasInsufficientFinding = false;

        for (SecurityGraphNodeEntity n : pathNodes) {
            if (n.getNodeType() == GraphNodeType.INGRESS || n.getNodeType() == GraphNodeType.POTENTIAL_EXPOSURE
                    || (n.getNodeType() == GraphNodeType.SERVICE && "HIGH".equalsIgnoreCase(n.getRiskLevel()))) {
                hasExposure = true;
            }
            if (n.getNodeType() == GraphNodeType.PRIVILEGE_CONTEXT || n.getNodeType() == GraphNodeType.HOST_RESOURCE) {
                hasPrivilege = true;
                fallbackMax = maxOf(fallbackMax, ordinalScore(n.getRiskLevel()));
            }
            if (n.getFindingId() != null) {
                uniqueFindings.add(n.getFindingId());
                if (n.getContextualRiskScore() != null) {
                    maxDcrs = maxOf(maxDcrs, n.getContextualRiskScore());
                } else {
                    hasInsufficientFinding = true;
                    BigDecimal upperFallback = n.getUpperBoundScore() != null
                            ? n.getUpperBoundScore().multiply(new BigDecimal("0.70"))
                            : ordinalScore(n.getOriginalSeverity());
                    fallbackMax = maxOf(fallbackMax, upperFallback);
                }
                if (n.getDisplayLabel() != null && n.getDisplayLabel().contains("CVE-")
                        && "CRITICAL".equalsIgnoreCase(n.getRiskLevel())) {
                    kevCount++;
                }
            }
        }

        // Relationship certainty & coverage along traversed path edges
        int confirmedOrPotential = 0;
        boolean anyAmbiguous = false;
        boolean anyUnknown = false;
        boolean anyPotential = false;
        for (SecurityGraphEdgeEntity e : pathEdges) {
            String cert = e.getEvidenceCertainty();
            if ("CONFIRMED".equalsIgnoreCase(cert)) {
                confirmedOrPotential++;
            } else if ("POTENTIAL".equalsIgnoreCase(cert) || "INFERRED_DEFAULT".equalsIgnoreCase(cert)) {
                confirmedOrPotential++;
                anyPotential = true;
            } else if ("AMBIGUOUS".equalsIgnoreCase(cert)) {
                anyAmbiguous = true;
            } else {
                anyUnknown = true;
            }
        }
        String overallCertainty = anyUnknown ? "UNKNOWN"
                : (anyAmbiguous ? "AMBIGUOUS" : (anyPotential ? "POTENTIAL" : "CONFIRMED"));

        BigDecimal relCoverage = pathEdges.isEmpty()
                ? BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP)
                : BigDecimal.valueOf(100.0 * confirmedOrPotential / pathEdges.size()).setScale(2, RoundingMode.HALF_UP);

        // Anchor directly on max unique DCRS score to avoid double-counting factors already encoded in DCRS
        BigDecimal priorityScore;
        RiskClassification tier;
        StringBuilder rationale = new StringBuilder();

        if (maxDcrs != null) {
            priorityScore = maxDcrs.max(BigDecimal.ZERO).min(new BigDecimal("100.00")).setScale(2, RoundingMode.HALF_UP);
            tier = RiskUncertaintyService.classifyNumeric(priorityScore, DEFAULT_THRESHOLDS);
            rationale.append("Anchored at highest unique finding DCRS score ").append(priorityScore)
                     .append("/100 (avoids double-counting contextual factors already embedded in DCRS)");
        } else if (fallbackMax != null) {
            priorityScore = fallbackMax.max(BigDecimal.ZERO).min(new BigDecimal("100.00")).setScale(2, RoundingMode.HALF_UP);
            tier = hasInsufficientFinding
                    ? RiskClassification.INSUFFICIENT_CONTEXT
                    : RiskUncertaintyService.classifyNumeric(priorityScore, DEFAULT_THRESHOLDS);
            rationale.append("Anchored on non-DCRS contextual severity/privilege fallback ").append(priorityScore)
                     .append("/100 (missing finding point DCRS estimate)");
        } else {
            priorityScore = BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP);
            tier = RiskClassification.INSUFFICIENT_CONTEXT;
            rationale.append("No quantified DCRS or privilege baseline present along traversed steps");
        }

        rationale.append("; ").append(uniqueFindings.size()).append(" unique finding(s), relationship coverage ")
                 .append(relCoverage).append("%, edge certainty ").append(overallCertainty).append(".");

        String tieBreak = String.format("%06.2f-%03d-%06.2f-%02d-%s",
                priorityScore.doubleValue(), kevCount, relCoverage.doubleValue(),
                Math.max(0, 99 - pathEdges.size()),
                canonicalPathKey.substring(0, Math.min(16, canonicalPathKey.length())));

        return new PathPriorityOutcome(
                priorityScore, tier, maxDcrs, uniqueFindings.size(), kevCount,
                hasExposure, hasPrivilege, assetCriticalityTier, relCoverage,
                overallCertainty, tieBreak, rationale.toString()
        );
    }

    private static BigDecimal maxOf(BigDecimal current, BigDecimal candidate) {
        if (candidate == null) return current;
        if (current == null || candidate.compareTo(current) > 0) return candidate;
        return current;
    }

    private static BigDecimal ordinalScore(String sev) {
        if (sev == null) return new BigDecimal("25.00");
        return switch (sev.toUpperCase()) {
            case "CRITICAL" -> new BigDecimal("82.00");
            case "HIGH" -> new BigDecimal("65.00");
            case "MEDIUM" -> new BigDecimal("45.00");
            case "LOW" -> new BigDecimal("22.00");
            default -> new BigDecimal("10.00");
        };
    }
}
