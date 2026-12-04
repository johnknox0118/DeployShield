package com.deployshield.risk;

import com.deployshield.finding.Finding;
import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Evaluates DEPLOYMENT_EXPOSURE from statically extracted Ingress / Service / Compose / Dockerfile evidence.
 * Returns UNKNOWN when no deployment exposure manifests exist or correlation is absent.
 */
@Component
public class DeploymentExposureEvaluator {

    public RiskDtos.FactorEvaluation evaluate(
            Finding finding,
            List<DeploymentEvidenceEntity> projectEvidence,
            List<FindingContextCorrelationEntity> correlations,
            BigDecimal weight
    ) {
        List<DeploymentEvidenceEntity> relevant = filterDomain("EXPOSURE", projectEvidence, correlations);

        // Fallback hint ONLY for explicit ingress/service findings whose own rule/title identifies exposure
        if (relevant.isEmpty()) {
            String lowerTitle = (finding.getTitle() + " " + finding.getFilePath()).toLowerCase(Locale.ROOT);
            if (lowerTitle.contains("ingress") && lowerTitle.contains("public")) {
                return new RiskDtos.FactorEvaluation(
                        RiskFactorKey.DEPLOYMENT_EXPOSURE,
                        RiskFactorKey.DEPLOYMENT_EXPOSURE.getLabel(),
                        RiskEvidenceState.KNOWN,
                        new BigDecimal("0.8500"),
                        weight,
                        BigDecimal.ZERO,
                        "Static Config Finding",
                        finding.getFilePath(),
                        finding.getLastSeenAt(),
                        "Finding resource indicates external ingress exposure"
                );
            }
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.DEPLOYMENT_EXPOSURE,
                    RiskFactorKey.DEPLOYMENT_EXPOSURE.getLabel(),
                    RiskEvidenceState.UNKNOWN,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "Static Deployment Manifests",
                    "no-ingress-or-port-evidence",
                    null,
                    "No Ingress, Kubernetes Service, Compose port binding, or Dockerfile EXPOSE evidence found"
            );
        }

        DeploymentEvidenceEntity highestConfirmed = null;
        DeploymentEvidenceEntity lowestConfirmed = null;
        DeploymentEvidenceEntity fallbackPotential = null;

        for (DeploymentEvidenceEntity ev : relevant) {
            if ("CONFIRMED".equals(ev.getCertainty())) {
                if (highestConfirmed == null || ev.getNormalizedSignal().compareTo(highestConfirmed.getNormalizedSignal()) > 0) {
                    highestConfirmed = ev;
                }
                if (lowestConfirmed == null || ev.getNormalizedSignal().compareTo(lowestConfirmed.getNormalizedSignal()) < 0) {
                    lowestConfirmed = ev;
                }
            } else {
                if (fallbackPotential == null || ev.getNormalizedSignal().compareTo(fallbackPotential.getNormalizedSignal()) > 0) {
                    fallbackPotential = ev;
                }
            }
        }

        DeploymentEvidenceEntity chosen = highestConfirmed != null ? highestConfirmed : fallbackPotential;
        boolean conflicting = highestConfirmed != null && lowestConfirmed != null
                && highestConfirmed.getNormalizedSignal().subtract(lowestConfirmed.getNormalizedSignal()).compareTo(new BigDecimal("0.55")) >= 0
                && hasAmbiguousCorrelation(correlations);

        return new RiskDtos.FactorEvaluation(
                RiskFactorKey.DEPLOYMENT_EXPOSURE,
                RiskFactorKey.DEPLOYMENT_EXPOSURE.getLabel(),
                conflicting ? RiskEvidenceState.CONFLICTING : RiskEvidenceState.KNOWN,
                chosen.getNormalizedSignal(),
                weight,
                BigDecimal.ZERO,
                chosen.getResourceKind(),
                chosen.getFilePath() + (chosen.getLineStart() != null ? ":" + chosen.getLineStart() : ""),
                chosen.getExtractedAt(),
                conflicting
                        ? chosen.getSummary() + " (ambiguous mapping between public and internal services)"
                        : chosen.getSummary()
        );
    }

    static List<DeploymentEvidenceEntity> filterDomain(
            String domain,
            List<DeploymentEvidenceEntity> all,
            List<FindingContextCorrelationEntity> correlations
    ) {
        if (all == null || all.isEmpty()) return List.of();
        if (correlations != null && !correlations.isEmpty()) {
            var correlatedIds = correlations.stream()
                    .map(FindingContextCorrelationEntity::getDeploymentEvidenceId)
                    .filter(java.util.Objects::nonNull)
                    .collect(java.util.stream.Collectors.toSet());
            var matched = all.stream()
                    .filter(e -> domain.equals(e.getEvidenceDomain()) && correlatedIds.contains(e.getId()))
                    .toList();
            if (!matched.isEmpty()) return matched;
        }
        return all.stream().filter(e -> domain.equals(e.getEvidenceDomain())).toList();
    }

    private static boolean hasAmbiguousCorrelation(List<FindingContextCorrelationEntity> correlations) {
        return correlations != null && correlations.stream().anyMatch(c -> "AMBIGUOUS".equalsIgnoreCase(c.getConfidence()));
    }
}
