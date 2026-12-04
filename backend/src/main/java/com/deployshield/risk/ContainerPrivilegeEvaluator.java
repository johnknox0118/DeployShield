package com.deployshield.risk;

import com.deployshield.finding.Finding;
import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Evaluates CONTAINER_PRIVILEGE (privileged flags, UID 0 root user, dangerous capabilities, host namespaces).
 */
@Component
public class ContainerPrivilegeEvaluator {

    public RiskDtos.FactorEvaluation evaluate(
            Finding finding,
            List<DeploymentEvidenceEntity> projectEvidence,
            List<FindingContextCorrelationEntity> correlations,
            BigDecimal weight
    ) {
        List<DeploymentEvidenceEntity> relevant = DeploymentExposureEvaluator.filterDomain("PRIVILEGE", projectEvidence, correlations);

        if (relevant.isEmpty()) {
            String hint = (finding.getRuleId() + " " + finding.getTitle()).toLowerCase(Locale.ROOT);
            if (hint.contains("privileged") || hint.contains("root")) {
                return new RiskDtos.FactorEvaluation(
                        RiskFactorKey.CONTAINER_PRIVILEGE,
                        RiskFactorKey.CONTAINER_PRIVILEGE.getLabel(),
                        RiskEvidenceState.KNOWN,
                        new BigDecimal("0.8500"),
                        weight,
                        BigDecimal.ZERO,
                        "Static Finding Rule",
                        finding.getFilePath(),
                        finding.getLastSeenAt(),
                        "Finding itself indicates elevated container execution privilege (" + finding.getTitle() + ")"
                );
            }
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.CONTAINER_PRIVILEGE,
                    RiskFactorKey.CONTAINER_PRIVILEGE.getLabel(),
                    RiskEvidenceState.UNKNOWN,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "Container Runtime Config",
                    "no-privilege-manifest",
                    null,
                    "No Dockerfile USER or Kubernetes/Compose container securityContext privilege settings found"
            );
        }

        DeploymentEvidenceEntity worst = null;
        for (DeploymentEvidenceEntity ev : relevant) {
            if (worst == null || ev.getNormalizedSignal().compareTo(worst.getNormalizedSignal()) > 0) {
                worst = ev;
            }
        }

        return new RiskDtos.FactorEvaluation(
                RiskFactorKey.CONTAINER_PRIVILEGE,
                RiskFactorKey.CONTAINER_PRIVILEGE.getLabel(),
                RiskEvidenceState.KNOWN,
                worst.getNormalizedSignal(),
                weight,
                BigDecimal.ZERO,
                worst.getResourceKind(),
                worst.getFilePath() + (worst.getLineStart() != null ? ":" + worst.getLineStart() : ""),
                worst.getExtractedAt(),
                worst.getSummary()
        );
    }
}
