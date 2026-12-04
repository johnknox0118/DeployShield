package com.deployshield.risk;

import com.deployshield.finding.Finding;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Evaluates SECURITY_CONTROL_WEAKNESS factor in [0, 1] (higher value = weaker controls / higher risk).
 * Enforces safety guard: documented hardening controls never zero out risk when CISA KEV active exploitation is present.
 */
@Component
public class SecurityControlEvaluator {

    public RiskDtos.FactorEvaluation evaluate(
            Finding finding,
            List<DeploymentEvidenceEntity> projectEvidence,
            List<FindingContextCorrelationEntity> correlations,
            boolean kevListed,
            BigDecimal weight
    ) {
        List<DeploymentEvidenceEntity> controls = DeploymentExposureEvaluator.filterDomain("CONTROL", projectEvidence, correlations);

        boolean hasFix = finding.isFixAvailable() || (finding.getFixedVersion() != null && !finding.getFixedVersion().isBlank());
        if (controls.isEmpty() && finding.getCve() == null && !hasFix) {
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.SECURITY_CONTROL_WEAKNESS,
                    RiskFactorKey.SECURITY_CONTROL_WEAKNESS.getLabel(),
                    RiskEvidenceState.UNKNOWN,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "Mitigating Control Evidence",
                    "none-detected",
                    null,
                    "No runtime hardening controls, NetworkPolicies, or remediation metadata observed"
            );
        }

        double protectionStrength = 0.0;
        StringBuilder controlSummary = new StringBuilder();
        for (DeploymentEvidenceEntity c : controls) {
            protectionStrength = Math.max(protectionStrength, c.getNormalizedSignal().doubleValue());
            if (controlSummary.length() > 0) controlSummary.append("; ");
            controlSummary.append(c.getEvidenceKey());
        }

        double weakness = 1.0 - Math.min(0.85, protectionStrength);
        if (!hasFix && finding.getCve() != null) {
            weakness = Math.max(weakness, 0.72);
        }
        if (kevListed) {
            weakness = Math.max(weakness, 0.55);
        }

        BigDecimal normalized = BigDecimal.valueOf(weakness).max(BigDecimal.ZERO).min(BigDecimal.ONE)
                .setScale(4, RoundingMode.HALF_UP);

        String reason = controls.isEmpty()
                ? (hasFix ? "Fix/remediation version available (" + finding.getFixedVersion() + "), no static container hardening controls detected"
                          : "No upstream fix version and no static container hardening controls detected")
                : "Detected controls [" + controlSummary + "]" + (kevListed ? "; bounded because CVE is CISA KEV listed" : "");

        return new RiskDtos.FactorEvaluation(
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS,
                RiskFactorKey.SECURITY_CONTROL_WEAKNESS.getLabel(),
                RiskEvidenceState.KNOWN,
                normalized,
                weight,
                BigDecimal.ZERO,
                controls.isEmpty() ? "Patch / Remediation Metadata" : "Static Hardening Controls",
                controls.isEmpty() ? finding.getFixedVersion() : controls.get(0).getFilePath(),
                controls.isEmpty() ? finding.getLastSeenAt() : controls.get(0).getExtractedAt(),
                reason
        );
    }
}
