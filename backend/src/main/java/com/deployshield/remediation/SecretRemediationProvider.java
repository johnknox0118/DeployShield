package com.deployshield.remediation;

import com.deployshield.finding.Finding;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import java.math.BigDecimal;
import org.springframework.stereotype.Component;

/**
 * Generates strictly redacted secret remediation guidance requiring external revocation verification.
 * Never exposes or stores raw credentials or claims revocation occurred merely by file deletion.
 */
@Component
public class SecretRemediationProvider {

    private final RemediationKnowledgeBaseService kbService;

    public SecretRemediationProvider(RemediationKnowledgeBaseService kbService) {
        this.kbService = kbService;
    }

    public CandidateRecommendation buildCandidate(Finding f, FindingRiskAssessmentEntity risk) {
        var rule = kbService.findRule("REM-SECRET-ROTATE");
        String safeTitle = SecretRedactor.redactText(f.getTitle());
        String loc = (f.getFilePath() != null ? f.getFilePath() : "source")
                + (f.getLineStart() != null ? ":" + f.getLineStart() : "");

        BigDecimal dcrs = risk != null ? risk.getContextualRiskScore() : null;
        BigDecimal cov = risk != null ? risk.getEvidenceCoveragePercent() : BigDecimal.ZERO;

        return new CandidateRecommendation(
                f,
                rule.ruleCode(),
                RemediationActionType.ROTATE_CREDENTIAL,
                RemediationApplicability.MANUAL_REVIEW_REQUIRED,
                "Revoke credential & remove secret literal at " + loc,
                "Secret detector identified '" + safeTitle + "' at " + loc + ". Original credential value is strictly redacted.",
                rule.correctiveAction() + " Target file: " + loc + " (matched literal strictly redacted).",
                null,
                f.getRuleId(),
                "Secrets",
                null,
                null,
                "SECRET_DETECTION_REDACTED",
                false,
                null,
                null,
                null,
                false,
                dcrs,
                cov,
                true,
                true,
                RemediationEffort.HIGH,
                f.getFilePath(),
                f.getLineStart(),
                SafeConfigDiffGenerator.ConfigDiffPreview.unavailable(),
                rule.prerequisites(),
                rule.compatibilityConsiderations(),
                rule.operationalImpact(),
                "Removing the secret from source files does NOT revoke an already-committed credential.",
                "Confirm external provider revocation AND rescan source revision confirming literal removal.",
                rule.limitations(),
                rule.documentationRefs(),
                "SECRET_REDACTED_DETECTION",
                "CONFIRMED",
                SecretRedactor.formatRedactedSecretEvidence(f.getRuleId(), safeTitle, f.getFilePath(), f.getLineStart())
        );
    }
}
