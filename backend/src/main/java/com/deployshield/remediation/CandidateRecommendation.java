package com.deployshield.remediation;

import com.deployshield.finding.Finding;
import java.math.BigDecimal;
import java.util.List;

public record CandidateRecommendation(
        Finding finding,
        String ruleCode,
        RemediationActionType actionType,
        RemediationApplicability applicabilityStatus,
        String title,
        String description,
        String correctiveAction,
        String cveId,
        String componentName,
        String ecosystem,
        String installedVersion,
        String fixedVersion,
        String fixSource,
        boolean fixAvailable,
        Integer dependencyDepth,
        String dependencyType,
        String dependencyPath,
        boolean kevListed,
        BigDecimal baselineDcrsScore,
        BigDecimal evidenceCoveragePercent,
        boolean simulationSupported,
        boolean manualReviewRequired,
        RemediationEffort effort,
        String affectedFile,
        Integer affectedLine,
        SafeConfigDiffGenerator.ConfigDiffPreview diffPreview,
        List<String> prerequisites,
        String compatibilityNotes,
        String operationalImpact,
        String sideEffects,
        String verificationInstructions,
        String limitations,
        List<String> references,
        String evidenceKind,
        String evidenceCertainty,
        String evidenceSummary
) {
}
