package com.deployshield.finding;

import java.util.List;

public record NormalizedFindingCandidate(
        String title,
        String description,
        FindingType type,
        Severity severity,
        String originalSeverity,
        String sourceLabel,
        String scannerName,
        String scannerVersion,
        String ruleId,
        String resource,
        String filePath,
        Integer lineStart,
        Integer lineEnd,
        String cve,
        String policyCode,
        String packageName,
        String installedVersion,
        String fixedVersion,
        boolean fixAvailable,
        String evidence,
        String remediation,
        List<String> referenceUrls,
        String confidenceNote
) {
}
