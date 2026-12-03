package com.deployshield.finding;

import java.math.BigDecimal;
import java.time.Instant;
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
        String confidenceNote,
        VulnEnrichmentHint vulnMetadata
) {
    public NormalizedFindingCandidate(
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
        this(title, description, type, severity, originalSeverity, sourceLabel, scannerName, scannerVersion,
                ruleId, resource, filePath, lineStart, lineEnd, cve, policyCode, packageName, installedVersion,
                fixedVersion, fixAvailable, evidence, remediation, referenceUrls, confidenceNote, null);
    }

    public record VulnEnrichmentHint(
            String purl,
            String cvssVersion,
            BigDecimal cvssBaseScore,
            String cvssVector,
            String cvssAuthority,
            List<String> cweIds,
            Instant publishedAt,
            Instant lastModifiedAt
    ) {
    }
}
