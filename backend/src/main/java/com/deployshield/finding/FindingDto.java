package com.deployshield.finding;

import com.deployshield.common.Environment;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.util.Collections;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record FindingDto(
        String id,
        String projectId,
        String scanId,
        String title,
        String description,
        FindingType type,
        Severity severity,
        String originalSeverity,
        String source,
        String scannerName,
        String scannerVersion,
        String ruleId,
        String resource,
        String filePath,
        Integer lineStart,
        Integer lineEnd,
        String cve,
        String policyId,
        String packageName,
        String installedVersion,
        String fixedVersion,
        Integer contextScore,
        FindingStatus status,
        boolean fixAvailable,
        String firstSeen,
        String lastSeen,
        Environment environment,
        String evidence,
        String remediation,
        List<String> referenceUrls,
        String confidenceNote,
        String fingerprint,
        String comparisonKey,
        String purl,
        String cvssVersion,
        BigDecimal cvssBaseScore,
        String cvssVector,
        String cvssAuthority,
        List<String> cweIds,
        List<String> vulnAliases,
        String fixState,
        String advisoryStatus,
        BigDecimal epssProbability,
        BigDecimal epssPercentile,
        Boolean kevListed
) {
    private static final TypeReference<List<String>> LIST_TYPE = new TypeReference<>() {};

    public static FindingDto from(Finding f, ObjectMapper objectMapper) {
        return from(f, objectMapper, null, null, null);
    }

    public static FindingDto from(
            Finding f,
            ObjectMapper objectMapper,
            BigDecimal epssProbability,
            BigDecimal epssPercentile,
            Boolean kevListed
    ) {
        List<String> refs = parseList(f.getReferenceUrlsJson(), objectMapper);
        List<String> cwes = parseList(f.getCweIdsJson(), objectMapper);
        List<String> aliases = parseList(f.getVulnAliasesJson(), objectMapper);
        return new FindingDto(
                f.getId().toString(),
                f.getProjectId().toString(),
                f.getScanId().toString(),
                f.getTitle(),
                f.getDescription(),
                f.getType(),
                f.getSeverity(),
                f.getOriginalSeverity(),
                f.getSource(),
                f.getScannerName(),
                f.getScannerVersion(),
                f.getRuleId(),
                f.getResource(),
                f.getFilePath(),
                f.getLineStart(),
                f.getLineEnd(),
                f.getCve(),
                f.getPolicyCode(),
                f.getPackageName(),
                f.getInstalledVersion(),
                f.getFixedVersion(),
                f.getContextScore(),
                f.getStatus(),
                f.isFixAvailable(),
                f.getFirstSeenAt().toString(),
                f.getLastSeenAt().toString(),
                f.getEnvironment(),
                f.getEvidence(),
                f.getRemediation(),
                refs.isEmpty() ? null : refs,
                f.getConfidenceNote(),
                f.getFingerprint(),
                f.getComparisonKey(),
                f.getPurl(),
                f.getCvssVersion(),
                f.getCvssBaseScore(),
                f.getCvssVector(),
                f.getCvssAuthority(),
                cwes.isEmpty() ? null : cwes,
                aliases.isEmpty() ? null : aliases,
                f.getFixState(),
                f.getAdvisoryStatus(),
                epssProbability,
                epssPercentile,
                kevListed
        );
    }

    private static List<String> parseList(String json, ObjectMapper objectMapper) {
        if (json == null || json.isBlank()) {
            return Collections.emptyList();
        }
        try {
            return objectMapper.readValue(json, LIST_TYPE);
        } catch (Exception ex) {
            return Collections.emptyList();
        }
    }
}
