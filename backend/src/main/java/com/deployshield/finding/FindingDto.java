package com.deployshield.finding;

import com.deployshield.common.Environment;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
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
        String fingerprint
) {
    private static final TypeReference<List<String>> LIST_TYPE = new TypeReference<>() {};

    public static FindingDto from(Finding f, ObjectMapper objectMapper) {
        List<String> refs = parseRefs(f.getReferenceUrlsJson(), objectMapper);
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
                f.getFingerprint()
        );
    }

    private static List<String> parseRefs(String json, ObjectMapper objectMapper) {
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
