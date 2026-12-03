package com.deployshield.scanner;

import com.deployshield.common.Environment;
import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.Arrays;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanSummaryDto(
        String id,
        String projectId,
        String projectName,
        String sourceId,
        String sourceLabel,
        ScanStatus status,
        ScanLifecycleState lifecycleState,
        String currentStage,
        int progress,
        String startedAt,
        String completedAt,
        Long durationMs,
        int findings,
        int criticalCount,
        int highCount,
        int mediumCount,
        int lowCount,
        int infoCount,
        List<String> scanners,
        Environment environment,
        String policyProfile,
        String scannerVersion,
        String dbVersion,
        String errorCode,
        String errorMessage
) {
    public static ScanSummaryDto from(Scan s) {
        List<String> scannerList = s.getScannersCsv() == null || s.getScannersCsv().isBlank()
                ? List.of()
                : Arrays.stream(s.getScannersCsv().split(","))
                        .map(String::trim)
                        .filter(x -> !x.isEmpty())
                        .toList();
        return new ScanSummaryDto(
                s.getId().toString(),
                s.getProjectId().toString(),
                s.getProject().getName(),
                s.getSourceId() != null ? s.getSourceId().toString() : null,
                s.getSource() != null ? s.getSource().getLabel() : null,
                s.getStatus(),
                s.getLifecycleState(),
                s.getCurrentStage(),
                s.getProgressPercent(),
                s.getStartedAt().toString(),
                s.getCompletedAt() != null ? s.getCompletedAt().toString() : null,
                s.getDurationMs(),
                s.getFindingsCount(),
                s.getCriticalCount(),
                s.getHighCount(),
                s.getMediumCount(),
                s.getLowCount(),
                s.getInfoCount(),
                scannerList,
                s.getEnvironment(),
                s.getPolicyProfile(),
                s.getScannerVersion(),
                s.getDbVersion(),
                s.getErrorCode(),
                s.getErrorMessage()
        );
    }
}
