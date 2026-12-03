package com.deployshield.scanner;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ScanComparisonDto(
        String projectId,
        ScanSnapshotMeta baselineScan,
        ScanSnapshotMeta targetScan,
        boolean comparisonIncomplete,
        List<String> limitations,
        int newFindingsCount,
        int noLongerDetectedCount,
        int persistentFindingsCount,
        int changedFindingsCount,
        int addedComponentsCount,
        int removedComponentsCount,
        int updatedComponentsCount,
        List<ComparedFindingItem> newlyDetected,
        List<ComparedFindingItem> noLongerDetected,
        List<ComparedFindingItem> persistent,
        List<ComparedFindingChange> changedFindings,
        List<ComponentDiffItem> addedComponents,
        List<ComponentDiffItem> removedComponents,
        List<ComponentVersionChange> updatedComponents
) {
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ScanSnapshotMeta(
            String scanId,
            String status,
            String lifecycleState,
            String startedAt,
            String completedAt,
            String scanners,
            String scannerVersion,
            String dbVersion,
            String sourceId,
            String sourceSha256,
            int findingsCount
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComparedFindingItem(
            String findingId,
            String comparisonKey,
            String title,
            String type,
            String severity,
            String cve,
            String ruleId,
            String packageName,
            String installedVersion,
            String filePath,
            String note
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComparedFindingChange(
            String comparisonKey,
            String title,
            String cve,
            String baselineSeverity,
            String targetSeverity,
            String baselinePackageVersion,
            String targetPackageVersion,
            boolean severityChanged,
            boolean packageVersionChanged,
            boolean evidenceChanged
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComponentDiffItem(
            String name,
            String version,
            String ecosystem,
            String purl
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComponentVersionChange(
            String name,
            String ecosystem,
            String baselineVersion,
            String targetVersion
    ) {
    }
}
