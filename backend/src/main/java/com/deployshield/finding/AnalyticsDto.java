package com.deployshield.finding;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import java.util.Map;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record AnalyticsDto(
        String scope,
        String projectId,
        String scanId,
        long totalFindings,
        Map<String, Long> severityDistribution,
        long cveFindings,
        long configurationFindings,
        long secretFindings,
        long kevListedCount,
        String kevCatalogStatus,
        long epssCoveredCount,
        double epssCoveragePercent,
        long fixAvailableCount,
        long noFixReportedCount,
        long fixUnavailableCount,
        long totalComponents,
        long vulnerableComponents,
        long directDependencies,
        long transitiveDependencies,
        long unknownDependencies,
        long unknownLicenseCount,
        ComparisonSnapshot latestComparison,
        List<HistoricalTrendPoint> historicalTrends
) {
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComparisonSnapshot(
            String baselineScanId,
            String targetScanId,
            int newFindings,
            int persistentFindings,
            int noLongerDetectedFindings,
            boolean comparisonIncomplete
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record HistoricalTrendPoint(
            String scanId,
            String projectId,
            String projectName,
            String completedAt,
            int totalFindings,
            int critical,
            int high,
            int medium,
            int low,
            int info
    ) {
    }
}
