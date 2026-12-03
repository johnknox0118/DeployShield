package com.deployshield.intelligence;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.math.BigDecimal;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record FindingIntelligenceDto(
        String findingId,
        String cveId,
        String scannerSeverity,
        String externalSeverity,
        String advisoryStatus,
        String description,
        String publishedAt,
        String lastModifiedAt,
        String cvssVersion,
        BigDecimal cvssBaseScore,
        String cvssVector,
        String cvssAuthority,
        List<String> cweIds,
        List<String> aliases,
        List<String> referenceUrls,
        String affectedPackage,
        String installedVersion,
        List<String> fixedVersions,
        String fixState,
        BigDecimal epssProbability,
        BigDecimal epssPercentile,
        String epssDate,
        String epssExplanation,
        String kevStatus,
        KevCatalogDetail kevDetail,
        String intelligenceSource,
        String freshnessStatus,
        String retrievedAt,
        List<ProviderRecordSummary> providerRecords
) {
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record KevCatalogDetail(
            String vendor,
            String product,
            String vulnerabilityName,
            String dateAdded,
            String requiredAction,
            String catalogDueDate,
            String catalogDueDateNote,
            String knownRansomwareUse,
            String notes,
            String sourceReference
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ProviderRecordSummary(
            String provider,
            String externalId,
            String status,
            String severity,
            String cvssVersion,
            BigDecimal cvssBaseScore,
            String cvssAuthority,
            String retrievedAt,
            String freshnessStatus,
            String sourceReference
    ) {
    }
}
