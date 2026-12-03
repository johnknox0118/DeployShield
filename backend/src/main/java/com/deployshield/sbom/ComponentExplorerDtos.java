package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

public final class ComponentExplorerDtos {

    private ComponentExplorerDtos() {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SbomArtifactSummaryDto(
            String id,
            String projectId,
            String scanId,
            String format,
            String specVersion,
            String serialNumber,
            String toolSummary,
            int componentCount,
            int dependencyEdgesCount,
            boolean incompleteGraph,
            String sha256Digest,
            String scannerVersion,
            String generatedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ComponentFixSummaryDto(
            String findingId,
            String cveId,
            String title,
            String severity,
            String installedVersion,
            String fixedVersion,
            String fixState,
            String advisoryStatus,
            String matchMethod,
            String matchConfidence,
            String sourceLocation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SbomComponentDetailDto(
            String id,
            String name,
            String version,
            String ecosystem,
            String groupName,
            String purl,
            String bomRef,
            String cpe,
            String componentType,
            String supplier,
            String dependencyType,
            String relationshipConfidence,
            Integer dependencyDepth,
            String parent,
            String license,
            String licenseSource,
            String fixStatus,
            List<String> hashes,
            List<String> externalReferences,
            List<String> shortestPathFromRoot,
            List<ComponentFixSummaryDto> vulnerabilities
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LicenseDistributionDto(
            String license,
            String licenseSource,
            long componentCount,
            boolean unknownLicense
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LicenseInventoryDto(
            String scanId,
            int totalComponents,
            int unknownLicenseCount,
            String policyDisclaimer,
            List<LicenseDistributionDto> distribution,
            List<SbomComponentDto> components
    ) {
    }
}
