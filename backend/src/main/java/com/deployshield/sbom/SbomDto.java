package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomDto(
        String format,
        String specVersion,
        String generatedAt,
        Integer componentCount,
        String sha256Digest,
        String scanId,
        String scannerVersion,
        String artifactId,
        String serialNumber,
        String toolSummary,
        Integer dependencyEdgesCount,
        Boolean incompleteGraph,
        Integer unmatchedVulnerabilityCount,
        List<SbomComponentDto> components
) {
    public SbomDto(
            String format,
            String specVersion,
            String generatedAt,
            Integer componentCount,
            String sha256Digest,
            String scanId,
            String scannerVersion,
            List<SbomComponentDto> components
    ) {
        this(format, specVersion, generatedAt, componentCount, sha256Digest, scanId, scannerVersion,
                null, null, null, null, null, null, components);
    }
}
