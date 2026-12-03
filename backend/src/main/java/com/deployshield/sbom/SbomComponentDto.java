package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomComponentDto(
        String id,
        String name,
        String version,
        String ecosystem,
        DependencyType dependencyType,
        String license,
        int vulnerabilities,
        String fixStatus,
        String parent,
        String purl,
        String bomRef,
        String cpe,
        String componentType,
        String groupName,
        String supplier,
        String licenseSource,
        String relationshipConfidence,
        Integer dependencyDepth,
        String sourceLocation
) {
    public static SbomComponentDto from(SbomComponent c) {
        return new SbomComponentDto(
                c.getId() != null ? c.getId().toString() : null,
                c.getName(),
                c.getVersion(),
                c.getEcosystem(),
                c.getDependencyType(),
                c.getLicense(),
                c.getVulnerabilitiesCount(),
                c.getFixStatus(),
                c.getParentComponent(),
                c.getPurl(),
                c.getBomRef(),
                c.getCpe(),
                c.getComponentType(),
                c.getGroupName(),
                c.getSupplier(),
                c.getLicenseSource(),
                c.getRelationshipConfidence(),
                c.getDependencyDepth(),
                c.getSourceLocation()
        );
    }
}
