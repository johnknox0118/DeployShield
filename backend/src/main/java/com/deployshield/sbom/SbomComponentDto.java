package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomComponentDto(
        String name,
        String version,
        String ecosystem,
        DependencyType dependencyType,
        String license,
        int vulnerabilities,
        String fixStatus,
        String parent
) {
    public static SbomComponentDto from(SbomComponent c) {
        return new SbomComponentDto(
                c.getName(),
                c.getVersion(),
                c.getEcosystem(),
                c.getDependencyType(),
                c.getLicense(),
                c.getVulnerabilitiesCount(),
                c.getFixStatus(),
                c.getParentComponent()
        );
    }
}
