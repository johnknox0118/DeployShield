package com.deployshield.sbom;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record DependencyGraphDto(
        String scanId,
        int totalComponents,
        int displayedNodes,
        int totalEdges,
        boolean incompleteGraph,
        boolean hasCycles,
        boolean truncated,
        String limitationsNote,
        List<DependencyNodeDto> nodes,
        List<DependencyEdgeDto> edges
) {
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DependencyNodeDto(
            String id,
            String bomRef,
            String name,
            String version,
            String ecosystem,
            String dependencyType,
            String license,
            int vulnerabilities,
            String fixStatus,
            Integer depth,
            boolean sharedDependency,
            boolean root,
            List<String> shortestPathFromRoot
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DependencyEdgeDto(
            String id,
            String source,
            String target,
            String relationshipType
    ) {
    }
}
