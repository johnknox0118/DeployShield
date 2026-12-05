package com.deployshield.remediation;

import com.deployshield.sbom.DependencyGraphDto;
import com.deployshield.sbom.SbomComponent;
import org.springframework.stereotype.Component;

/**
 * Integrates Phase 4 SBOM and CycloneDX dependency hierarchy metadata into remediation candidates
 * without fabricating compatibility guarantees or executing package manager resolution.
 */
@Component
public class DependencyRemediationProvider {

    public record DependencyAnalysis(
            Integer depth,
            String dependencyType,
            String pathDescription,
            String directParentHint,
            boolean incompleteGraph,
            boolean sharedDependency,
            String compatibilityWarning
    ) {
    }

    public DependencyAnalysis analyze(
            SbomComponent comp,
            String packageName,
            String version,
            DependencyGraphDto graph
    ) {
        if (graph == null || graph.nodes() == null) {
            String depType = comp != null ? comp.getDependencyType().name() : "UNKNOWN";
            return new DependencyAnalysis(
                    null, depType, null, comp != null ? comp.getParentComponent() : null,
                    true, false, "SBOM dependency graph unavailable; transitive blast radius unknown."
            );
        }

        for (DependencyGraphDto.DependencyNodeDto node : graph.nodes()) {
            boolean nameMatch = packageName != null && node.name() != null
                    && node.name().equalsIgnoreCase(packageName)
                    && (version == null || version.equals(node.version()));
            if (!nameMatch) continue;

            ListHelper helper = ListHelper.fromPath(node.shortestPathFromRoot(), node.name());
            StringBuilder warn = new StringBuilder();
            if (graph.incompleteGraph()) {
                warn.append("CycloneDX dependency graph is incomplete; additional transitive callers may exist. ");
            }
            if (node.sharedDependency()) {
                warn.append("Shared dependency used across multiple parents; verify compatibility across all dependents. ");
            }
            if ("transitive".equalsIgnoreCase(node.dependencyType())) {
                warn.append("Transitive package: prefer upgrading parent '" + helper.directParent + "' cleanly via lockfile. ");
            }
            return new DependencyAnalysis(
                    node.depth(),
                    node.dependencyType() != null ? node.dependencyType().toUpperCase() : "UNKNOWN",
                    helper.pathText,
                    helper.directParent,
                    graph.incompleteGraph(),
                    node.sharedDependency(),
                    warn.toString().trim()
            );
        }

        String depType = comp != null ? comp.getDependencyType().name() : "UNKNOWN";
        return new DependencyAnalysis(
                null, depType, null, comp != null ? comp.getParentComponent() : null,
                graph.incompleteGraph(), false,
                graph.incompleteGraph() ? "Package absent from complete dependency DAG." : "No extra dependency constraints recorded."
        );
    }

    private record ListHelper(String pathText, String directParent) {
        static ListHelper fromPath(java.util.List<String> path, String targetName) {
            if (path == null || path.isEmpty()) {
                return new ListHelper(null, null);
            }
            String parent = path.size() >= 2 ? path.get(1) : (path.size() == 1 && !path.get(0).equalsIgnoreCase(targetName) ? path.get(0) : null);
            return new ListHelper(String.join(" -> ", path), parent);
        }
    }
}
