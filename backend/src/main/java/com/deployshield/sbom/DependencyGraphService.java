package com.deployshield.sbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.jgrapht.Graph;
import org.jgrapht.GraphPath;
import org.jgrapht.alg.cycle.CycleDetector;
import org.jgrapht.alg.shortestpath.BFSShortestPath;
import org.jgrapht.graph.DefaultDirectedGraph;
import org.jgrapht.graph.DefaultEdge;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Builds cycle-safe software dependency graphs from persisted CycloneDX relationships
 * using JGraphT without inventing edges when SBOM metadata is incomplete.
 */
@Service
public class DependencyGraphService {

    public static final String ROOT_VERTEX = "__APPLICATION_ROOT__";

    private final SbomArtifactRepository artifactRepository;
    private final SbomComponentRepository componentRepository;
    private final SbomDependencyEdgeRepository edgeRepository;

    public DependencyGraphService(
            SbomArtifactRepository artifactRepository,
            SbomComponentRepository componentRepository,
            SbomDependencyEdgeRepository edgeRepository
    ) {
        this.artifactRepository = artifactRepository;
        this.componentRepository = componentRepository;
        this.edgeRepository = edgeRepository;
    }

    @Transactional(readOnly = true)
    public DependencyGraphDto buildGraph(
            UUID organizationId,
            UUID projectId,
            String projectName,
            boolean onlyVulnerable,
            String search,
            int maxNodes
    ) {
        SbomArtifact artifact = artifactRepository
                .findFirstByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, organizationId)
                .orElse(null);
        if (artifact == null) {
            return new DependencyGraphDto(
                    null, 0, 0, 0, true, false, false,
                    "No SBOM artifact has been generated for this project yet.",
                    List.of(), List.of()
            );
        }

        List<SbomComponent> components = componentRepository.findAllByScanIdOrderByNameAsc(artifact.getScanId());
        List<SbomDependencyEdgeEntity> storedEdges = edgeRepository.findAllByScanId(artifact.getScanId());

        Graph<String, DefaultEdge> graph = new DefaultDirectedGraph<>(DefaultEdge.class);
        graph.addVertex(ROOT_VERTEX);

        Map<String, SbomComponent> compByVertex = new LinkedHashMap<>();
        for (SbomComponent c : components) {
            String key = c.getBomRef() != null && !c.getBomRef().isBlank()
                    ? c.getBomRef()
                    : c.getId().toString();
            compByVertex.putIfAbsent(key, c);
            graph.addVertex(key);
        }

        for (SbomDependencyEdgeEntity edge : storedEdges) {
            String src = "ROOT_DEPENDS_ON".equals(edge.getRelationshipType()) ? ROOT_VERTEX : edge.getSourceRef();
            if (!graph.containsVertex(src) || !graph.containsVertex(edge.getTargetRef())) {
                continue;
            }
            if (!src.equals(edge.getTargetRef())) {
                graph.addEdge(src, edge.getTargetRef());
            }
        }

        boolean hasCycles = new CycleDetector<>(graph).detectCycles();
        BFSShortestPath<String, DefaultEdge> bfs = new BFSShortestPath<>(graph);

        String q = (search != null && !search.isBlank()) ? search.trim().toLowerCase(Locale.ROOT) : null;
        int limit = Math.max(10, Math.min(maxNodes, 500));

        Set<String> included = new LinkedHashSet<>();
        included.add(ROOT_VERTEX);

        for (Map.Entry<String, SbomComponent> entry : compByVertex.entrySet()) {
            if (included.size() >= limit) {
                break;
            }
            SbomComponent c = entry.getValue();
            if (onlyVulnerable && c.getVulnerabilitiesCount() <= 0) {
                continue;
            }
            if (q != null && !matchesQuery(c, q)) {
                continue;
            }
            included.add(entry.getKey());
        }

        boolean truncated = compByVertex.size() + 1 > included.size() && !onlyVulnerable && q == null;

        List<DependencyGraphDto.DependencyNodeDto> nodes = new ArrayList<>();
        nodes.add(new DependencyGraphDto.DependencyNodeDto(
                ROOT_VERTEX,
                ROOT_VERTEX,
                projectName != null ? projectName : "Application Root",
                "root",
                "application",
                "root",
                "—",
                components.stream().mapToInt(SbomComponent::getVulnerabilitiesCount).sum(),
                "—",
                0,
                false,
                true,
                List.of()
        ));

        for (String vertex : included) {
            if (ROOT_VERTEX.equals(vertex)) continue;
            SbomComponent c = compByVertex.get(vertex);
            if (c == null) continue;

            GraphPath<String, DefaultEdge> shortest = bfs.getPath(ROOT_VERTEX, vertex);
            Integer depth = shortest != null ? shortest.getLength() : null;
            List<String> pathNames = shortest != null
                    ? shortest.getVertexList().stream()
                            .map(v -> ROOT_VERTEX.equals(v)
                                    ? (projectName != null ? projectName : "Application Root")
                                    : formatCompLabel(compByVertex.get(v)))
                            .toList()
                    : List.of();
            boolean shared = graph.inDegreeOf(vertex) > 1;

            nodes.add(new DependencyGraphDto.DependencyNodeDto(
                    vertex,
                    c.getBomRef(),
                    c.getName(),
                    c.getVersion(),
                    c.getEcosystem(),
                    c.getDependencyType().getLabel(),
                    c.getLicense(),
                    c.getVulnerabilitiesCount(),
                    c.getFixStatus(),
                    depth,
                    shared,
                    false,
                    pathNames
            ));
        }

        List<DependencyGraphDto.DependencyEdgeDto> edges = new ArrayList<>();
        int idx = 0;
        for (DefaultEdge e : graph.edgeSet()) {
            String s = graph.getEdgeSource(e);
            String t = graph.getEdgeTarget(e);
            if (included.contains(s) && included.contains(t)) {
                edges.add(new DependencyGraphDto.DependencyEdgeDto(
                        "e-" + (++idx),
                        s,
                        t,
                        ROOT_VERTEX.equals(s) ? "root_depends_on" : "depends_on"
                ));
            }
        }

        boolean hasUnreachableOrUnknown = nodes.stream()
                .filter(n -> !n.root())
                .anyMatch(n -> "unknown".equals(n.dependencyType()) || n.depth() == null);
        boolean incomplete = artifact.isIncompleteGraph() || storedEdges.isEmpty() || hasUnreachableOrUnknown;
        String note = incomplete
                ? "SBOM dependency relationships are partial or absent for some components; unknown relationships are preserved as 'unknown' rather than guessed."
                : (hasCycles ? "Cycle detected in dependency graph; shortest acyclic paths computed safely via BFS." : null);

        return new DependencyGraphDto(
                artifact.getScanId().toString(),
                components.size(),
                nodes.size(),
                edges.size(),
                incomplete,
                hasCycles,
                truncated,
                note,
                nodes,
                edges
        );
    }

    private static boolean matchesQuery(SbomComponent c, String q) {
        return c.getName().toLowerCase(Locale.ROOT).contains(q)
                || c.getVersion().toLowerCase(Locale.ROOT).contains(q)
                || (c.getPurl() != null && c.getPurl().toLowerCase(Locale.ROOT).contains(q));
    }

    private static String formatCompLabel(SbomComponent c) {
        return c == null ? "unknown" : c.getName() + "@" + c.getVersion();
    }
}
