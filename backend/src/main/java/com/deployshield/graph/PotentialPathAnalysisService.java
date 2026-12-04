package com.deployshield.graph;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.jgrapht.Graph;
import org.jgrapht.graph.DefaultDirectedGraph;
import org.springframework.stereotype.Service;

/**
 * Bounded, cycle-safe defensive potential security path discovery over traversable evidence-backed relationships.
 */
@Service
public class PotentialPathAnalysisService {

    public static final int MAX_DEPTH = 7;
    public static final int MAX_PATHS = 50;
    public static final long MAX_TIME_MS = 1500L;

    private final PathPriorityService priorityService;
    private final PathExplanationService explanationService;
    private final ObjectMapper objectMapper;

    public PotentialPathAnalysisService(
            PathPriorityService priorityService,
            PathExplanationService explanationService,
            ObjectMapper objectMapper
    ) {
        this.priorityService = priorityService;
        this.explanationService = explanationService;
        this.objectMapper = objectMapper;
    }

    public record AnalyzedPaths(
            List<PotentialSecurityPathEntity> paths,
            List<PotentialSecurityPathStepEntity> steps,
            List<PathRiskAssessmentEntity> assessments,
            boolean truncated
    ) {}

    public AnalyzedPaths analyze(
            UUID snapshotId,
            UUID organizationId,
            UUID projectId,
            UUID scanId,
            List<SecurityGraphNodeEntity> nodes,
            List<SecurityGraphEdgeEntity> edges,
            String assetCriticalityTier
    ) {
        Map<UUID, SecurityGraphNodeEntity> nodeById = new HashMap<>();
        for (SecurityGraphNodeEntity n : nodes) nodeById.put(n.getId(), n);

        // Build JGraphT directed graph strictly over traversable security edges
        Graph<UUID, SecurityGraphEdgeEntity> graph = new DefaultDirectedGraph<>(SecurityGraphEdgeEntity.class);
        for (SecurityGraphNodeEntity n : nodes) graph.addVertex(n.getId());
        for (SecurityGraphEdgeEntity e : edges) {
            if (!e.isTraversable()) continue;
            if (e.getSourceNodeId().equals(e.getTargetNodeId())) continue;
            if (graph.containsVertex(e.getSourceNodeId()) && graph.containsVertex(e.getTargetNodeId())) {
                // JGraphT simple directed graph rejects duplicate parallel (src, tgt) automatically via try/check
                if (!graph.containsEdge(e.getSourceNodeId(), e.getTargetNodeId())) {
                    graph.addEdge(e.getSourceNodeId(), e.getTargetNodeId(), e);
                }
            }
        }

        // Order start nodes by exposure entry first (Ingress -> Potential Exposure -> Service -> Workload/Container)
        List<SecurityGraphNodeEntity> starts = nodes.stream()
                .filter(n -> isStartNode(n.getNodeType()))
                .sorted(Comparator.comparingInt((SecurityGraphNodeEntity n) -> startPriority(n.getNodeType()))
                        .thenComparing(SecurityGraphNodeEntity::getStableKey))
                .toList();

        Set<UUID> targetIds = new HashSet<>();
        for (SecurityGraphNodeEntity n : nodes) {
            if (isTargetNode(n.getNodeType())) targetIds.add(n.getId());
        }

        long deadlineNs = System.nanoTime() + (MAX_TIME_MS * 1_000_000L);
        Map<String, DiscoveredCandidate> uniqueByCanonical = new LinkedHashMap<>();
        TraversalState state = new TraversalState(false);

        for (SecurityGraphNodeEntity start : starts) {
            if (state.truncated || uniqueByCanonical.size() >= MAX_PATHS || System.nanoTime() >= deadlineNs) {
                state.truncated = true;
                break;
            }
            List<UUID> curNodes = new ArrayList<>();
            List<SecurityGraphEdgeEntity> curEdges = new ArrayList<>();
            Set<UUID> onPath = new HashSet<>();
            curNodes.add(start.getId());
            onPath.add(start.getId());
            dfsBounded(graph, nodeById, targetIds, start.getId(), curNodes, curEdges, onPath,
                    uniqueByCanonical, deadlineNs, state);
        }

        List<ScoredCandidate> scored = new ArrayList<>();
        for (DiscoveredCandidate cand : uniqueByCanonical.values()) {
            List<SecurityGraphNodeEntity> pNodes = cand.nodeIds.stream().map(nodeById::get).toList();
            PathPriorityService.PathPriorityOutcome pr = priorityService.evaluatePath(
                    cand.canonicalKey, pNodes, cand.edges, assetCriticalityTier);
            scored.add(new ScoredCandidate(cand, pNodes, pr));
        }

        scored.sort(Comparator.comparing((ScoredCandidate s) -> s.priority.priorityScore()).reversed()
                .thenComparing(s -> s.priority.kevFindingCount(), Comparator.reverseOrder())
                .thenComparing(s -> s.priority.relationshipCoveragePercent(), Comparator.reverseOrder())
                .thenComparing(s -> s.cand.edges.size())
                .thenComparing(s -> s.cand.canonicalKey));

        List<PotentialSecurityPathEntity> pathEntities = new ArrayList<>();
        List<PotentialSecurityPathStepEntity> stepEntities = new ArrayList<>();
        List<PathRiskAssessmentEntity> assessmentEntities = new ArrayList<>();

        for (ScoredCandidate sc : scored) {
            List<String> missingCtx = new ArrayList<>();
            for (SecurityGraphEdgeEntity e : sc.cand.edges) {
                if ("AMBIGUOUS".equalsIgnoreCase(e.getEvidenceCertainty()) || "UNKNOWN".equalsIgnoreCase(e.getEvidenceCertainty())) {
                    missingCtx.add("Uncertain relationship: " + e.getRelationshipType().name() + " (" + e.getEvidenceCertainty() + ")");
                }
            }
            for (SecurityGraphNodeEntity n : sc.nodes) {
                if (n.getFindingId() != null && n.getContextualRiskScore() == null) {
                    missingCtx.add("Finding lacks full DCRS score: " + n.getDisplayLabel());
                }
            }

            SecurityGraphNodeEntity first = sc.nodes.get(0);
            SecurityGraphNodeEntity last = sc.nodes.get(sc.nodes.size() - 1);
            String title = first.getDisplayLabel() + " -> " + last.getDisplayLabel();
            if (title.length() > 250) title = title.substring(0, 247) + "...";

            String explanation = explanationService.buildExplanation(sc.nodes, sc.cand.edges, sc.priority);
            PotentialSecurityPathEntity pathEntity = new PotentialSecurityPathEntity(
                    snapshotId, organizationId, projectId, scanId,
                    sc.cand.canonicalKey, title, first.getId(), last.getId(),
                    sc.cand.edges.size(), sc.priority.overallCertainty(),
                    toJson(missingCtx), PathExplanationService.STATIC_LIMITATIONS_NOTE, explanation
            );
            pathEntity.setId(UUID.randomUUID());
            pathEntities.add(pathEntity);

            for (int idx = 0; idx < sc.nodes.size(); idx++) {
                SecurityGraphNodeEntity stepNode = sc.nodes.get(idx);
                SecurityGraphEdgeEntity stepEdge = idx == 0 ? null : sc.cand.edges.get(idx - 1);
                String summary = idx == 0
                        ? "Entry [" + stepNode.getNodeType().getDisplayName() + "]: " + stepNode.getDisplayLabel()
                        : stepEdge.getRelationshipType().name() + " (" + stepEdge.getEvidenceCertainty() + ") -> "
                          + stepNode.getDisplayLabel();
                if (summary.length() > 395) summary = summary.substring(0, 392) + "...";
                stepEntities.add(new PotentialSecurityPathStepEntity(
                        pathEntity.getId(), idx, stepNode.getId(),
                        stepEdge != null ? stepEdge.getId() : null, summary
                ));
            }

            assessmentEntities.add(new PathRiskAssessmentEntity(
                    pathEntity.getId(), snapshotId, PathPriorityService.PATH_ALGORITHM_VERSION,
                    sc.priority.priorityScore(), sc.priority.priorityTier(),
                    sc.priority.maxUniqueFindingDcrs(), sc.priority.uniqueFindingCount(),
                    sc.priority.kevFindingCount(), sc.priority.hasExposureEvidence(),
                    sc.priority.hasPrivilegeEvidence(), sc.priority.assetCriticalityTier(),
                    sc.priority.relationshipCoveragePercent(), sc.priority.tieBreakKey(),
                    sc.priority.rationale()
            ));
        }

        return new AnalyzedPaths(pathEntities, stepEntities, assessmentEntities, state.truncated);
    }

    private void dfsBounded(
            Graph<UUID, SecurityGraphEdgeEntity> graph,
            Map<UUID, SecurityGraphNodeEntity> nodeById,
            Set<UUID> targetIds,
            UUID current,
            List<UUID> curNodes,
            List<SecurityGraphEdgeEntity> curEdges,
            Set<UUID> onPath,
            Map<String, DiscoveredCandidate> uniqueByCanonical,
            long deadlineNs,
            TraversalState state
    ) {
        if (uniqueByCanonical.size() >= MAX_PATHS || System.nanoTime() >= deadlineNs || Thread.currentThread().isInterrupted()) {
            state.truncated = true;
            return;
        }
        if (curEdges.size() >= 1 && targetIds.contains(current)) {
            StringBuilder rawKey = new StringBuilder();
            for (UUID nid : curNodes) {
                rawKey.append(nodeById.get(nid).getStableKey()).append("->");
            }
            String canonical = sha256Short(rawKey.toString());
            uniqueByCanonical.putIfAbsent(canonical, new DiscoveredCandidate(
                    canonical, List.copyOf(curNodes), List.copyOf(curEdges)));
            // Stop extending past a finding target node unless it's an intermediate privilege/container
            if (isFindingTarget(nodeById.get(current).getNodeType())) {
                return;
            }
        }
        if (curEdges.size() >= MAX_DEPTH) {
            return;
        }

        List<SecurityGraphEdgeEntity> outgoing = new ArrayList<>(graph.outgoingEdgesOf(current));
        outgoing.sort(Comparator.comparing(e -> e.getCanonicalKey()));
        for (SecurityGraphEdgeEntity edge : outgoing) {
            UUID next = edge.getTargetNodeId();
            if (onPath.contains(next)) {
                continue; // Cycle protection
            }
            onPath.add(next);
            curNodes.add(next);
            curEdges.add(edge);
            dfsBounded(graph, nodeById, targetIds, next, curNodes, curEdges, onPath,
                    uniqueByCanonical, deadlineNs, state);
            curEdges.remove(curEdges.size() - 1);
            curNodes.remove(curNodes.size() - 1);
            onPath.remove(next);
            if (state.truncated || uniqueByCanonical.size() >= MAX_PATHS || System.nanoTime() >= deadlineNs) {
                state.truncated = true;
                return;
            }
        }
    }

    private static class TraversalState {
        boolean truncated;
        TraversalState(boolean t) { this.truncated = t; }
    }

    private record DiscoveredCandidate(String canonicalKey, List<UUID> nodeIds, List<SecurityGraphEdgeEntity> edges) {}
    private record ScoredCandidate(DiscoveredCandidate cand, List<SecurityGraphNodeEntity> nodes, PathPriorityService.PathPriorityOutcome priority) {}

    private static boolean isStartNode(GraphNodeType t) {
        return t == GraphNodeType.INGRESS || t == GraphNodeType.POTENTIAL_EXPOSURE
                || t == GraphNodeType.SERVICE || t == GraphNodeType.DEPLOYMENT_WORKLOAD
                || t == GraphNodeType.CONTAINER;
    }

    private static int startPriority(GraphNodeType t) {
        return switch (t) {
            case INGRESS -> 1;
            case POTENTIAL_EXPOSURE -> 2;
            case SERVICE -> 3;
            case DEPLOYMENT_WORKLOAD -> 4;
            case CONTAINER -> 5;
            default -> 9;
        };
    }

    private static boolean isTargetNode(GraphNodeType t) {
        return t == GraphNodeType.VULNERABILITY || t == GraphNodeType.CONFIGURATION_FINDING
                || t == GraphNodeType.SECRET_FINDING || t == GraphNodeType.PRIVILEGE_CONTEXT
                || t == GraphNodeType.HOST_RESOURCE;
    }

    private static boolean isFindingTarget(GraphNodeType t) {
        return t == GraphNodeType.VULNERABILITY || t == GraphNodeType.CONFIGURATION_FINDING
                || t == GraphNodeType.SECRET_FINDING;
    }

    private String toJson(Object o) {
        try {
            return objectMapper.writeValueAsString(o);
        } catch (Exception ex) {
            return "[]";
        }
    }

    private static String sha256Short(String s) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8))
            ).substring(0, 48);
        } catch (Exception ex) {
            return Integer.toHexString(s.hashCode());
        }
    }
}
