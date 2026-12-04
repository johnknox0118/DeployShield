package com.deployshield.graph;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Computes factual PostgreSQL-backed structural and priority analytics for project or organization security graphs.
 * Explicitly avoids misleading network centrality metrics that imply proven runtime attackability.
 */
@Service
public class GraphAnalyticsService {

    private final SecurityGraphSnapshotRepository snapshotRepository;
    private final GraphGenerationRunRepository runRepository;
    private final SecurityGraphNodeRepository nodeRepository;
    private final SecurityGraphEdgeRepository edgeRepository;
    private final PathRiskAssessmentRepository pathRiskRepository;
    private final SecurityGraphService graphService;

    public GraphAnalyticsService(
            SecurityGraphSnapshotRepository snapshotRepository,
            GraphGenerationRunRepository runRepository,
            SecurityGraphNodeRepository nodeRepository,
            SecurityGraphEdgeRepository edgeRepository,
            PathRiskAssessmentRepository pathRiskRepository,
            SecurityGraphService graphService
    ) {
        this.snapshotRepository = snapshotRepository;
        this.runRepository = runRepository;
        this.nodeRepository = nodeRepository;
        this.edgeRepository = edgeRepository;
        this.pathRiskRepository = pathRiskRepository;
        this.graphService = graphService;
    }

    @Transactional(readOnly = true)
    public GraphDtos.GraphAnalyticsDto computeAnalytics(UUID organizationId, UUID projectId) {
        List<SecurityGraphSnapshotEntity> snapshots = projectId != null
                ? snapshotRepository.findAllByProjectIdAndOrganizationIdOrderByGeneratedAtDesc(projectId, organizationId)
                : snapshotRepository.findAllByOrganizationIdOrderByGeneratedAtDesc(organizationId);

        if (snapshots.isEmpty()) {
            return new GraphDtos.GraphAnalyticsDto(
                    projectId != null ? projectId.toString() : null,
                    null, GraphCompletenessStatus.INSUFFICIENT_CONTEXT.name(),
                    0, 0, 0, 0, 0, 0, 0, 0, 0,
                    BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP),
                    Map.of(), Map.of(), null, List.of()
            );
        }

        // Latest snapshot per project when org-wide, or single latest when projectId given
        Map<UUID, SecurityGraphSnapshotEntity> activeSnapshots = new LinkedHashMap<>();
        for (SecurityGraphSnapshotEntity s : snapshots) {
            activeSnapshots.putIfAbsent(s.getProjectId(), s);
        }

        int totalNodes = 0, totalEdges = 0, totalPaths = 0, highPriorityPaths = 0;
        int exposureCount = 0, vulnCompCount = 0, privCount = 0, ambiguousCount = 0;
        double covSum = 0.0;
        Map<String, Integer> nodeDist = new LinkedHashMap<>();
        Map<String, Integer> edgeDist = new LinkedHashMap<>();
        GraphDtos.PotentialSecurityPathDto topPath = null;

        for (SecurityGraphSnapshotEntity s : activeSnapshots.values()) {
            covSum += s.getEvidenceCoveragePercent().doubleValue();
            ambiguousCount += s.getAmbiguousEdgeCount();
            List<SecurityGraphNodeEntity> nodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(s.getId());
            List<SecurityGraphEdgeEntity> edges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(s.getId());
            totalNodes += nodes.size();
            totalEdges += edges.size();

            for (var n : nodes) {
                nodeDist.merge(n.getNodeType().name(), 1, Integer::sum);
                if (n.getNodeType() == GraphNodeType.INGRESS || n.getNodeType() == GraphNodeType.POTENTIAL_EXPOSURE) {
                    exposureCount++;
                } else if (n.getNodeType() == GraphNodeType.SOFTWARE_COMPONENT && !"NONE".equalsIgnoreCase(n.getRiskLevel())) {
                    vulnCompCount++;
                } else if (n.getNodeType() == GraphNodeType.PRIVILEGE_CONTEXT || n.getNodeType() == GraphNodeType.HOST_RESOURCE) {
                    privCount++;
                }
            }
            for (var e : edges) {
                edgeDist.merge(e.getRelationshipType().name(), 1, Integer::sum);
            }

            List<PathRiskAssessmentEntity> pathAssessments = pathRiskRepository.findAllBySnapshotIdOrderByPriorityScoreDesc(s.getId());
            totalPaths += pathAssessments.size();
            for (var pa : pathAssessments) {
                if (pa.getPriorityScore().compareTo(new BigDecimal("60.00")) >= 0) {
                    highPriorityPaths++;
                }
            }
            if (!pathAssessments.isEmpty()) {
                var dto = graphService.getPathDetail(organizationId, s.getId(), pathAssessments.get(0).getPathId());
                if (topPath == null || dto.priorityScore().compareTo(topPath.priorityScore()) > 0) {
                    topPath = dto;
                }
            }
        }

        SecurityGraphSnapshotEntity primary = snapshots.get(0);
        BigDecimal avgCov = BigDecimal.valueOf(covSum / activeSnapshots.size()).setScale(2, RoundingMode.HALF_UP);

        List<GraphDtos.SecurityGraphSnapshotSummaryDto> recent = snapshots.stream().limit(10).map(s -> {
            GraphGenerationRunEntity run = runRepository.findById(s.getRunId()).orElse(null);
            return new GraphDtos.SecurityGraphSnapshotSummaryDto(
                    s.getId().toString(), s.getRunId().toString(), s.getProjectId().toString(), s.getScanId().toString(),
                    s.getRiskRunId() != null ? s.getRiskRunId().toString() : null,
                    s.getSourceRevision(), run != null ? run.getTriggerType() : "INITIAL_SCAN",
                    run != null ? run.getStatus() : "COMPLETED", s.getCompletenessStatus().name(),
                    s.getEvidenceCoveragePercent(), s.getNodeCount(), s.getEdgeCount(), s.getPotentialPathCount(),
                    s.getAmbiguousEdgeCount(), s.isTruncatedTraversal(), List.of(), s.getFailureReason(),
                    s.getAlgorithmVersion(), s.getPathAlgorithmVersion(),
                    run != null ? run.getDurationMs() : null, s.getGeneratedAt().toString()
            );
        }).toList();

        return new GraphDtos.GraphAnalyticsDto(
                projectId != null ? projectId.toString() : null,
                primary.getId().toString(),
                primary.getCompletenessStatus().name(),
                snapshots.size(), totalNodes, totalEdges, totalPaths, highPriorityPaths,
                exposureCount, vulnCompCount, privCount, ambiguousCount, avgCov,
                nodeDist, edgeDist, topPath, recent
        );
    }
}
