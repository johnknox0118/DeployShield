package com.deployshield.graph;

import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Deterministic comparison between two compatible Phase 6 security graph snapshots of the same project.
 */
@Service
public class GraphComparisonService {

    private final SecurityGraphSnapshotRepository snapshotRepository;
    private final GraphGenerationRunRepository runRepository;
    private final SecurityGraphNodeRepository nodeRepository;
    private final SecurityGraphEdgeRepository edgeRepository;
    private final PotentialSecurityPathRepository pathRepository;
    private final PathRiskAssessmentRepository pathRiskRepository;

    public GraphComparisonService(
            SecurityGraphSnapshotRepository snapshotRepository,
            GraphGenerationRunRepository runRepository,
            SecurityGraphNodeRepository nodeRepository,
            SecurityGraphEdgeRepository edgeRepository,
            PotentialSecurityPathRepository pathRepository,
            PathRiskAssessmentRepository pathRiskRepository
    ) {
        this.snapshotRepository = snapshotRepository;
        this.runRepository = runRepository;
        this.nodeRepository = nodeRepository;
        this.edgeRepository = edgeRepository;
        this.pathRepository = pathRepository;
        this.pathRiskRepository = pathRiskRepository;
    }

    @Transactional(readOnly = true)
    public GraphDtos.GraphComparisonDto compare(
            UUID organizationId,
            UUID projectId,
            UUID baselineGraphId,
            UUID targetGraphId
    ) {
        if (baselineGraphId.equals(targetGraphId)) {
            throw new BadRequestException("SAME_GRAPH_SNAPSHOT", "Select two distinct graph snapshots to compare.");
        }
        SecurityGraphSnapshotEntity baseSnap = snapshotRepository.findByIdAndOrganizationId(baselineGraphId, organizationId)
                .filter(s -> s.getProjectId().equals(projectId))
                .orElseThrow(() -> new ResourceNotFoundException("Baseline security graph snapshot not found in project."));
        SecurityGraphSnapshotEntity tgtSnap = snapshotRepository.findByIdAndOrganizationId(targetGraphId, organizationId)
                .filter(s -> s.getProjectId().equals(projectId))
                .orElseThrow(() -> new ResourceNotFoundException("Target security graph snapshot not found in project."));

        boolean warning = baseSnap.getCompletenessStatus() != tgtSnap.getCompletenessStatus()
                || !Objects.equals(baseSnap.getAlgorithmVersion(), tgtSnap.getAlgorithmVersion())
                || !Objects.equals(baseSnap.getPathAlgorithmVersion(), tgtSnap.getPathAlgorithmVersion())
                || baseSnap.getCompletenessStatus() != GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE
                || tgtSnap.getCompletenessStatus() != GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE;

        String warningMsg = warning
                ? "Snapshot completeness or analysis versions differ (baseline="
                  + baseSnap.getCompletenessStatus() + ", target=" + tgtSnap.getCompletenessStatus()
                  + "); verify missing manifest/context warnings before interpreting removed paths as remediated."
                : null;

        List<SecurityGraphNodeEntity> baseNodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(baseSnap.getId());
        List<SecurityGraphNodeEntity> tgtNodes = nodeRepository.findAllBySnapshotIdOrderByNodeTypeAscDisplayLabelAsc(tgtSnap.getId());

        Map<String, SecurityGraphNodeEntity> baseNodeMap = new LinkedHashMap<>();
        for (var n : baseNodes) baseNodeMap.put(n.getStableKey(), n);
        Map<String, SecurityGraphNodeEntity> tgtNodeMap = new LinkedHashMap<>();
        for (var n : tgtNodes) tgtNodeMap.put(n.getStableKey(), n);

        int addedNodes = 0, removedNodes = 0, changedNodes = 0;
        List<GraphDtos.GraphDiffNodeChangeDto> nodeChanges = new ArrayList<>();
        for (var entry : tgtNodeMap.entrySet()) {
            var base = baseNodeMap.get(entry.getKey());
            var tgt = entry.getValue();
            if (base == null) {
                addedNodes++;
                nodeChanges.add(new GraphDtos.GraphDiffNodeChangeDto(
                        tgt.getStableKey(), tgt.getNodeType().name(), tgt.getDisplayLabel(),
                        "ADDED", null, tgt.getRiskLevel(), null, tgt.getContextualRiskScore()));
            } else if (!Objects.equals(base.getRiskLevel(), tgt.getRiskLevel())
                    || !Objects.equals(base.getContextualRiskScore(), tgt.getContextualRiskScore())) {
                changedNodes++;
                nodeChanges.add(new GraphDtos.GraphDiffNodeChangeDto(
                        tgt.getStableKey(), tgt.getNodeType().name(), tgt.getDisplayLabel(),
                        "CHANGED", base.getRiskLevel(), tgt.getRiskLevel(),
                        base.getContextualRiskScore(), tgt.getContextualRiskScore()));
            }
        }
        for (var entry : baseNodeMap.entrySet()) {
            if (!tgtNodeMap.containsKey(entry.getKey())) {
                removedNodes++;
                var base = entry.getValue();
                nodeChanges.add(new GraphDtos.GraphDiffNodeChangeDto(
                        base.getStableKey(), base.getNodeType().name(), base.getDisplayLabel(),
                        "REMOVED", base.getRiskLevel(), null, base.getContextualRiskScore(), null));
            }
        }

        List<SecurityGraphEdgeEntity> baseEdges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(baseSnap.getId());
        List<SecurityGraphEdgeEntity> tgtEdges = edgeRepository.findAllBySnapshotIdOrderByRelationshipTypeAscCanonicalKeyAsc(tgtSnap.getId());
        Map<String, SecurityGraphEdgeEntity> baseEdgeMap = new LinkedHashMap<>();
        for (var e : baseEdges) baseEdgeMap.put(e.getCanonicalKey(), e);
        Map<String, SecurityGraphEdgeEntity> tgtEdgeMap = new LinkedHashMap<>();
        for (var e : tgtEdges) tgtEdgeMap.put(e.getCanonicalKey(), e);

        int addedEdges = 0, removedEdges = 0, changedEdges = 0;
        List<GraphDtos.GraphDiffEdgeChangeDto> edgeChanges = new ArrayList<>();
        for (var entry : tgtEdgeMap.entrySet()) {
            var base = baseEdgeMap.get(entry.getKey());
            var tgt = entry.getValue();
            if (base == null) {
                addedEdges++;
                edgeChanges.add(new GraphDtos.GraphDiffEdgeChangeDto(
                        tgt.getCanonicalKey(), tgt.getRelationshipType().name(), "ADDED",
                        null, tgt.getEvidenceCertainty(), tgt.getExplanation()));
            } else if (!Objects.equals(base.getEvidenceCertainty(), tgt.getEvidenceCertainty())) {
                changedEdges++;
                edgeChanges.add(new GraphDtos.GraphDiffEdgeChangeDto(
                        tgt.getCanonicalKey(), tgt.getRelationshipType().name(), "CHANGED",
                        base.getEvidenceCertainty(), tgt.getEvidenceCertainty(), tgt.getExplanation()));
            }
        }
        for (var entry : baseEdgeMap.entrySet()) {
            if (!tgtEdgeMap.containsKey(entry.getKey())) {
                removedEdges++;
                var base = entry.getValue();
                edgeChanges.add(new GraphDtos.GraphDiffEdgeChangeDto(
                        base.getCanonicalKey(), base.getRelationshipType().name(), "REMOVED",
                        base.getEvidenceCertainty(), null, base.getExplanation()));
            }
        }

        List<PotentialSecurityPathEntity> basePaths = pathRepository.findAllBySnapshotId(baseSnap.getId());
        List<PotentialSecurityPathEntity> tgtPaths = pathRepository.findAllBySnapshotId(tgtSnap.getId());
        Map<UUID, BigDecimal> baseScores = mapPathScores(baseSnap.getId());
        Map<UUID, BigDecimal> tgtScores = mapPathScores(tgtSnap.getId());

        Map<String, PotentialSecurityPathEntity> basePathMap = new LinkedHashMap<>();
        for (var p : basePaths) basePathMap.put(p.getCanonicalPathKey(), p);
        Map<String, PotentialSecurityPathEntity> tgtPathMap = new LinkedHashMap<>();
        for (var p : tgtPaths) tgtPathMap.put(p.getCanonicalPathKey(), p);

        int newPaths = 0, removedPaths = 0;
        List<GraphDtos.GraphDiffPathChangeDto> pathChanges = new ArrayList<>();
        for (var entry : tgtPathMap.entrySet()) {
            var base = basePathMap.get(entry.getKey());
            var tgt = entry.getValue();
            BigDecimal tgtPr = tgtScores.get(tgt.getId());
            if (base == null) {
                newPaths++;
                pathChanges.add(new GraphDtos.GraphDiffPathChangeDto(
                        tgt.getCanonicalPathKey(), tgt.getTitle(), "ADDED", null, tgtPr));
            } else {
                BigDecimal basePr = baseScores.get(base.getId());
                if (!Objects.equals(basePr, tgtPr)) {
                    pathChanges.add(new GraphDtos.GraphDiffPathChangeDto(
                            tgt.getCanonicalPathKey(), tgt.getTitle(), "RISK_CHANGED", basePr, tgtPr));
                }
            }
        }
        for (var entry : basePathMap.entrySet()) {
            if (!tgtPathMap.containsKey(entry.getKey())) {
                removedPaths++;
                var base = entry.getValue();
                pathChanges.add(new GraphDtos.GraphDiffPathChangeDto(
                        base.getCanonicalPathKey(), base.getTitle(), "NO_LONGER_IDENTIFIED",
                        baseScores.get(base.getId()), null));
            }
        }

        return new GraphDtos.GraphComparisonDto(
                toSummaryDto(baseSnap),
                toSummaryDto(tgtSnap),
                warning,
                warningMsg,
                addedNodes, removedNodes, changedNodes,
                addedEdges, removedEdges, changedEdges,
                newPaths, removedPaths,
                "A path labeled NO_LONGER_IDENTIFIED reflects static graph differences between snapshots and does not constitute verified runtime remediation without confirming manifest/scan completeness.",
                nodeChanges.stream().limit(100).toList(),
                edgeChanges.stream().limit(100).toList(),
                pathChanges.stream().limit(50).toList()
        );
    }

    private Map<UUID, BigDecimal> mapPathScores(UUID snapshotId) {
        Map<UUID, BigDecimal> m = new HashMap<>();
        for (PathRiskAssessmentEntity a : pathRiskRepository.findAllBySnapshotIdOrderByPriorityScoreDesc(snapshotId)) {
            m.put(a.getPathId(), a.getPriorityScore());
        }
        return m;
    }

    private GraphDtos.SecurityGraphSnapshotSummaryDto toSummaryDto(SecurityGraphSnapshotEntity s) {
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
    }
}
