package com.deployshield.remediation;

import com.deployshield.graph.GraphEdgeType;
import com.deployshield.graph.PathPriorityService;
import com.deployshield.graph.PotentialPathAnalysisService;
import com.deployshield.graph.SecurityGraphEdgeEntity;
import com.deployshield.graph.SecurityGraphNodeEntity;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Isolated read-only Phase 6 graph impact simulator.
 * Clones snapshot nodes/edges in memory, evaluates path reduction without modifying
 * the real PostgreSQL security graph snapshot, and marks scope compatibility honestly.
 */
@Service
public class SimulatedGraphImpactService {

    public record SimulatedGraphOutcome(
            int baselinePathCount,
            int projectedPathCount,
            BigDecimal baselineMaxPriority,
            BigDecimal projectedMaxPriority,
            boolean scopeCompatible,
            List<RemediationDtos.GraphRelationshipChangeDto> changedRelationships
    ) {
    }

    private final PotentialPathAnalysisService pathAnalysisService;
    private final ObjectMapper objectMapper;

    public SimulatedGraphImpactService(
            PotentialPathAnalysisService pathAnalysisService,
            ObjectMapper objectMapper
    ) {
        this.pathAnalysisService = pathAnalysisService;
        this.objectMapper = objectMapper;
    }

    public SimulatedGraphOutcome simulateGraphImpact(
            SimulationContextBuilder.ImmutableBaselineContext ctx,
            List<RemediationRecommendationEntity> appliedActions,
            Map<UUID, BigDecimal> projectedScoreByFinding
    ) {
        if (ctx.graphSnapshot() == null || ctx.graphNodes().isEmpty()) {
            return new SimulatedGraphOutcome(0, 0, null, null, false, List.of());
        }

        boolean scopeCompatible = !ctx.graphSnapshot().isTruncatedTraversal()
                && !ctx.graphSnapshot().getCompletenessStatus().name().equals("FAILED");

        String critTier = ctx.assetContext() != null ? ctx.assetContext().getBusinessCriticality() : null;

        // Baseline paths via identical bounded traversal
        var baselineAnalysis = pathAnalysisService.analyze(
                ctx.graphSnapshot().getId(), ctx.organizationId(), ctx.projectId(),
                ctx.baselineScan().getId(), ctx.graphNodes(), ctx.graphEdges(), critTier);

        int baseCount = baselineAnalysis.paths().size();
        BigDecimal baseMax = baselineAnalysis.assessments().stream()
                .map(a -> a.getPriorityScore())
                .max(BigDecimal::compareTo)
                .orElse(null);

        Map<UUID, SecurityGraphNodeEntity> nodeById = new LinkedHashMap<>();
        List<SecurityGraphNodeEntity> clonedNodes = new ArrayList<>(ctx.graphNodes().size());
        for (SecurityGraphNodeEntity n : ctx.graphNodes()) {
            BigDecimal simScore = n.getFindingId() != null && projectedScoreByFinding.containsKey(n.getFindingId())
                    ? projectedScoreByFinding.get(n.getFindingId())
                    : n.getContextualRiskScore();
            SecurityGraphNodeEntity copy = new SecurityGraphNodeEntity(
                    n.getSnapshotId(), n.getOrganizationId(), n.getProjectId(), n.getStableKey(),
                    n.getNodeType(), n.getDisplayLabel(), n.getSourceReference(),
                    n.getEvidenceState(), n.getRiskLevel(), n.getFindingId(), n.getAssessmentId(),
                    n.getOriginalSeverity(), simScore, n.getLowerBoundScore(), n.getUpperBoundScore(),
                    n.getEvidenceCoveragePercent(), n.getProfileVersionLabel(), n.getDcrsAlgorithmVersion(),
                    n.getAssessedAt(), n.getMetadataJson()
            );
            copy.setId(n.getId());
            clonedNodes.add(copy);
            nodeById.put(copy.getId(), copy);
        }

        Set<UUID> resolvedFindings = new LinkedHashSet<>();
        boolean removePriv = false;
        boolean removeExposure = false;
        boolean removeMount = false;

        for (var act : appliedActions) {
            if (!act.isSimulationSupported()) continue;
            if ((act.getActionType() == RemediationActionType.UPGRADE_COMPONENT && act.isFixAvailable())
                    || act.getActionType() == RemediationActionType.REMOVE_UNUSED_DEPENDENCY
                    || act.getActionType() == RemediationActionType.ROTATE_CREDENTIAL
                    || act.getActionType() == RemediationActionType.REMOVE_HARDCODED_SECRET) {
                resolvedFindings.add(act.getFindingId());
            } else if (act.getActionType() == RemediationActionType.DISABLE_PRIVILEGED_MODE
                    || act.getActionType() == RemediationActionType.CONFIGURE_NON_ROOT_USER) {
                removePriv = true;
                resolvedFindings.add(act.getFindingId());
            } else if (act.getActionType() == RemediationActionType.REMOVE_UNNECESSARY_EXPOSURE) {
                removeExposure = true;
                resolvedFindings.add(act.getFindingId());
            } else if (act.getActionType() == RemediationActionType.RESTRICT_HOST_MOUNT) {
                removeMount = true;
                resolvedFindings.add(act.getFindingId());
            } else if (act.getActionType() == RemediationActionType.RESTRICT_CAPABILITIES
                    || act.getActionType() == RemediationActionType.ENABLE_SECURITY_CONTROL) {
                resolvedFindings.add(act.getFindingId());
            }
        }

        List<SecurityGraphEdgeEntity> simulatedEdges = new ArrayList<>();
        List<RemediationDtos.GraphRelationshipChangeDto> changes = new ArrayList<>();

        for (SecurityGraphEdgeEntity e : ctx.graphEdges()) {
            SecurityGraphNodeEntity src = nodeById.get(e.getSourceNodeId());
            SecurityGraphNodeEntity tgt = nodeById.get(e.getTargetNodeId());
            boolean mitigated = false;
            String reason = null;

            if (tgt != null && tgt.getFindingId() != null && resolvedFindings.contains(tgt.getFindingId())) {
                mitigated = true;
                reason = "Target finding hypothetically resolved by selected action";
            } else if (removePriv && e.getRelationshipType() == GraphEdgeType.HAS_PRIVILEGE_CONTEXT) {
                mitigated = true;
                reason = "Privileged / root execution context hypothetically removed";
            } else if (removeExposure && (e.getRelationshipType() == GraphEdgeType.EXPOSES_SERVICE || e.getRelationshipType() == GraphEdgeType.POTENTIALLY_REACHABLE)) {
                mitigated = true;
                reason = "External service/port exposure hypothetically restricted";
            } else if (removeMount && e.getRelationshipType() == GraphEdgeType.MOUNTS_RESOURCE) {
                mitigated = true;
                reason = "Sensitive host mount hypothetically removed";
            }

            if (mitigated) {
                changes.add(new RemediationDtos.GraphRelationshipChangeDto(
                        src != null ? src.getDisplayLabel() : e.getSourceNodeId().toString(),
                        tgt != null ? tgt.getDisplayLabel() : e.getTargetNodeId().toString(),
                        e.getRelationshipType().name(),
                        "HYPOTHETICALLY_MITIGATED",
                        reason
                ));
                // Replicate edge as non-traversable in simulation copy
                SecurityGraphEdgeEntity nonTrav = new SecurityGraphEdgeEntity(
                        e.getSnapshotId(), e.getOrganizationId(), e.getProjectId(),
                        e.getSourceNodeId(), e.getTargetNodeId(), e.getRelationshipType(),
                        false, e.getEvidenceReference(), "POTENTIAL", e.getEvidenceTimestamp(),
                        "SIMULATED_MITIGATION", "sim-sg-v1.0", reason, e.getCanonicalKey()
                );
                nonTrav.setId(e.getId());
                simulatedEdges.add(nonTrav);
            } else {
                simulatedEdges.add(e);
            }
        }

        var projAnalysis = pathAnalysisService.analyze(
                ctx.graphSnapshot().getId(), ctx.organizationId(), ctx.projectId(),
                ctx.baselineScan().getId(), clonedNodes, simulatedEdges, critTier);
        if (projAnalysis.truncated()) {
            scopeCompatible = false;
        }

        int projCount = projAnalysis.paths().size();
        BigDecimal projMax = projAnalysis.assessments().stream()
                .map(a -> a.getPriorityScore())
                .max(BigDecimal::compareTo)
                .orElse(BigDecimal.ZERO.setScale(2, java.math.RoundingMode.HALF_UP));

        return new SimulatedGraphOutcome(baseCount, projCount, baseMax, projMax, scopeCompatible, changes);
    }
}
