package com.deployshield.graph;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

public final class GraphDtos {

    private GraphDtos() {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SecurityGraphNodeDto(
            String id,
            String stableKey,
            String nodeType,
            String legacyType,
            String label,
            String sourceReference,
            String evidenceState,
            String riskLevel,
            String findingId,
            String assessmentId,
            String originalSeverity,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            BigDecimal evidenceCoveragePercent,
            String profileVersionLabel,
            String dcrsAlgorithmVersion,
            String assessedAt,
            Map<String, Object> metadata
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SecurityGraphEdgeDto(
            String id,
            String source,
            String target,
            String relationshipType,
            boolean traversable,
            String evidenceReference,
            String evidenceCertainty,
            String evidenceTimestamp,
            String derivationMethod,
            String algorithmVersion,
            String explanation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphEvidenceDto(
            String id,
            String nodeId,
            String edgeId,
            String sourceFile,
            Integer lineStart,
            String evidenceKind,
            String certainty,
            String summary,
            String recordedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PathStepDto(
            int stepOrder,
            String nodeId,
            String nodeLabel,
            String nodeType,
            String edgeId,
            String relationshipType,
            String edgeCertainty,
            String stepSummary
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PotentialSecurityPathDto(
            String id,
            String snapshotId,
            String projectId,
            String scanId,
            String title,
            String startNodeId,
            String targetNodeId,
            int hopCount,
            BigDecimal priorityScore,
            String priorityTier,
            BigDecimal maxUniqueFindingDcrs,
            int uniqueFindingCount,
            int kevFindingCount,
            boolean hasExposureEvidence,
            boolean hasPrivilegeEvidence,
            String assetCriticalityTier,
            BigDecimal relationshipCoveragePercent,
            String overallCertainty,
            List<String> missingContext,
            String limitationsNote,
            String explanation,
            String priorityRationale,
            String pathAlgorithmVersion,
            List<PathStepDto> steps
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SecurityGraphSnapshotSummaryDto(
            String id,
            String runId,
            String projectId,
            String scanId,
            String riskRunId,
            String sourceRevision,
            String triggerType,
            String status,
            String completenessStatus,
            BigDecimal evidenceCoveragePercent,
            int nodeCount,
            int edgeCount,
            int potentialPathCount,
            int ambiguousEdgeCount,
            boolean truncatedTraversal,
            List<String> missingContextSummary,
            String failureReason,
            String algorithmVersion,
            String pathAlgorithmVersion,
            Long durationMs,
            String generatedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SecurityGraphResponseDto(
            SecurityGraphSnapshotSummaryDto snapshot,
            List<SecurityGraphNodeDto> nodes,
            List<SecurityGraphEdgeDto> edges,
            List<PotentialSecurityPathDto> paths,
            boolean nodesTruncated,
            int totalNodesInSnapshot,
            int totalEdgesInSnapshot
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record NodeDetailResponseDto(
            SecurityGraphNodeDto node,
            List<SecurityGraphEdgeDto> incomingEdges,
            List<SecurityGraphEdgeDto> outgoingEdges,
            List<GraphEvidenceDto> evidence
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record EdgeDetailResponseDto(
            SecurityGraphEdgeDto edge,
            SecurityGraphNodeDto sourceNode,
            SecurityGraphNodeDto targetNode,
            List<GraphEvidenceDto> evidence
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphDiffNodeChangeDto(
            String stableKey,
            String nodeType,
            String label,
            String changeType,
            String previousRiskLevel,
            String currentRiskLevel,
            BigDecimal previousDcrs,
            BigDecimal currentDcrs
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphDiffEdgeChangeDto(
            String canonicalKey,
            String relationshipType,
            String changeType,
            String previousCertainty,
            String currentCertainty,
            String explanation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphDiffPathChangeDto(
            String canonicalPathKey,
            String title,
            String changeType,
            BigDecimal previousPriority,
            BigDecimal currentPriority
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphComparisonDto(
            SecurityGraphSnapshotSummaryDto baselineSnapshot,
            SecurityGraphSnapshotSummaryDto targetSnapshot,
            boolean comparisonWarning,
            String comparisonWarningMessage,
            int addedNodesCount,
            int removedNodesCount,
            int changedNodesCount,
            int addedEdgesCount,
            int removedEdgesCount,
            int changedEdgesCount,
            int newPathsCount,
            int removedPathsCount,
            String interpretationNote,
            List<GraphDiffNodeChangeDto> nodeChanges,
            List<GraphDiffEdgeChangeDto> edgeChanges,
            List<GraphDiffPathChangeDto> pathChanges
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphAnalyticsDto(
            String projectId,
            String latestSnapshotId,
            String completenessStatus,
            int totalSnapshots,
            int totalNodes,
            int totalEdges,
            int potentialPathCount,
            int highPriorityPathCount,
            int exposureNodeCount,
            int vulnerableComponentCount,
            int privilegedContextCount,
            int ambiguousRelationshipCount,
            BigDecimal averageEvidenceCoverage,
            Map<String, Integer> nodeTypeDistribution,
            Map<String, Integer> relationshipTypeDistribution,
            PotentialSecurityPathDto highestPriorityPath,
            List<SecurityGraphSnapshotSummaryDto> recentSnapshots
    ) {
    }
}
