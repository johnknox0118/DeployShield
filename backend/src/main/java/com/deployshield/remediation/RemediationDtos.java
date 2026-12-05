package com.deployshield.remediation;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;

public final class RemediationDtos {

    private RemediationDtos() {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RecommendationEvidenceDto(
            String id,
            String evidenceKind,
            String sourceFile,
            Integer lineStart,
            String certainty,
            String summary,
            String createdAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ActionDependencyDto(
            String sourceRecommendationId,
            String targetRecommendationId,
            String targetTitle,
            String relationType,
            String reason
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RecommendationSummaryDto(
            String id,
            String projectId,
            String scanId,
            String sourceRevision,
            String riskRunId,
            String graphSnapshotId,
            String findingId,
            String ruleCode,
            String findingCategory,
            String actionType,
            String applicabilityStatus,
            String title,
            String description,
            String correctiveAction,
            String cveId,
            String componentName,
            String ecosystem,
            String installedVersion,
            String fixedVersion,
            String fixSource,
            boolean fixAvailable,
            Integer dependencyDepth,
            String dependencyType,
            String dependencyPath,
            boolean kevListed,
            BigDecimal baselineDcrsScore,
            BigDecimal evidenceCoveragePercent,
            boolean simulationSupported,
            boolean manualReviewRequired,
            String effort,
            BigDecimal priorityScore,
            int priorityRank,
            String priorityRationale,
            String algorithmVersion,
            String affectedFile,
            Integer affectedLine,
            boolean diffAvailable,
            String status,
            String limitations,
            String verificationInstructions,
            String createdAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RecommendationDetailDto(
            RecommendationSummaryDto recommendation,
            String originalConfigSnippet,
            String proposedConfigSnippet,
            String diffPreview,
            List<String> prerequisites,
            String compatibilityNotes,
            String operationalImpact,
            String sideEffects,
            List<String> references,
            List<RecommendationEvidenceDto> evidence,
            List<ActionDependencyDto> dependencies
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SimulationRequest(
            String name,
            UUID baselineScanId,
            List<UUID> recommendationIds
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SimulationFindingDeltaDto(
            String findingId,
            BigDecimal baselineScore,
            BigDecimal projectedScore,
            BigDecimal baselineLower,
            BigDecimal baselineUpper,
            BigDecimal projectedLower,
            BigDecimal projectedUpper,
            String baselineClassification,
            String projectedClassification,
            List<String> changedFactors,
            List<String> unchangedFactors,
            List<String> unknownFactors,
            String explanation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SimulationActionItemDto(
            String recommendationId,
            int executionOrder,
            String actionType,
            boolean applied,
            String transformationSummary
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record GraphRelationshipChangeDto(
            String sourceLabel,
            String targetLabel,
            String relationshipType,
            String changeKind,
            String detail
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SimulationResultDto(
            String id,
            String projectId,
            String baselineScanId,
            String baselineRiskRunId,
            String baselineGraphSnapshotId,
            String name,
            String simulationAlgorithmVersion,
            String dcrsAlgorithmVersion,
            boolean staleBaseline,
            String status,
            BigDecimal baselineRiskIndex,
            BigDecimal projectedRiskIndex,
            BigDecimal deltaRisk,
            BigDecimal relativeReductionPercent,
            BigDecimal baselineLowerBound,
            BigDecimal baselineUpperBound,
            BigDecimal projectedLowerBound,
            BigDecimal projectedUpperBound,
            BigDecimal lowerReduction,
            BigDecimal upperReduction,
            BigDecimal baselineEvidenceCoverage,
            BigDecimal projectedEvidenceCoverage,
            int baselinePathCount,
            int projectedPathCount,
            BigDecimal baselineMaxPathPriority,
            BigDecimal projectedMaxPathPriority,
            boolean graphScopeCompatible,
            List<GraphRelationshipChangeDto> changedRelationships,
            List<String> conflictsDetected,
            List<String> assumptions,
            List<String> limitations,
            String explanation,
            String createdByEmail,
            String createdAt,
            List<SimulationActionItemDto> actions,
            List<SimulationFindingDeltaDto> findingDeltas
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record OptimizationRequest(
            Integer maxActions,
            Integer maxEffortPoints,
            Boolean quickWinsOnly
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record OptimizationStepDto(
            int stepOrder,
            String recommendationId,
            String title,
            String actionType,
            String effort,
            BigDecimal cumulativeProjectedRiskIndex,
            BigDecimal marginalDeltaRisk
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record OptimizationResponseDto(
            String projectId,
            String baselineScanId,
            String algorithmName,
            int maxCandidatesConsidered,
            int maxSimulationsAllowed,
            int simulationsExecuted,
            long durationMs,
            boolean truncated,
            boolean conflictFiltered,
            BigDecimal baselineRiskIndex,
            BigDecimal projectedRiskIndex,
            BigDecimal totalDeltaRisk,
            BigDecimal relativeReductionPercent,
            int totalEffortPoints,
            List<String> skippedConflictsOrManual,
            List<OptimizationStepDto> selectedSteps,
            SimulationResultDto combinedSimulation,
            String limitationsNote
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CreatePlanRequest(
            String title,
            String notes,
            UUID sourceSimulationId,
            LocalDate targetDate,
            List<UUID> recommendationIds
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AddPlanItemRequest(
            UUID recommendationId,
            UUID assignedToUserId,
            LocalDate targetDate,
            String notes
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record UpdatePlanItemRequest(
            RemediationPlanStatus status,
            Integer displayOrder,
            UUID assignedToUserId,
            LocalDate targetDate,
            String notes
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record VerifyPlanRequest(
            UUID verificationScanId
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PlanItemDto(
            String id,
            String planId,
            String recommendationId,
            String title,
            String actionType,
            String effort,
            int displayOrder,
            String status,
            String assignedToUserId,
            String assignedToEmail,
            String notes,
            String targetDate,
            boolean manualReviewRequired,
            String affectedFile,
            String createdAt,
            String updatedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record VerificationItemOutcomeDto(
            String recommendationId,
            String title,
            String findingId,
            String actionType,
            String outcome,
            String reason
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record VerificationRunDto(
            String id,
            String planId,
            String baselineScanId,
            String verificationScanId,
            String overallOutcome,
            boolean scopeCompatible,
            List<String> missingFiles,
            int verifiedResolvedCount,
            int stillPresentCount,
            int partiallyAddressedCount,
            int inconclusiveCount,
            int manualRequiredCount,
            BigDecimal baselineRiskIndex,
            BigDecimal verifiedRiskIndex,
            BigDecimal verifiedDeltaRisk,
            BigDecimal projectedDeltaRisk,
            List<VerificationItemOutcomeDto> itemOutcomes,
            String summary,
            String triggeredByEmail,
            String verifiedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RemediationPlanDto(
            String id,
            String projectId,
            String baselineScanId,
            String sourceSimulationId,
            String title,
            String notes,
            String status,
            String targetDate,
            String createdByEmail,
            String createdAt,
            String updatedAt,
            List<PlanItemDto> items,
            List<VerificationRunDto> verifications
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record StatusHistoryDto(
            String id,
            String planId,
            String planItemId,
            String recommendationId,
            String fromStatus,
            String toStatus,
            String changedByEmail,
            String note,
            String changedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RemediationAnalyticsDto(
            String projectId,
            int totalActionableRecommendations,
            int knownFixCount,
            int manualReviewCount,
            int openPlanCount,
            int plannedActionsCount,
            int verifiedCorrectiveActionsCount,
            int failedVerificationCount,
            int deferredActionsCount,
            BigDecimal latestProjectedRiskReduction,
            BigDecimal latestVerifiedRiskReduction,
            BigDecimal remainingContextualRisk,
            List<StatusHistoryDto> recentHistory
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LegacyCompatibleRemediationDto(
            String id,
            String findingId,
            String title,
            String severity,
            String recommendation,
            int scoreDelta,
            String effort,
            String policy,
            String verification,
            String state
    ) {
    }
}
