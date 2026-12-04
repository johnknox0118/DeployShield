package com.deployshield.risk;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class RiskDtos {

    private RiskDtos() {
    }

    public record ParsedProfileConfig(
            String profileKey,
            String versionLabel,
            String algorithmVersion,
            Map<RiskFactorKey, BigDecimal> weights,
            Map<RiskClassification, Integer> thresholds,
            Map<String, Set<RiskFactorKey>> categoryApplicability,
            BigDecimal minEvidenceCoverage
    ) {
    }

    public record FactorEvaluation(
            RiskFactorKey factorKey,
            String factorLabel,
            RiskEvidenceState state,
            BigDecimal normalizedValue,
            BigDecimal weight,
            BigDecimal weightedContribution,
            String evidenceSource,
            String evidenceReference,
            Instant evidenceTimestamp,
            String reason
    ) {
    }

    public record ContextualRiskOutcome(
            String findingId,
            String originalSeverity,
            String findingCategory,
            String algorithmVersion,
            String profileVersionLabel,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            RiskClassification riskClassification,
            String uncertaintyBandSpan,
            BigDecimal evidenceCoveragePercent,
            boolean insufficientContext,
            boolean kevListed,
            BigDecimal epssProbability,
            BigDecimal assetCriticalityScore,
            List<FactorEvaluation> factorEvaluations,
            List<String> missingFactors,
            List<String> staleFactors,
            List<String> conflictingFactors,
            List<String> inapplicableFactors,
            String explanation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record FactorBreakdownDto(
            String factorKey,
            String factorLabel,
            String state,
            BigDecimal normalizedValue,
            BigDecimal weight,
            BigDecimal weightedContribution,
            String evidenceSource,
            String evidenceReference,
            String evidenceTimestamp,
            String reason
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CorrelationLinkDto(
            String correlationMethod,
            String confidence,
            String serviceName,
            String sbomComponentId,
            String rationale
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record FindingRiskAssessmentDto(
            String id,
            String runId,
            String findingId,
            String findingTitle,
            String cve,
            String ruleId,
            String originalSeverity,
            String findingCategory,
            String algorithmVersion,
            String profileVersionLabel,
            String intelSnapshotAt,
            String evidenceTimestamp,
            String assessedAt,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            String riskClassification,
            String uncertaintyBandSpan,
            BigDecimal evidenceCoveragePercent,
            boolean insufficientContext,
            boolean kevListed,
            BigDecimal epssProbability,
            BigDecimal assetCriticalityScore,
            List<String> missingFactors,
            List<String> staleFactors,
            List<String> conflictingFactors,
            List<String> inapplicableFactors,
            List<FactorBreakdownDto> factors,
            List<CorrelationLinkDto> correlations,
            String explanation
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PrioritizedFindingRiskDto(
            String findingId,
            String projectId,
            String scanId,
            String title,
            String cve,
            String ruleId,
            String findingCategory,
            String originalSeverity,
            String findingStatus,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            String riskClassification,
            String uncertaintyBandSpan,
            BigDecimal evidenceCoveragePercent,
            boolean insufficientContext,
            boolean kevListed,
            BigDecimal epssProbability,
            BigDecimal assetCriticalityScore,
            List<String> missingFactors,
            String explanation,
            String assessedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ProjectRiskSummaryDto(
            String runId,
            String projectId,
            String scanId,
            String profileKey,
            String profileVersionLabel,
            String algorithmVersion,
            BigDecimal projectRiskIndex,
            BigDecimal highestFindingScore,
            int criticalCount,
            int highCount,
            int mediumCount,
            int lowCount,
            int minimalCount,
            int insufficientContextCount,
            int acceptedExcludedCount,
            int falsePositiveExcludedCount,
            int duplicateGroupCount,
            BigDecimal averageEvidenceCoverage,
            int kevListedCount,
            String assessedAt,
            List<PrioritizedFindingRiskDto> topPrioritizedFindings
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LegacyCompatibleRiskItemDto(
            String findingId,
            String title,
            int baseRisk,
            int contextualRisk,
            int exposure,
            int privilege,
            int sensitivity,
            int environment,
            int fixAvailability,
            int policyImportance,
            String explanation,
            BigDecimal contextualRiskScore,
            BigDecimal lowerBoundScore,
            BigDecimal upperBoundScore,
            String riskClassification,
            BigDecimal evidenceCoveragePercent,
            boolean insufficientContext,
            String originalSeverity,
            String algorithmVersion,
            String profileVersionLabel,
            List<FactorBreakdownDto> factors
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RiskEvaluationRunDto(
            String id,
            String projectId,
            String scanId,
            String profileKey,
            String profileVersionLabel,
            String algorithmVersion,
            String triggerType,
            String status,
            String triggeredByEmail,
            String intelSnapshotAt,
            int findingsEvaluated,
            int insufficientContextCount,
            Long durationMs,
            String errorMessage,
            String createdAt,
            BigDecimal projectRiskIndex,
            BigDecimal highestFindingScore
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AssetContextDto(
            String projectId,
            String environmentTier,
            String businessCriticality,
            String dataSensitivity,
            String serviceImportance,
            boolean configured,
            String configuredByEmail,
            String configuredAt,
            String justification
    ) {
    }

    public record UpdateAssetContextRequest(
            String environmentTier,
            String businessCriticality,
            String dataSensitivity,
            String serviceImportance,
            String justification
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record AssetContextHistoryDto(
            String id,
            String changedByEmail,
            String previousJson,
            String currentJson,
            String justification,
            String changedAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RiskProfileVersionDto(
            String id,
            int versionNumber,
            String versionLabel,
            String algorithmVersion,
            Map<String, BigDecimal> weights,
            Map<String, Integer> thresholds,
            BigDecimal minEvidenceCoverage,
            boolean active,
            boolean immutableBaseline,
            String createdByEmail,
            String changeNote,
            String createdAt
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RiskProfileDto(
            String id,
            String profileKey,
            String name,
            String description,
            boolean systemBaseline,
            String activeVersionId,
            String activeVersionLabel,
            List<RiskProfileVersionDto> versions
    ) {
    }

    public record CreateRiskProfileRequest(
            String profileKey,
            String name,
            String description,
            Map<String, BigDecimal> weights,
            Map<String, Integer> thresholds,
            BigDecimal minEvidenceCoverage,
            String changeNote
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record RiskAnalyticsDto(
            long assessedFindingsCount,
            long criticalContextualCount,
            long highContextualCount,
            long mediumContextualCount,
            long lowContextualCount,
            long minimalContextualCount,
            long insufficientContextCount,
            long promotedAboveScannerSeverityCount,
            long demotedBelowScannerSeverityCount,
            double averageEvidenceCoverage,
            List<ProjectRiskSummaryDto> projectSummaries
    ) {
    }
}
