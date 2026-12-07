package com.deployshield.policy;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public final class PolicyDtos {

    private PolicyDtos() {}

    public record RuleSpec(
            String ruleCode,
            String ruleType,
            String name,
            PolicyRuleCategory category,
            PolicyOperator operator,
            Object thresholdValue,
            List<String> requiredEvidence,
            String evaluationScope,
            String severity,
            PolicyEnforcementMode enforcementMode,
            MissingEvidenceBehavior missingEvidenceBehavior,
            Boolean exceptionEligible,
            String explanationTemplate,
            List<String> standardsRefs
    ) {}

    public record CreatePolicyRequest(
            String policyKey,
            String name,
            String description,
            PolicyScope scope,
            UUID projectId,
            String environmentScope,
            PolicyEnforcementMode enforcementMode,
            Boolean mandatory,
            String changeDescription,
            List<RuleSpec> rules
    ) {}

    public record CreatePolicyVersionRequest(
            String changeDescription,
            String effectiveFrom,
            List<RuleSpec> rules
    ) {}

    public record PolicyRuleDto(
            String id,
            String ruleCode,
            String ruleType,
            String name,
            String category,
            String operator,
            String thresholdValue,
            List<String> requiredEvidence,
            String evaluationScope,
            String severity,
            String enforcementMode,
            String missingEvidenceBehavior,
            boolean exceptionEligible,
            String explanationTemplate,
            List<String> standardsRefs
    ) {}

    public record PolicyVersionDto(
            String id,
            String policyId,
            int versionNumber,
            String versionLabel,
            String status,
            String changeDescription,
            String immutableChecksum,
            String effectiveFrom,
            String createdByEmail,
            String activatedByEmail,
            String activatedAt,
            String createdAt,
            List<PolicyRuleDto> rules
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SecurityPolicyDto(
            String id,
            String organizationId,
            String projectId,
            String policyKey,
            String name,
            String description,
            String scope,
            String environmentScope,
            String enforcementMode,
            String status,
            boolean mandatory,
            String activeVersionId,
            Integer activeVersionNumber,
            String ownerEmail,
            String createdAt,
            String updatedAt,
            List<PolicyVersionDto> versions
    ) {}

    public record PolicyRuleRegistryEntryDto(
            String ruleType,
            String defaultRuleCode,
            String title,
            String category,
            String valueType,
            List<String> allowedOperators,
            List<String> requiredEvidence,
            String defaultSeverity,
            String defaultMissingEvidenceBehavior,
            boolean defaultExceptionEligible,
            String evaluationScope,
            String complianceNote,
            List<String> standardsRefs
    ) {}

    public record PolicyTemplateDto(
            String templateKey,
            String name,
            String description,
            String scope,
            String environmentScope,
            String enforcementMode,
            boolean mandatory,
            String disclaimer,
            List<RuleSpec> rules
    ) {}

    public record EffectivePolicyConflictDto(
            String ruleType,
            String resolution,
            String message
    ) {}

    public record EffectivePolicySetDto(
            String projectId,
            String environment,
            int activePolicyCount,
            int totalEffectiveRules,
            List<SecurityPolicyDto> resolvedPolicies,
            List<PolicyRuleDto> effectiveRules,
            List<EffectivePolicyConflictDto> conflictsDetected,
            List<String> precedenceNotes
    ) {}

    public record CreateCandidateRequest(
            UUID scanId,
            String environment,
            String gitCommitSha,
            String imageDigest
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DeploymentCandidateDto(
            String id,
            String projectId,
            String sourceId,
            String scanId,
            String sourceLabel,
            String sourceChecksum,
            String gitCommitSha,
            String imageDigest,
            String artifactType,
            String environment,
            String riskRunId,
            String graphSnapshotId,
            String createdByEmail,
            String createdAt
    ) {}

    public record EvaluateCandidateRequest(
            String environment,
            UUID scanId,
            String gitCommitSha,
            String imageDigest,
            Integer maxScanAgeHours,
            Integer maxIntelAgeHours
    ) {}

    public record ViolationEvidenceDto(
            String evidenceKind,
            String findingId,
            String sourceFile,
            Integer lineStart,
            String certainty,
            String summary
    ) {}

    public record EvaluatedRuleDto(
            String id,
            String policyId,
            String policyVersionId,
            String ruleCode,
            String ruleType,
            String ruleName,
            String category,
            String enforcementMode,
            String outcome,
            String operator,
            String observedValue,
            String requiredValue,
            String missingEvidence,
            boolean exceptionEligible,
            boolean exceptionApplied,
            String appliedExceptionId,
            String explanation,
            List<String> standardsRefs,
            List<ViolationEvidenceDto> evidence
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PolicyEvaluationSummaryDto(
            String id,
            String projectId,
            String candidateId,
            String scanId,
            String environment,
            String engineVersion,
            String evidenceStatus,
            int totalRules,
            int satisfiedCount,
            int violatedCount,
            int unknownCount,
            int notApplicableCount,
            int errorCount,
            int advisoryCount,
            boolean truncatedEvaluation,
            long evaluationMs,
            String evaluatedByEmail,
            String evaluatedAt,
            List<String> policyVersionIds,
            Map<String, Object> evidenceSummary,
            List<EvaluatedRuleDto> rules
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record DeploymentGateDecisionDto(
            String decisionId,
            String gateEvaluationId,
            String evaluationRunId,
            String candidateId,
            String projectId,
            String sourceId,
            String sourceLabel,
            String sourceChecksum,
            String artifactType,
            String imageDigest,
            String environment,
            String scanId,
            String decision,
            boolean eligible,
            String validityStatus,
            String invalidationReason,
            String engineVersion,
            String evidenceStatus,
            int blockingViolationCount,
            int reviewRequirementCount,
            int advisoryCount,
            int unknownEvidenceCount,
            List<String> policyVersionReferences,
            List<String> appliedExceptionIds,
            List<String> recommendedActions,
            String explanation,
            String evaluatedAt,
            String validUntil,
            List<EvaluatedRuleDto> evaluatedRules
    ) {}

    public record PolicySimulationRequest(
            UUID scanId,
            String environment,
            UUID policyId,
            UUID draftVersionId,
            UUID baselineVersionId,
            List<RuleSpec> adHocRules
    ) {}

    public record PolicySimulationResultDto(
            String id,
            String projectId,
            String scanId,
            String environment,
            String simulatedDecision,
            String baselineDecision,
            boolean authoritative,
            int violatedCount,
            int unknownCount,
            int satisfiedCount,
            String limitations,
            List<Map<String, Object>> ruleComparisons,
            String simulatedByEmail,
            String simulatedAt
    ) {}

    public record CreateExceptionRequest(
            UUID projectId,
            UUID policyId,
            String ruleCode,
            UUID candidateId,
            UUID findingId,
            String scopeLabel,
            String justification,
            String compensatingControls,
            String supportingEvidence,
            Integer durationDays
    ) {}

    public record ExceptionDecisionRequest(
            String comment
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PolicyExceptionDto(
            String id,
            String projectId,
            String policyId,
            String ruleCode,
            String candidateId,
            String findingId,
            String scopeLabel,
            String justification,
            String compensatingControls,
            String supportingEvidence,
            String status,
            String requestedByEmail,
            String approvedByEmail,
            String decisionComment,
            String expiresAt,
            String createdAt,
            String updatedAt,
            boolean currentlyExpired
    ) {}

    public record CreateApprovalRequest(
            UUID projectId,
            UUID candidateId,
            UUID evaluationRunId,
            String reason,
            Integer durationHours
    ) {}

    public record ApprovalDecisionRequest(
            String decision,
            String comment
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PolicyApprovalDto(
            String id,
            String projectId,
            String candidateId,
            String evaluationRunId,
            String reason,
            String status,
            String requestedByEmail,
            String reviewerEmail,
            String reviewerComment,
            String decidedAt,
            String expiresAt,
            String createdAt
    ) {}

    public record PolicyAnalyticsDto(
            String scope,
            int activePolicies,
            int activePolicyVersions,
            int totalEvaluations,
            int passCount,
            int blockCount,
            int reviewRequiredCount,
            int incompleteEvidenceCount,
            int activeExceptions,
            int expiredExceptions,
            int pendingApprovals,
            int staleDecisions,
            Map<String, Long> violationsByCategory,
            List<Map<String, Object>> topViolatedRules,
            Map<String, Map<String, Long>> decisionsByEnvironment
    ) {}
}
