package com.deployshield.integration.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public final class IntegrationDtos {

    private IntegrationDtos() {}

    public record CreateIntegrationRequest(
            UUID projectId,
            String integrationName,
            String providerType,
            String repositoryUrl,
            String canonicalRepoIdentity,
            List<String> allowedGitRefs,
            List<String> allowedEnvironments
    ) {}

    public record UpdateIntegrationRequest(
            String integrationName,
            String repositoryUrl,
            String canonicalRepoIdentity,
            List<String> allowedGitRefs,
            List<String> allowedEnvironments
    ) {}

    public record CreateCredentialRequest(
            String label,
            List<String> scopes,
            Integer expiresInDays
    ) {}

    public record WebhookSecretRequest(
            String secret
    ) {}

    public record TriggerPipelineRequest(
            String repository,
            String gitRef,
            String commitSha,
            String providerRunId,
            Integer providerRunAttempt,
            String environment,
            String idempotencyKey,
            List<String> scanners
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record IntegrationCredentialDto(
            String id,
            String integrationId,
            String publicCredentialId,
            String label,
            List<String> allowedScopes,
            String status,
            String expiresAt,
            String lastUsedAt,
            String revokedAt,
            String createdByEmail,
            String createdAt
    ) {}

    public record GeneratedCredentialResponseDto(
            IntegrationCredentialDto credential,
            String plaintextToken,
            String securityWarning
    ) {}

    public record WebhookConfigSummaryDto(
            String integrationId,
            String providerType,
            int secretVersion,
            String status,
            String activatedAt,
            String rotatedAt,
            String webhookPath
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record WebhookDeliveryDto(
            String id,
            String integrationId,
            String providerDeliveryId,
            String eventType,
            String payloadSha256,
            String repositoryIdentity,
            String gitRef,
            String commitSha,
            String processingStatus,
            String sanitizedReason,
            String pipelineExecutionId,
            String receivedAt
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CiIntegrationDto(
            String id,
            String organizationId,
            String projectId,
            String projectName,
            String integrationName,
            String providerType,
            String canonicalRepoIdentity,
            String repositoryUrl,
            List<String> allowedGitRefs,
            List<String> allowedEnvironments,
            String status,
            String connectivityStatus,
            String connectivityNote,
            String createdByEmail,
            String lastInteractionAt,
            String createdAt,
            String updatedAt,
            WebhookConfigSummaryDto webhookConfig,
            List<IntegrationCredentialDto> credentials
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PipelineExecutionEventDto(
            String id,
            long eventSequence,
            String eventType,
            String previousStatus,
            String newStatus,
            String details,
            String occurredAt
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PipelineGateResponseDto(
            String executionId,
            String integrationId,
            String projectId,
            String repository,
            String gitRef,
            String commitSha,
            String sourceId,
            String sourceChecksum,
            String sourceVerificationStatus,
            String environment,
            String executionStatus,
            String scanId,
            String candidateId,
            String decisionId,
            String decision,
            boolean eligible,
            boolean continuationAllowed,
            String authorizationScope,
            String validityState,
            String evaluatedAt,
            String validUntil,
            int blockingViolationCount,
            int reviewRequirementCount,
            int unknownEvidenceCount,
            String denialReason,
            String correlationId,
            List<String> recommendedActions
    ) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record PipelineExecutionDetailDto(
            String id,
            String organizationId,
            String projectId,
            String projectName,
            String integrationId,
            String integrationName,
            String providerType,
            String triggerType,
            String providerRunId,
            int providerRunAttempt,
            String repositoryIdentity,
            String gitRef,
            String commitSha,
            String sourceId,
            String sourceChecksum,
            String sourceVerificationStatus,
            String environment,
            String status,
            String gateDecision,
            boolean continuationAllowed,
            String authorizationScope,
            String scanId,
            String candidateId,
            String decisionId,
            String sanitizedFailureReason,
            String correlationId,
            String triggeredBy,
            String createdAt,
            String startedAt,
            String completedAt,
            long durationMs,
            PipelineGateResponseDto gateStatus,
            List<PipelineExecutionEventDto> events
    ) {}

    public record CicdAnalyticsDto(
            int totalIntegrations,
            int activeIntegrations,
            int verifiedIntegrations,
            int totalExecutions,
            int runningExecutions,
            int authorizedContinuations,
            int blockedExecutions,
            int reviewRequiredExecutions,
            int failedExecutions,
            int cancelledExecutions,
            double averageDurationMs,
            Map<String, Long> outcomesByDecision,
            Map<String, Long> executionsByEnvironment,
            Map<String, Long> executionsByProvider
    ) {}
}
