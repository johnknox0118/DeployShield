package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.common.ServiceBusyException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.PipelineExecutionStatus;
import com.deployshield.integration.provider.PipelineTriggerType;
import com.deployshield.integration.security.IntegrationProperties;
import com.deployshield.integration.security.MachinePrincipal;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.scanner.ScanService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Coordinates CI pipeline triggering (machine API and verified webhooks),
 * idempotency deduplication, bounded queueing, cancellation, timeline lookup,
 * and CI/CD analytics.
 */
@Service
public class PipelineOrchestrationService {

    private final CiIntegrationRepository integrationRepository;
    private final CiIntegrationService integrationService;
    private final CiPipelineExecutionRepository executionRepository;
    private final CiPipelineExecutionEventRepository eventRepository;
    private final PipelineGateEnforcementService gateEnforcementService;
    private final PipelineJobDispatcher dispatcher;
    private final ProjectRepository projectRepository;
    private final ScanService scanService;
    private final IntegrationProperties properties;
    private final AuditService auditService;
    private final TransactionTemplate txTemplate;
    private final Clock clock;

    public PipelineOrchestrationService(
            CiIntegrationRepository integrationRepository,
            CiIntegrationService integrationService,
            CiPipelineExecutionRepository executionRepository,
            CiPipelineExecutionEventRepository eventRepository,
            PipelineGateEnforcementService gateEnforcementService,
            PipelineJobDispatcher dispatcher,
            ProjectRepository projectRepository,
            ScanService scanService,
            IntegrationProperties properties,
            AuditService auditService,
            PlatformTransactionManager txManager,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.integrationService = integrationService;
        this.executionRepository = executionRepository;
        this.eventRepository = eventRepository;
        this.gateEnforcementService = gateEnforcementService;
        this.dispatcher = dispatcher;
        this.projectRepository = projectRepository;
        this.scanService = scanService;
        this.properties = properties;
        this.auditService = auditService;
        this.txTemplate = new TransactionTemplate(txManager);
        this.clock = clock;
    }

    /**
     * Triggers or deduplicates a CI pipeline execution from an authenticated machine caller.
     */
    public IntegrationDtos.PipelineExecutionDetailDto triggerFromMachine(
            MachinePrincipal principal,
            IntegrationDtos.TriggerPipelineRequest req,
            String clientIp
    ) {
        if (req == null) {
            throw new BadRequestException("VALIDATION_ERROR", "Pipeline trigger request body is required.");
        }
        String commitSha = normalizeAndValidateCommitSha(req.commitSha());
        String gitRef = normalizeGitRef(req.gitRef());
        String environment = CiIntegrationService.normalizeEnvironment(req.environment());
        String idempotencyKey = sanitizeOptional(req.idempotencyKey(), 120);
        String providerRunId = sanitizeOptional(req.providerRunId(), 120);
        int runAttempt = req.providerRunAttempt() != null && req.providerRunAttempt() > 0
                ? req.providerRunAttempt() : 1;

        record TriggerResult(UUID executionId, boolean newlyCreated) {}
        TriggerResult res = txTemplate.execute(status -> {
            CiIntegrationEntity integration = integrationRepository
                    .findByIdAndOrganizationId(principal.integrationId(), principal.organizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
            if (integration.getStatus() != IntegrationStatus.ACTIVE) {
                throw new ConflictException("INTEGRATION_DISABLED",
                        "CI integration is " + integration.getStatus().name() + ".");
            }

            if (req.repository() != null && !req.repository().isBlank()) {
                String claimedRepo = req.repository().trim().toLowerCase(Locale.ROOT);
                if (!claimedRepo.equals(integration.getCanonicalRepoIdentity())) {
                    throw new BadRequestException("REPOSITORY_IDENTITY_MISMATCH",
                            "Claimed repository '" + claimedRepo + "' does not match configured canonical identity '"
                                    + integration.getCanonicalRepoIdentity() + "'.");
                }
            }
            if (!integrationService.isGitRefAllowed(integration, gitRef)) {
                throw new BadRequestException("GIT_REF_NOT_ALLOWED",
                        "Git ref '" + gitRef + "' is not allowed for this CI integration.");
            }
            if (!integrationService.isEnvironmentAllowed(integration, environment)) {
                throw new BadRequestException("ENVIRONMENT_NOT_ALLOWED",
                        "Environment '" + environment + "' is not allowed for this CI integration.");
            }

            if (idempotencyKey != null) {
                Optional<CiPipelineExecutionEntity> byKey = executionRepository
                        .findByIntegrationIdAndIdempotencyKey(integration.getId(), idempotencyKey);
                if (byKey.isPresent()) {
                    CiPipelineExecutionEntity existing = byKey.get();
                    if (!existing.getCommitSha().equalsIgnoreCase(commitSha)
                            || !existing.getEnvironment().equalsIgnoreCase(environment)) {
                        throw new ConflictException("IDEMPOTENCY_KEY_CONFLICT",
                                "Idempotency key already bound to a different commit or environment.");
                    }
                    return new TriggerResult(existing.getId(), false);
                }
            }
            if (providerRunId != null) {
                Optional<CiPipelineExecutionEntity> byRun = executionRepository
                        .findByIntegrationIdAndProviderRunIdAndProviderRunAttempt(
                                integration.getId(), providerRunId, runAttempt);
                if (byRun.isPresent()) {
                    return new TriggerResult(byRun.get().getId(), false);
                }
            }

            long activeCount = executionRepository.findAllByOrganizationIdOrderByCreatedAtDesc(principal.organizationId())
                    .stream()
                    .filter(e -> !e.getStatus().isTerminal())
                    .count();
            if (activeCount >= properties.maxQueueSize()) {
                throw new ServiceBusyException("CI_PIPELINE_QUEUE_FULL",
                        "CI pipeline execution queue is full. Retry shortly.");
            }

            Instant now = clock.instant();
            String corrId = MDC.get(AuditService.CORRELATION_ID_MDC_KEY);
            CiPipelineExecutionEntity entity = new CiPipelineExecutionEntity(
                    principal.organizationId(),
                    principal.projectId(),
                    integration.getId(),
                    principal.credentialId(),
                    PipelineTriggerType.MACHINE_API,
                    integration.getProviderType(),
                    providerRunId,
                    runAttempt,
                    idempotencyKey,
                    integration.getCanonicalRepoIdentity(),
                    gitRef,
                    commitSha,
                    environment,
                    corrId != null ? corrId : UUID.randomUUID().toString(),
                    "credential:" + principal.publicCredentialId(),
                    now
            );
            entity = executionRepository.saveAndFlush(entity);
            eventRepository.save(new CiPipelineExecutionEventEntity(
                    entity.getId(),
                    principal.organizationId(),
                    1L,
                    "EXECUTION_RECEIVED",
                    null,
                    PipelineExecutionStatus.RECEIVED.name(),
                    "Triggered via machine API credential " + principal.publicCredentialId() + " for commit " + commitSha,
                    now
            ));
            return new TriggerResult(entity.getId(), true);
        });

        if (res == null) {
            throw new IllegalStateException("Failed to enqueue pipeline execution.");
        }
        if (res.newlyCreated()) {
            auditService.record(
                    principal.organizationId(), null, "credential:" + principal.publicCredentialId(),
                    res.executionId(), "CI_PIPELINE_TRIGGERED", "/api/v1/ci/pipelines/trigger",
                    commitSha, AuditResult.SUCCESS, clientIp,
                    Map.of("gitRef", gitRef, "environment", environment)
            );
            dispatcher.enqueue(res.executionId());
        }
        return getExecutionDetail(principal.organizationId(), res.executionId(), clientIp, false);
    }

    /**
     * Triggers an execution from a verified GitHub webhook push delivery.
     */
    public UUID triggerFromWebhook(
            CiIntegrationEntity integration,
            String deliveryId,
            String gitRef,
            String commitSha,
            String environment,
            String triggeredBy
    ) {
        UUID executionId = txTemplate.execute(status -> {
            Optional<CiPipelineExecutionEntity> dup = executionRepository
                    .findByIntegrationIdAndIdempotencyKey(integration.getId(), "webhook:" + deliveryId);
            if (dup.isPresent()) {
                return dup.get().getId();
            }
            Instant now = clock.instant();
            CiPipelineExecutionEntity entity = new CiPipelineExecutionEntity(
                    integration.getOrganizationId(),
                    integration.getProjectId(),
                    integration.getId(),
                    null,
                    PipelineTriggerType.WEBHOOK_PUSH,
                    integration.getProviderType(),
                    deliveryId,
                    1,
                    "webhook:" + deliveryId,
                    integration.getCanonicalRepoIdentity(),
                    gitRef,
                    commitSha,
                    environment,
                    UUID.randomUUID().toString(),
                    triggeredBy,
                    now
            );
            entity = executionRepository.saveAndFlush(entity);
            eventRepository.save(new CiPipelineExecutionEventEntity(
                    entity.getId(),
                    integration.getOrganizationId(),
                    1L,
                    "EXECUTION_RECEIVED",
                    null,
                    PipelineExecutionStatus.RECEIVED.name(),
                    "Triggered via verified webhook delivery " + deliveryId + " for commit " + commitSha,
                    now
            ));
            return entity.getId();
        });
        dispatcher.enqueue(executionId);
        return executionId;
    }

    @Transactional
    public IntegrationDtos.PipelineExecutionDetailDto cancelExecution(
            UUID organizationId,
            UUID executionId,
            String actorLabel,
            String clientIp
    ) {
        CiPipelineExecutionEntity exec = executionRepository.findByIdAndOrganizationId(executionId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Pipeline execution not found."));
        Instant now = clock.instant();
        if (!exec.getStatus().isTerminal()) {
            exec.setCancelRequested(true);
            if (exec.getStatus() == PipelineExecutionStatus.RECEIVED) {
                exec.setStatus(PipelineExecutionStatus.CANCELLED);
                exec.setContinuationAllowed(false);
                exec.setCompletedAt(now);
                exec.setSanitizedFailureReason("Cancelled by " + actorLabel + " before worker start.");
            }
            exec.setUpdatedAt(now);
            executionRepository.saveAndFlush(exec);

            if (exec.getScanId() != null) {
                var stakeholder = gateEnforcementService.resolveOrgStakeholder(organizationId, exec.getProjectId());
                scanService.cancelScan(new com.deployshield.auth.DeployShieldPrincipal(stakeholder), exec.getScanId(), clientIp);
            }
            long seq = eventRepository.findMaxSequence(executionId) + 1;
            eventRepository.save(new CiPipelineExecutionEventEntity(
                    executionId, organizationId, seq, "CANCELLATION_REQUESTED",
                    exec.getStatus().name(), PipelineExecutionStatus.CANCELLED.name(),
                    "Cancellation requested by " + actorLabel, now
            ));
            auditService.record(
                    organizationId, null, actorLabel, executionId,
                    "CI_PIPELINE_CANCELLED", "/api/v1/pipeline-executions/" + executionId + "/cancel",
                    exec.getRepositoryIdentity(), AuditResult.SUCCESS, clientIp, Map.of()
            );
        }
        return getExecutionDetail(organizationId, executionId, clientIp, false);
    }

    @Transactional(readOnly = true)
    public List<IntegrationDtos.PipelineExecutionDetailDto> listExecutions(UUID organizationId, UUID projectId) {
        List<CiPipelineExecutionEntity> rows = projectId != null
                ? executionRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                : executionRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        Map<UUID, CiIntegrationEntity> integrations = integrationRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId)
                .stream().collect(java.util.stream.Collectors.toMap(CiIntegrationEntity::getId, i -> i));
        Map<UUID, Project> projects = projectRepository.findAllByOrganizationIdOrderByUpdatedAtDesc(organizationId)
                .stream().collect(java.util.stream.Collectors.toMap(Project::getId, p -> p));
        return rows.stream()
                .map(e -> toDetailDto(e, integrations.get(e.getIntegrationId()), projects.get(e.getProjectId()), null, List.of()))
                .toList();
    }

    @Transactional
    public IntegrationDtos.PipelineExecutionDetailDto getExecutionDetail(
            UUID organizationId, UUID executionId, String clientIp, boolean revalidateGate
    ) {
        CiPipelineExecutionEntity exec = executionRepository.findByIdAndOrganizationId(executionId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Pipeline execution not found."));
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(exec.getIntegrationId(), organizationId)
                .orElse(null);
        Project project = projectRepository.findByIdAndOrganizationId(exec.getProjectId(), organizationId)
                .orElse(null);

        IntegrationDtos.PipelineGateResponseDto gateDto = null;
        if (revalidateGate || exec.getStatus().isTerminal()) {
            gateDto = gateEnforcementService.revalidateAndGetGateStatus(
                    organizationId, executionId, null, null, null, null,
                    "viewer", clientIp, revalidateGate);
            // Re-read potentially synced decision state
            exec = executionRepository.findByIdAndOrganizationId(executionId, organizationId).orElse(exec);
        }
        List<IntegrationDtos.PipelineExecutionEventDto> events = eventRepository
                .findAllByPipelineExecutionIdOrderByEventSequenceAsc(executionId)
                .stream()
                .map(ev -> new IntegrationDtos.PipelineExecutionEventDto(
                        ev.getId().toString(), ev.getEventSequence(), ev.getEventType(),
                        ev.getPreviousStatus(), ev.getNewStatus(), ev.getDetails(), ev.getOccurredAt().toString()))
                .toList();
        return toDetailDto(exec, integration, project, gateDto, events);
    }

    @Transactional(readOnly = true)
    public IntegrationDtos.CicdAnalyticsDto getAnalytics(UUID organizationId) {
        List<CiIntegrationEntity> integrations = integrationRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        List<CiPipelineExecutionEntity> executions = executionRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);

        int activeInt = (int) integrations.stream().filter(i -> i.getStatus() == IntegrationStatus.ACTIVE).count();
        int verifiedInt = (int) integrations.stream()
                .filter(i -> i.getConnectivityStatus() == com.deployshield.integration.provider.ConnectivityStatus.VERIFIED).count();

        int running = 0, passed = 0, blocked = 0, reviewReq = 0, failed = 0, cancelled = 0;
        long durationSum = 0L, durationCount = 0L;
        Map<String, Long> byDecision = new LinkedHashMap<>();
        Map<String, Long> byEnv = new LinkedHashMap<>();
        Map<String, Long> byProvider = new LinkedHashMap<>();

        for (CiPipelineExecutionEntity e : executions) {
            if (!e.getStatus().isTerminal()) running++;
            else if (e.getStatus() == PipelineExecutionStatus.CANCELLED) cancelled++;
            else if (e.getStatus() == PipelineExecutionStatus.FAILED || e.getStatus() == PipelineExecutionStatus.TIMED_OUT) failed++;
            else if (e.isContinuationAllowed()) passed++;
            else if (e.getGateDecision() == com.deployshield.policy.GateDecisionType.REVIEW_REQUIRED) reviewReq++;
            else blocked++;

            if (e.getStartedAt() != null && e.getCompletedAt() != null) {
                durationSum += Math.max(0L, Duration.between(e.getStartedAt(), e.getCompletedAt()).toMillis());
                durationCount++;
            }
            String decKey = e.getGateDecision() != null ? e.getGateDecision().name() : e.getStatus().name();
            byDecision.merge(decKey, 1L, Long::sum);
            byEnv.merge(e.getEnvironment(), 1L, Long::sum);
            byProvider.merge(e.getProviderType().name(), 1L, Long::sum);
        }

        double avgMs = durationCount == 0 ? 0.0 : (double) durationSum / durationCount;
        return new IntegrationDtos.CicdAnalyticsDto(
                integrations.size(), activeInt, verifiedInt, executions.size(), running,
                passed, blocked, reviewReq, failed, cancelled, avgMs, byDecision, byEnv, byProvider
        );
    }

    private IntegrationDtos.PipelineExecutionDetailDto toDetailDto(
            CiPipelineExecutionEntity e,
            CiIntegrationEntity integration,
            Project project,
            IntegrationDtos.PipelineGateResponseDto gateStatus,
            List<IntegrationDtos.PipelineExecutionEventDto> events
    ) {
        long durationMs = (e.getStartedAt() != null && e.getCompletedAt() != null)
                ? Math.max(0L, Duration.between(e.getStartedAt(), e.getCompletedAt()).toMillis()) : 0L;
        return new IntegrationDtos.PipelineExecutionDetailDto(
                e.getId().toString(),
                e.getOrganizationId().toString(),
                e.getProjectId().toString(),
                project != null ? project.getName() : "-",
                e.getIntegrationId().toString(),
                integration != null ? integration.getIntegrationName() : "-",
                e.getProviderType().name(),
                e.getTriggerType().name(),
                e.getProviderRunId(),
                e.getProviderRunAttempt(),
                e.getRepositoryIdentity(),
                e.getGitRef(),
                e.getCommitSha(),
                e.getSourceId() != null ? e.getSourceId().toString() : null,
                e.getSourceChecksum(),
                e.getSourceVerificationStatus().name(),
                e.getEnvironment(),
                e.getStatus().name(),
                e.getGateDecision() != null ? e.getGateDecision().name() : null,
                e.isContinuationAllowed(),
                e.getAuthorizationScope().name(),
                e.getScanId() != null ? e.getScanId().toString() : null,
                e.getCandidateId() != null ? e.getCandidateId().toString() : null,
                e.getDecisionId() != null ? e.getDecisionId().toString() : null,
                e.getSanitizedFailureReason(),
                e.getCorrelationId(),
                e.getTriggeredBy(),
                e.getCreatedAt().toString(),
                e.getStartedAt() != null ? e.getStartedAt().toString() : null,
                e.getCompletedAt() != null ? e.getCompletedAt().toString() : null,
                durationMs,
                gateStatus,
                events
        );
    }

    private static String normalizeAndValidateCommitSha(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BadRequestException("INVALID_COMMIT_SHA", "commitSha (40-hex SHA-1) is required.");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (!norm.matches("^[0-9a-f]{40}$")) {
            throw new BadRequestException("INVALID_COMMIT_SHA", "commitSha must be an exact 40-hex Git SHA.");
        }
        return norm;
    }

    private static String normalizeGitRef(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BadRequestException("INVALID_GIT_REF", "gitRef is required.");
        }
        String trimmed = raw.trim();
        if (trimmed.contains("..") || trimmed.chars().anyMatch(Character::isWhitespace)) {
            throw new BadRequestException("INVALID_GIT_REF", "Invalid Git ref format.");
        }
        return trimmed;
    }

    private static String sanitizeOptional(String raw, int maxLen) {
        if (raw == null || raw.isBlank()) return null;
        String clean = SecretRedactor.redactText(raw.trim());
        return clean.length() <= maxLen ? clean : clean.substring(0, maxLen);
    }
}
