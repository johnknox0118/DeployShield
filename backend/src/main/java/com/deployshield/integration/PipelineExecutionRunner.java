package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.Environment;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.finding.Severity;
import com.deployshield.integration.provider.ConnectivityStatus;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.PipelineExecutionStatus;
import com.deployshield.integration.provider.SourceVerificationStatus;
import com.deployshield.integration.security.IntegrationProperties;
import com.deployshield.notification.NotificationService;
import com.deployshield.policy.GateDecisionType;
import com.deployshield.project.GitSourceIngestionService;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.deployshield.scanner.ScanService;
import com.deployshield.scanner.StartScanRequest;
import com.deployshield.scanner.StartScanResponseDto;
import com.deployshield.user.User;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Executes a single CI pipeline run asynchronously through strict fail-closed stages:
 * 1. Validate active integration & allowed branch/environment
 * 2. Clone trusted repository URL + verify exact commit SHA & branch reachability
 * 3. Trigger real Phase 3-7 ScanWorker pipeline & await terminal state cleanly
 * 4. Run authoritative Phase 8 DeploymentGateService evaluation & bind decision
 * 5. Emit durable timeline events, connectivity status updates, audit logs & notifications
 */
@Component
public class PipelineExecutionRunner {

    private static final Logger log = LoggerFactory.getLogger(PipelineExecutionRunner.class);
    private static final List<String> FULL_CI_SCANNERS =
            List.of("Vulnerabilities", "Misconfigurations", "Secrets", "SBOM");

    private final CiIntegrationRepository integrationRepository;
    private final CiIntegrationService integrationService;
    private final CiPipelineExecutionRepository executionRepository;
    private final CiPipelineExecutionEventRepository eventRepository;
    private final GitSourceIngestionService gitSourceIngestionService;
    private final ScanService scanService;
    private final ScanRepository scanRepository;
    private final PipelineGateEnforcementService gateEnforcementService;
    private final IntegrationProperties integrationProperties;
    private final NotificationService notificationService;
    private final AuditService auditService;
    private final TransactionTemplate txTemplate;
    private final Clock clock;

    public PipelineExecutionRunner(
            CiIntegrationRepository integrationRepository,
            CiIntegrationService integrationService,
            CiPipelineExecutionRepository executionRepository,
            CiPipelineExecutionEventRepository eventRepository,
            GitSourceIngestionService gitSourceIngestionService,
            ScanService scanService,
            ScanRepository scanRepository,
            PipelineGateEnforcementService gateEnforcementService,
            IntegrationProperties integrationProperties,
            NotificationService notificationService,
            AuditService auditService,
            PlatformTransactionManager txManager,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.integrationService = integrationService;
        this.executionRepository = executionRepository;
        this.eventRepository = eventRepository;
        this.gitSourceIngestionService = gitSourceIngestionService;
        this.scanService = scanService;
        this.scanRepository = scanRepository;
        this.gateEnforcementService = gateEnforcementService;
        this.integrationProperties = integrationProperties;
        this.notificationService = notificationService;
        this.auditService = auditService;
        this.txTemplate = new TransactionTemplate(txManager);
        this.clock = clock;
    }

    public void runExecution(UUID executionId) {
        Instant executionStart = clock.instant();
        Instant deadline = executionStart.plusSeconds(integrationProperties.executionTimeoutSeconds());

        CiPipelineExecutionEntity claimed = claimExecution(executionId, executionStart);
        if (claimed == null) {
            return;
        }

        UUID orgId = claimed.getOrganizationId();
        UUID projectId = claimed.getProjectId();

        try {
            // Stage 1: Validate integration, ref & environment still authorized
            CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(claimed.getIntegrationId(), orgId)
                    .orElseThrow(() -> new IllegalStateException("CI integration no longer exists."));
            if (integration.getStatus() != IntegrationStatus.ACTIVE) {
                failExecution(executionId, PipelineExecutionStatus.FAILED,
                        "CI integration is disabled or revoked; aborting execution.", null);
                return;
            }
            if (!integrationService.isGitRefAllowed(integration, claimed.getGitRef())) {
                failExecution(executionId, PipelineExecutionStatus.FAILED,
                        "Git ref '" + claimed.getGitRef() + "' is not permitted by integration policy.", null);
                return;
            }
            if (!integrationService.isEnvironmentAllowed(integration, claimed.getEnvironment())) {
                failExecution(executionId, PipelineExecutionStatus.FAILED,
                        "Environment '" + claimed.getEnvironment() + "' is not permitted by integration policy.", null);
                return;
            }

            if (isCancellationRequested(executionId)) {
                markCancelled(executionId, null);
                return;
            }

            // Stage 2: Authoritative Git commit verification & worktree inventory
            transition(executionId, PipelineExecutionStatus.SOURCE_INGESTION,
                    "SOURCE_VERIFICATION_STARTED",
                    "Cloning configured repository and verifying commit " + claimed.getCommitSha() + ".");

            User actor = gateEnforcementService.resolveOrgStakeholder(orgId, projectId);
            GitSourceIngestionService.VerifiedGitSourceResult verified = gitSourceIngestionService.ingestVerifiedCommit(
                    orgId,
                    projectId,
                    actor,
                    integration.getRepositoryUrl(),
                    claimed.getGitRef(),
                    claimed.getCommitSha(),
                    integrationProperties.allowTestLocalGitRepo(),
                    null
            );

            txTemplate.executeWithoutResult(status -> executionRepository.findById(executionId).ifPresent(exec -> {
                exec.setSourceId(verified.source().getId());
                exec.setSourceChecksum(verified.manifestSha256());
                exec.setSourceVerificationStatus(SourceVerificationStatus.VERIFIED_COMMIT);
                exec.setUpdatedAt(clock.instant());
                executionRepository.save(exec);
            }));

            appendEvent(executionId, orgId, "SOURCE_VERIFICATION_COMPLETED",
                    PipelineExecutionStatus.SOURCE_INGESTION.name(),
                    PipelineExecutionStatus.SOURCE_INGESTION.name(),
                    "Verified commit " + verified.checkedOutCommitSha() + " (" + verified.fileCount() + " files).");

            if (isCancellationRequested(executionId)) {
                markCancelled(executionId, null);
                return;
            }

            // Stage 3: Trigger Phase 3-7 Scan Pipeline cleanly as org stakeholder
            transition(executionId, PipelineExecutionStatus.SCAN_QUEUED,
                    "SCAN_ENQUEUED",
                    "Enqueuing verified source for Trivy, custom rules, SBOM, DCRS risk, attack graph, and remediation analysis.");

            Environment targetEnv = Environment.fromValue(claimed.getEnvironment());
            StartScanResponseDto scanStart = scanService.startScan(
                    new DeployShieldPrincipal(actor),
                    new StartScanRequest(
                            projectId,
                            verified.source().getId(),
                            FULL_CI_SCANNERS,
                            targetEnv,
                            targetEnv.getLabel()
                    ),
                    null
            );
            UUID scanId = UUID.fromString(scanStart.scanId());

            txTemplate.executeWithoutResult(status -> executionRepository.findById(executionId).ifPresent(exec -> {
                exec.setScanId(scanId);
                exec.setStatus(PipelineExecutionStatus.SCANNING);
                exec.setUpdatedAt(clock.instant());
                executionRepository.save(exec);
            }));
            appendEvent(executionId, orgId, "SCAN_STARTED",
                    PipelineExecutionStatus.SCAN_QUEUED.name(),
                    PipelineExecutionStatus.SCANNING.name(),
                    "Security scan " + scanId + " running.");

            // Wait cleanly for background ScanWorker completion (polling with cancellation + deadline)
            Scan completedScan = awaitScanCompletion(executionId, orgId, scanId, actor, deadline);
            if (completedScan == null) {
                return; // Cancellation or timeout already recorded
            }
            if (completedScan.getLifecycleState() != ScanLifecycleState.COMPLETED) {
                failExecution(executionId,
                        completedScan.getLifecycleState() == ScanLifecycleState.TIMED_OUT
                                ? PipelineExecutionStatus.TIMED_OUT
                                : PipelineExecutionStatus.FAILED,
                        "Security scan terminated with state " + completedScan.getLifecycleState()
                                + (completedScan.getErrorMessage() != null ? ": " + completedScan.getErrorMessage() : "."),
                        scanId);
                return;
            }

            // Stage 4: Phase 4-7 completion acknowledgment & Phase 8 authoritative gate evaluation
            transition(executionId, PipelineExecutionStatus.SECURITY_ANALYSIS,
                    "ANALYSIS_COMPLETED",
                    "Scan completed (" + completedScan.getFindingsCount() + " findings); verifying risk, graph, and remediation context.");

            transition(executionId, PipelineExecutionStatus.POLICY_EVALUATION,
                    "GATE_EVALUATION_STARTED",
                    "Evaluating authoritative Phase 8 security policies for environment " + claimed.getEnvironment() + ".");

            CiPipelineExecutionEntity latestExec = executionRepository.findById(executionId)
                    .orElseThrow(() -> new IllegalStateException("Execution disappeared mid-run."));
            PipelineGateEnforcementService.GateBindingOutcome gateOutcome =
                    gateEnforcementService.evaluateAndBindGate(latestExec, completedScan, null);

            var binding = gateOutcome.binding();
            GateDecisionType decision = binding.getGateDecision();
            boolean allowed = binding.isContinuationAllowed();
            PipelineExecutionStatus terminalStatus = PipelineExecutionStatus.COMPLETED;

            Instant doneAt = clock.instant();
            txTemplate.executeWithoutResult(status -> {
                executionRepository.findById(executionId).ifPresent(exec -> {
                    exec.setCandidateId(binding.getCandidateId());
                    exec.setDecisionId(binding.getDecisionId());
                    exec.setGateDecision(decision);
                    exec.setContinuationAllowed(allowed);
                    exec.setStatus(terminalStatus);
                    exec.setCompletedAt(doneAt);
                    exec.setUpdatedAt(doneAt);
                    if (!allowed) {
                        exec.setSanitizedFailureReason(binding.getDenialReason());
                    }
                    executionRepository.save(exec);
                });
                integrationRepository.updateConnectivityState(
                        claimed.getIntegrationId(),
                        ConnectivityStatus.VERIFIED,
                        "Verified via live pipeline execution " + executionId + " (" + decision + ").",
                        doneAt
                );
            });

            appendEvent(executionId, orgId, "GATE_EVALUATION_COMPLETED",
                    PipelineExecutionStatus.POLICY_EVALUATION.name(),
                    terminalStatus.name(),
                    "Decision=" + decision + ", continuationAllowed=" + allowed + ", scope=SOURCE_STAGE_ONLY.");

            emitStakeholderAlertsAndAudit(orgId, projectId, executionId, integration.getIntegrationName(),
                    claimed.getEnvironment(), decision, allowed, binding.getDenialReason(), claimed.getRepositoryIdentity());

        } catch (Exception ex) {
            log.warn("Pipeline execution {} failed", executionId, ex);
            failExecution(executionId, PipelineExecutionStatus.FAILED,
                    SecretRedactor.redactText(ex.getMessage() != null ? ex.getMessage() : "Pipeline execution failed."),
                    null);
        }
    }

    private Scan awaitScanCompletion(UUID executionId, UUID orgId, UUID scanId, User actor, Instant deadline)
            throws InterruptedException {
        while (true) {
            if (isCancellationRequested(executionId)) {
                scanService.cancelScan(new DeployShieldPrincipal(actor), scanId, null);
                markCancelled(executionId, scanId);
                return null;
            }
            if (clock.instant().isAfter(deadline)) {
                scanService.cancelScan(new DeployShieldPrincipal(actor), scanId, null);
                failExecution(executionId, PipelineExecutionStatus.TIMED_OUT,
                        "CI pipeline execution exceeded configured timeout (" + integrationProperties.executionTimeoutSeconds() + "s).",
                        scanId);
                return null;
            }
            Scan scan = scanRepository.findByIdAndOrganizationId(scanId, orgId).orElse(null);
            if (scan == null) {
                failExecution(executionId, PipelineExecutionStatus.FAILED, "Underlying security scan disappeared.", scanId);
                return null;
            }
            if (scan.getLifecycleState().isTerminal()) {
                return scan;
            }
            TimeUnit.MILLISECONDS.sleep(Math.min(350L, Math.max(50L, Duration.between(clock.instant(), deadline).toMillis())));
        }
    }

    private CiPipelineExecutionEntity claimExecution(UUID executionId, Instant now) {
        return txTemplate.execute(status -> {
            CiPipelineExecutionEntity exec = executionRepository.findById(executionId).orElse(null);
            if (exec == null || exec.getStatus() != PipelineExecutionStatus.RECEIVED) {
                return null;
            }
            exec.setStatus(PipelineExecutionStatus.VALIDATING);
            exec.setStartedAt(now);
            exec.setUpdatedAt(now);
            executionRepository.saveAndFlush(exec);
            appendEventInCurrentTx(executionId, exec.getOrganizationId(), "EXECUTION_VALIDATING",
                    PipelineExecutionStatus.RECEIVED.name(), PipelineExecutionStatus.VALIDATING.name(),
                    "Validating CI integration rules and Git source metadata.");
            return exec;
        });
    }

    private void transition(UUID executionId, PipelineExecutionStatus nextStatus, String eventType, String details) {
        txTemplate.executeWithoutResult(status -> executionRepository.findById(executionId).ifPresent(exec -> {
            String prev = exec.getStatus().name();
            exec.setStatus(nextStatus);
            exec.setUpdatedAt(clock.instant());
            executionRepository.saveAndFlush(exec);
            appendEventInCurrentTx(executionId, exec.getOrganizationId(), eventType, prev, nextStatus.name(), details);
        }));
    }

    private void failExecution(UUID executionId, PipelineExecutionStatus terminalState, String reason, UUID scanId) {
        Instant now = clock.instant();
        String safeReason = SecretRedactor.redactText(reason != null ? reason : "Execution failed.");
        if (safeReason.length() > 390) safeReason = safeReason.substring(0, 390);
        final String finalReason = safeReason;

        CiPipelineExecutionEntity updated = txTemplate.execute(status -> {
            CiPipelineExecutionEntity exec = executionRepository.findById(executionId).orElse(null);
            if (exec == null || exec.getStatus().isTerminal()) {
                return null;
            }
            String prev = exec.getStatus().name();
            exec.setStatus(terminalState);
            if (exec.getSourceVerificationStatus() == SourceVerificationStatus.PENDING) {
                exec.setSourceVerificationStatus(SourceVerificationStatus.VERIFICATION_FAILED);
            }
            exec.setContinuationAllowed(false);
            if (scanId != null) exec.setScanId(scanId);
            exec.setSanitizedFailureReason(finalReason);
            exec.setCompletedAt(now);
            exec.setUpdatedAt(now);
            CiPipelineExecutionEntity saved = executionRepository.saveAndFlush(exec);
            appendEventInCurrentTx(executionId, saved.getOrganizationId(),
                    terminalState == PipelineExecutionStatus.TIMED_OUT ? "EXECUTION_TIMED_OUT" : "EXECUTION_FAILED",
                    prev, terminalState.name(), finalReason);
            integrationRepository.updateConnectivityState(
                    saved.getIntegrationId(),
                    ConnectivityStatus.FAILED,
                    finalReason.length() > 290 ? finalReason.substring(0, 290) : finalReason,
                    now
            );
            return saved;
        });

        if (updated != null) {
            notificationService.notifyProjectStakeholders(
                    updated.getOrganizationId(),
                    updated.getProjectId(),
                    "CI execution failed",
                    Severity.HIGH,
                    "CI pipeline execution " + executionId + " failed (" + finalReason + "). Continuation denied."
            );
            auditService.record(
                    updated.getOrganizationId(), null, updated.getTriggeredBy(), executionId,
                    "CI_PIPELINE_FAILED", "/api/v1/ci/pipelines/" + executionId,
                    updated.getRepositoryIdentity(), AuditResult.DENIED, null,
                    Map.of("status", terminalState.name(), "reason", finalReason)
            );
        }
    }

    private void markCancelled(UUID executionId, UUID scanId) {
        Instant now = clock.instant();
        txTemplate.executeWithoutResult(status -> executionRepository.findById(executionId).ifPresent(exec -> {
            if (exec.getStatus().isTerminal()) {
                return;
            }
            String prev = exec.getStatus().name();
            exec.setStatus(PipelineExecutionStatus.CANCELLED);
            exec.setContinuationAllowed(false);
            if (scanId != null) exec.setScanId(scanId);
            exec.setSanitizedFailureReason("Pipeline execution cancelled by authorized request.");
            exec.setCompletedAt(now);
            exec.setUpdatedAt(now);
            executionRepository.saveAndFlush(exec);
            appendEventInCurrentTx(executionId, exec.getOrganizationId(), "EXECUTION_CANCELLED",
                    prev, PipelineExecutionStatus.CANCELLED.name(), "Execution cancelled.");
        }));
    }

    private boolean isCancellationRequested(UUID executionId) {
        return executionRepository.findById(executionId)
                .map(CiPipelineExecutionEntity::isCancelRequested)
                .orElse(true);
    }

    private void appendEvent(UUID executionId, UUID orgId, String eventType, String prev, String next, String details) {
        txTemplate.executeWithoutResult(status ->
                appendEventInCurrentTx(executionId, orgId, eventType, prev, next, details));
    }

    private void appendEventInCurrentTx(
            UUID executionId, UUID orgId, String eventType, String prev, String next, String details
    ) {
        long nextSeq = eventRepository.findMaxSequence(executionId) + 1;
        String safeDetails = SecretRedactor.redactText(details);
        if (safeDetails != null && safeDetails.length() > 395) {
            safeDetails = safeDetails.substring(0, 395);
        }
        eventRepository.save(new CiPipelineExecutionEventEntity(
                executionId, orgId, nextSeq, eventType, prev, next, safeDetails, clock.instant()
        ));
    }

    private void emitStakeholderAlertsAndAudit(
            UUID orgId, UUID projectId, UUID executionId, String integrationName,
            String environment, GateDecisionType decision, boolean allowed, String denialReason, String repo
    ) {
        if (decision == GateDecisionType.BLOCK) {
            notificationService.notifyProjectStakeholders(
                    orgId, projectId, "Blocked CI pipeline", Severity.CRITICAL,
                    "CI integration '" + integrationName + "' BLOCKED automated continuation in "
                            + environment + ": " + (denialReason != null ? denialReason : "Policy threshold violated.")
            );
        } else if (decision == GateDecisionType.REVIEW_REQUIRED) {
            notificationService.notifyProjectStakeholders(
                    orgId, projectId, "CI review required", Severity.HIGH,
                    "CI integration '" + integrationName + "' requires reviewer approval before continuation in "
                            + environment + "."
            );
        } else {
            notificationService.notifyProjectStakeholders(
                    orgId, projectId, "CI source gate passed", Severity.INFO,
                    "CI integration '" + integrationName + "' passed SOURCE_STAGE_ONLY policy gate in " + environment + "."
            );
        }

        auditService.record(
                orgId, null, "ci-orchestrator", executionId,
                allowed ? "CI_PIPELINE_GATE_PASS" : "CI_PIPELINE_GATE_DENIED",
                "/api/v1/ci/pipelines/" + executionId,
                repo,
                allowed ? AuditResult.SUCCESS : AuditResult.DENIED,
                null,
                Map.of("decision", decision.name(), "continuationAllowed", allowed, "environment", environment)
        );
    }
}
