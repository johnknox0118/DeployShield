package com.deployshield.integration;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.integration.dto.IntegrationDtos;
import com.deployshield.integration.provider.AuthorizationScope;
import com.deployshield.integration.provider.IntegrationStatus;
import com.deployshield.integration.provider.PipelineExecutionStatus;
import com.deployshield.integration.provider.SourceVerificationStatus;
import com.deployshield.policy.DecisionValidityStatus;
import com.deployshield.policy.DeploymentCandidateEntity;
import com.deployshield.policy.DeploymentCandidateService;
import com.deployshield.policy.DeploymentGateService;
import com.deployshield.policy.GateDecisionType;
import com.deployshield.policy.PolicyDtos;
import com.deployshield.project.Project;
import com.deployshield.project.ProjectRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.user.Role;
import com.deployshield.user.User;
import com.deployshield.user.UserRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Authoritative CI/CD deployment gate binding and live revalidation service.
 * Strictly binds Phase 8 PASS / BLOCK / REVIEW_REQUIRED policy decisions to
 * verified source commits and enforces continuation_allowed = false on every
 * non-PASS, stale, expired, invalidated, unverified archive, disabled integration,
 * or simulation state. Continuation scope is strictly SOURCE_STAGE_ONLY.
 */
@Service
public class PipelineGateEnforcementService {

    private final CiIntegrationRepository integrationRepository;
    private final CiPipelineExecutionRepository executionRepository;
    private final CiPipelineGateBindingRepository gateBindingRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final DeploymentCandidateService candidateService;
    private final DeploymentGateService deploymentGateService;
    private final AuditService auditService;
    private final Clock clock;

    public PipelineGateEnforcementService(
            CiIntegrationRepository integrationRepository,
            CiPipelineExecutionRepository executionRepository,
            CiPipelineGateBindingRepository gateBindingRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            DeploymentCandidateService candidateService,
            DeploymentGateService deploymentGateService,
            AuditService auditService,
            Clock clock
    ) {
        this.integrationRepository = integrationRepository;
        this.executionRepository = executionRepository;
        this.gateBindingRepository = gateBindingRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.candidateService = candidateService;
        this.deploymentGateService = deploymentGateService;
        this.auditService = auditService;
        this.clock = clock;
    }

    /**
     * Binds an immutable deployment candidate and authoritative Phase 8 gate evaluation
     * to a verified CI pipeline execution. Never invokes policy simulation.
     */
    @Transactional
    public GateBindingOutcome evaluateAndBindGate(
            CiPipelineExecutionEntity exec,
            Scan completedScan,
            String clientIp
    ) {
        Instant now = clock.instant();
        if (exec.getSourceVerificationStatus() != SourceVerificationStatus.VERIFIED_COMMIT
                || exec.getSourceId() == null
                || exec.getSourceChecksum() == null
                || exec.getSourceChecksum().isBlank()) {
            return persistDenialBinding(
                    exec,
                    null,
                    null,
                    "UNVERIFIED_SOURCE",
                    "Source verification failed or archive was unverified; automated CI continuation is strictly denied.",
                    now
            );
        }

        if (completedScan == null || completedScan.getLifecycleState() != ScanLifecycleState.COMPLETED) {
            return persistDenialBinding(
                    exec,
                    null,
                    null,
                    "INCOMPLETE_SCAN",
                    "Security scan did not complete cleanly; automated CI continuation is denied.",
                    now
            );
        }

        User actor = resolveOrgStakeholder(exec.getOrganizationId(), exec.getProjectId());
        DeployShieldPrincipal actorPrincipal = new DeployShieldPrincipal(actor);

        DeploymentCandidateEntity candidate = candidateService.createCandidate(
                actorPrincipal,
                exec.getProjectId(),
                new PolicyDtos.CreateCandidateRequest(
                        completedScan.getId(),
                        exec.getEnvironment(),
                        exec.getCommitSha(),
                        null // Phase 9 stops at SOURCE_STAGE_ONLY; never fabricates image digests
                )
        );

        PolicyDtos.DeploymentGateDecisionDto decisionDto = deploymentGateService.evaluateCandidate(
                actorPrincipal,
                candidate.getId(),
                new PolicyDtos.EvaluateCandidateRequest(
                        exec.getEnvironment(),
                        completedScan.getId(),
                        exec.getCommitSha(),
                        null,
                        DeploymentGateService.DEFAULT_SCAN_AGE_HOURS,
                        null
                ),
                clientIp
        );

        GateDecisionType decision = GateDecisionType.valueOf(decisionDto.decision());
        boolean eligible = decisionDto.eligible() && "VALID".equalsIgnoreCase(decisionDto.validityStatus());
        boolean continuationAllowed = computeContinuationAllowed(
                IntegrationStatus.ACTIVE,
                exec.getSourceVerificationStatus(),
                decision,
                eligible,
                decisionDto.validityStatus(),
                decisionDto.blockingViolationCount(),
                decisionDto.reviewRequirementCount()
        );

        String denialReason = continuationAllowed
                ? null
                : buildDenialReason(decision, decisionDto.validityStatus(), decisionDto.explanation());

        UUID evalRunId = decisionDto.evaluationRunId() != null ? UUID.fromString(decisionDto.evaluationRunId()) : null;
        UUID decId = decisionDto.decisionId() != null ? UUID.fromString(decisionDto.decisionId()) : null;
        Instant evaluatedAt = decisionDto.evaluatedAt() != null ? Instant.parse(decisionDto.evaluatedAt()) : now;
        Instant validUntil = decisionDto.validUntil() != null ? Instant.parse(decisionDto.validUntil()) : now;

        CiPipelineGateBindingEntity binding = gateBindingRepository
                .findByPipelineExecutionId(exec.getId())
                .orElseGet(() -> new CiPipelineGateBindingEntity(
                        exec.getOrganizationId(),
                        exec.getId(),
                        candidate.getId(),
                        evalRunId,
                        decId,
                        exec.getSourceChecksum(),
                        exec.getEnvironment(),
                        decision,
                        eligible,
                        continuationAllowed,
                        decisionDto.validityStatus(),
                        denialReason,
                        evaluatedAt,
                        validUntil
                ));

        binding.setCandidateId(candidate.getId());
        binding.setEvaluationRunId(evalRunId);
        binding.setDecisionId(decId);
        binding.setSourceChecksum(exec.getSourceChecksum());
        binding.setGateDecision(decision);
        binding.setEligible(eligible);
        binding.setContinuationAllowed(continuationAllowed);
        binding.setValidityState(decisionDto.validityStatus());
        binding.setDenialReason(denialReason);
        binding.setEvaluatedAt(evaluatedAt);
        binding.setValidUntil(validUntil);
        binding.setUpdatedAt(now);
        gateBindingRepository.saveAndFlush(binding);

        return new GateBindingOutcome(binding, decisionDto);
    }

    /**
     * Revalidates live gate eligibility right before build/deployment handoff.
     * Enforces fresh policy/exception/approval validity, active integration state,
     * repository/branch/commit/checksum binding, and SOURCE_STAGE_ONLY authorization.
     */
    @Transactional
    public IntegrationDtos.PipelineGateResponseDto revalidateAndGetGateStatus(
            UUID organizationId,
            UUID executionId,
            String expectedRepository,
            String expectedGitRef,
            String expectedCommitSha,
            String expectedEnvironment,
            String actorLabel,
            String clientIp,
            boolean auditRevalidation
    ) {
        CiPipelineExecutionEntity exec = executionRepository.findByIdAndOrganizationId(executionId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Pipeline execution not found."));
        CiIntegrationEntity integration = integrationRepository.findByIdAndOrganizationId(exec.getIntegrationId(), organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("CI integration not found."));
        CiPipelineGateBindingEntity binding = gateBindingRepository.findByPipelineExecutionIdAndOrganizationId(executionId, organizationId)
                .orElse(null);

        Instant now = clock.instant();
        String mismatchReason = checkContextMismatch(
                exec, expectedRepository, expectedGitRef, expectedCommitSha, expectedEnvironment
        );

        boolean continuationAllowed = false;
        String decisionStr = exec.getGateDecision() != null ? exec.getGateDecision().name() : null;
        boolean eligible = false;
        String validityState = binding != null ? binding.getValidityState() : "NONE";
        String evaluatedAt = binding != null && binding.getEvaluatedAt() != null ? binding.getEvaluatedAt().toString() : null;
        String validUntil = binding != null && binding.getValidUntil() != null ? binding.getValidUntil().toString() : null;
        int blockingViol = 0;
        int reviewReq = 0;
        int unknownEv = 0;
        List<String> recActions = List.of();
        String denialReason = null;

        if (mismatchReason != null) {
            denialReason = mismatchReason;
        } else if (integration.getStatus() != IntegrationStatus.ACTIVE) {
            denialReason = "CI integration is " + integration.getStatus().name() + "; continuation denied.";
        } else if (exec.getSourceVerificationStatus() != SourceVerificationStatus.VERIFIED_COMMIT) {
            denialReason = "Source verification status is " + exec.getSourceVerificationStatus().name()
                    + "; automated continuation requires VERIFIED_COMMIT.";
        } else if (exec.getStatus() == PipelineExecutionStatus.CANCELLED
                || exec.getStatus() == PipelineExecutionStatus.FAILED
                || exec.getStatus() == PipelineExecutionStatus.TIMED_OUT) {
            denialReason = "Pipeline execution ended in " + exec.getStatus().name() + "; continuation denied.";
        } else if (!exec.getStatus().isTerminal()) {
            denialReason = "Pipeline execution is still in progress (" + exec.getStatus().name() + ").";
        } else if (binding == null || exec.getCandidateId() == null) {
            denialReason = "No authoritative deployment candidate gate binding found.";
        } else {
            User actor = resolveOrgStakeholder(organizationId, exec.getProjectId());
            DeployShieldPrincipal actorPrincipal = new DeployShieldPrincipal(actor);
            PolicyDtos.DeploymentGateDecisionDto liveDecision =
                    deploymentGateService.getCurrentEligibility(actorPrincipal, exec.getCandidateId());

            decisionStr = liveDecision.decision();
            validityState = liveDecision.validityStatus();
            blockingViol = liveDecision.blockingViolationCount();
            reviewReq = liveDecision.reviewRequirementCount();
            unknownEv = liveDecision.unknownEvidenceCount();
            recActions = liveDecision.recommendedActions() != null ? liveDecision.recommendedActions() : List.of();
            evaluatedAt = liveDecision.evaluatedAt();
            validUntil = liveDecision.validUntil();

            GateDecisionType liveEnum = GateDecisionType.valueOf(liveDecision.decision());
            boolean liveEligible = liveDecision.eligible()
                    && DecisionValidityStatus.VALID.name().equalsIgnoreCase(liveDecision.validityStatus());
            eligible = liveEligible;

            continuationAllowed = computeContinuationAllowed(
                    integration.getStatus(),
                    exec.getSourceVerificationStatus(),
                    liveEnum,
                    liveEligible,
                    liveDecision.validityStatus(),
                    blockingViol,
                    reviewReq
            );
            denialReason = continuationAllowed
                    ? null
                    : buildDenialReason(liveEnum, liveDecision.validityStatus(), liveDecision.invalidationReason() != null
                            ? liveDecision.invalidationReason()
                            : liveDecision.explanation());

            // Sync binding and execution summary to reflect live drift/invalidation honestly
            binding.setGateDecision(liveEnum);
            binding.setEligible(liveEligible);
            binding.setContinuationAllowed(continuationAllowed);
            binding.setValidityState(validityState);
            binding.setDenialReason(denialReason);
            binding.setUpdatedAt(now);
            gateBindingRepository.saveAndFlush(binding);

            if (exec.getGateDecision() != liveEnum || exec.isContinuationAllowed() != continuationAllowed) {
                exec.setGateDecision(liveEnum);
                exec.setContinuationAllowed(continuationAllowed);
                exec.setUpdatedAt(now);
                executionRepository.saveAndFlush(exec);
            }
        }

        if (auditRevalidation) {
            auditService.record(
                    organizationId, null, actorLabel != null ? actorLabel : "ci-machine", executionId,
                    continuationAllowed ? "CI_GATE_REVALIDATION_ALLOWED" : "CI_GATE_REVALIDATION_DENIED",
                    "/api/v1/ci/pipelines/" + executionId + "/revalidate",
                    exec.getRepositoryIdentity(),
                    continuationAllowed ? AuditResult.SUCCESS : AuditResult.DENIED,
                    clientIp,
                    Map.of(
                            "decision", decisionStr != null ? decisionStr : "NONE",
                            "continuationAllowed", continuationAllowed,
                            "authorizationScope", AuthorizationScope.SOURCE_STAGE_ONLY.name(),
                            "validityState", validityState != null ? validityState : "NONE"
                    )
            );
        }

        return new IntegrationDtos.PipelineGateResponseDto(
                exec.getId().toString(),
                exec.getIntegrationId().toString(),
                exec.getProjectId().toString(),
                exec.getRepositoryIdentity(),
                exec.getGitRef(),
                exec.getCommitSha(),
                exec.getSourceId() != null ? exec.getSourceId().toString() : null,
                exec.getSourceChecksum(),
                exec.getSourceVerificationStatus().name(),
                exec.getEnvironment(),
                exec.getStatus().name(),
                exec.getScanId() != null ? exec.getScanId().toString() : null,
                exec.getCandidateId() != null ? exec.getCandidateId().toString() : null,
                exec.getDecisionId() != null ? exec.getDecisionId().toString() : null,
                decisionStr,
                eligible,
                continuationAllowed,
                AuthorizationScope.SOURCE_STAGE_ONLY.name(),
                validityState,
                evaluatedAt,
                validUntil,
                blockingViol,
                reviewReq,
                unknownEv,
                denialReason,
                exec.getCorrelationId(),
                recActions
        );
    }

    /**
     * Pure deterministic enforcement truth table used across runtime execution, revalidation,
     * and Phase 9 enforcement verification tests.
     */
    public static boolean computeContinuationAllowed(
            IntegrationStatus integrationStatus,
            SourceVerificationStatus sourceVerificationStatus,
            GateDecisionType decision,
            boolean decisionEligible,
            String validityStatus,
            int blockingViolations,
            int reviewRequirements
    ) {
        if (integrationStatus != IntegrationStatus.ACTIVE) {
            return false;
        }
        if (sourceVerificationStatus != SourceVerificationStatus.VERIFIED_COMMIT) {
            return false;
        }
        if (decision != GateDecisionType.PASS) {
            return false;
        }
        if (!decisionEligible || !DecisionValidityStatus.VALID.name().equalsIgnoreCase(validityStatus)) {
            return false;
        }
        return blockingViolations == 0 && reviewRequirements == 0;
    }

    private static String checkContextMismatch(
            CiPipelineExecutionEntity exec,
            String expectedRepo,
            String expectedRef,
            String expectedCommit,
            String expectedEnv
    ) {
        if (expectedRepo != null && !expectedRepo.isBlank()
                && !expectedRepo.trim().equalsIgnoreCase(exec.getRepositoryIdentity())) {
            return "Repository mismatch during gate revalidation: expected "
                    + exec.getRepositoryIdentity() + ".";
        }
        if (expectedCommit != null && !expectedCommit.isBlank()
                && !expectedCommit.trim().equalsIgnoreCase(exec.getCommitSha())) {
            return "Commit SHA mismatch during gate revalidation: expected " + exec.getCommitSha() + ".";
        }
        if (expectedRef != null && !expectedRef.isBlank()
                && !stripRef(expectedRef).equals(stripRef(exec.getGitRef()))) {
            return "Git ref mismatch during gate revalidation: expected " + exec.getGitRef() + ".";
        }
        if (expectedEnv != null && !expectedEnv.isBlank()
                && !CiIntegrationService.normalizeEnvironment(expectedEnv).equalsIgnoreCase(exec.getEnvironment())) {
            return "Environment mismatch during gate revalidation: expected " + exec.getEnvironment() + ".";
        }
        return null;
    }

    private static String stripRef(String ref) {
        String clean = ref.trim();
        if (clean.startsWith("refs/heads/")) return clean.substring("refs/heads/".length());
        return clean;
    }

    private static String buildDenialReason(GateDecisionType decision, String validity, String detail) {
        String prefix = decision + " [" + (validity != null ? validity : "INVALID") + "]: ";
        return SecretRedactor.redactText(prefix + (detail != null ? detail : "Automated continuation denied."));
    }

    private GateBindingOutcome persistDenialBinding(
            CiPipelineExecutionEntity exec,
            UUID candidateId,
            UUID decisionId,
            String validityState,
            String reason,
            Instant now
    ) {
        CiPipelineGateBindingEntity binding = new CiPipelineGateBindingEntity(
                exec.getOrganizationId(),
                exec.getId(),
                candidateId,
                null,
                decisionId,
                exec.getSourceChecksum(),
                exec.getEnvironment(),
                GateDecisionType.BLOCK,
                false,
                false,
                validityState,
                SecretRedactor.redactText(reason),
                now,
                now
        );
        binding = gateBindingRepository.saveAndFlush(binding);
        return new GateBindingOutcome(binding, null);
    }

    @Transactional(readOnly = true)
    public User resolveOrgStakeholder(UUID organizationId, UUID projectId) {
        Project project = projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        User candidate = project.getCreatedBy();
        if (candidate != null) {
            User fetched = userRepository.findByEmailWithOrganization(candidate.getEmail()).orElse(null);
            if (fetched != null && fetched.isActive()
                    && fetched.getOrganization().getId().equals(organizationId)) {
                return fetched;
            }
        }
        User fallback = userRepository.findAllByOrganizationIdOrderByCreatedAtAsc(organizationId).stream()
                .filter(User::isActive)
                .filter(u -> u.getRole() == Role.ADMINISTRATOR || u.getRole() == Role.SECURITY_ANALYST)
                .findFirst()
                .orElseThrow(() -> new ResourceNotFoundException("No active organization user available for pipeline execution."));
        return userRepository.findByEmailWithOrganization(fallback.getEmail())
                .orElseThrow(() -> new ResourceNotFoundException("No active organization user available."));
    }

    public record GateBindingOutcome(
            CiPipelineGateBindingEntity binding,
            PolicyDtos.DeploymentGateDecisionDto decisionDto
    ) {}
}
