package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.project.ProjectSourceRepository;
import com.deployshield.scanner.Scan;
import com.deployshield.scanner.ScanLifecycleState;
import com.deployshield.scanner.ScanRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates current server-side validity & freshness of deployment decisions.
 * Never mutates historical PASS/BLOCK outcome labels; transitions stale/invalidated
 * eligibility cleanly and forces reevaluation when underlying inputs drift.
 */
@Service
public class DeploymentDecisionService {

    private final DeploymentGateDecisionRepository decisionRepository;
    private final DeploymentDecisionHistoryRepository historyRepository;
    private final DeploymentCandidateRepository candidateRepository;
    private final ProjectSourceRepository sourceRepository;
    private final ScanRepository scanRepository;
    private final PolicyScopeResolver scopeResolver;
    private final PolicyPrecedenceResolver precedenceResolver;
    private final PolicyExceptionRepository exceptionRepository;
    private final PolicyApprovalRequestRepository approvalRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public DeploymentDecisionService(
            DeploymentGateDecisionRepository decisionRepository,
            DeploymentDecisionHistoryRepository historyRepository,
            DeploymentCandidateRepository candidateRepository,
            ProjectSourceRepository sourceRepository,
            ScanRepository scanRepository,
            PolicyScopeResolver scopeResolver,
            PolicyPrecedenceResolver precedenceResolver,
            PolicyExceptionRepository exceptionRepository,
            PolicyApprovalRequestRepository approvalRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.decisionRepository = decisionRepository;
        this.historyRepository = historyRepository;
        this.candidateRepository = candidateRepository;
        this.sourceRepository = sourceRepository;
        this.scanRepository = scanRepository;
        this.scopeResolver = scopeResolver;
        this.precedenceResolver = precedenceResolver;
        this.exceptionRepository = exceptionRepository;
        this.approvalRepository = approvalRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public DeploymentGateDecisionEntity verifyFreshnessAndInvalidateIfStale(
            DeploymentGateDecisionEntity decision,
            DeploymentCandidateEntity candidate,
            List<String> appliedExceptionIds,
            String actorEmail
    ) {
        if (decision.getValidityStatus() != DecisionValidityStatus.VALID) {
            return decision;
        }
        Instant now = clock.instant();
        DecisionValidityStatus newValidity = null;
        String reason = null;

        // 1. Time expiration
        if (!decision.getValidUntil().isAfter(now)) {
            newValidity = DecisionValidityStatus.EXPIRED;
            reason = "Decision validity window expired at " + decision.getValidUntil() + ".";
        }

        // 2. Source revision change / newer completed scan on project
        if (newValidity == null) {
            List<Scan> scans = scanRepository.findAllByProjectIdAndOrganizationIdOrderByStartedAtDesc(
                    candidate.getProjectId(), candidate.getOrganizationId());
            Scan latestCompleted = scans.stream()
                    .filter(s -> s.getLifecycleState() == ScanLifecycleState.COMPLETED)
                    .findFirst().orElse(null);
            if (latestCompleted != null && !latestCompleted.getId().equals(candidate.getScanId())) {
                newValidity = DecisionValidityStatus.STALE;
                reason = "A newer completed scan (" + latestCompleted.getId() + ") exists for this project.";
            }
            if (newValidity == null && candidate.getSourceId() != null) {
                var latestSourceOpt = sourceRepository.findByIdAndProjectId(candidate.getSourceId(), candidate.getProjectId());
                if (latestSourceOpt.isPresent() && candidate.getSourceChecksum() != null
                        && !candidate.getSourceChecksum().equalsIgnoreCase(latestSourceOpt.get().getSha256Digest())) {
                    newValidity = DecisionValidityStatus.INVALIDATED;
                    reason = "Source checksum changed since candidate evaluation.";
                }
            }
        }

        // 3. Policy versions drift
        if (newValidity == null) {
            var currentScoped = scopeResolver.resolveActivePolicies(
                    candidate.getOrganizationId(), candidate.getProjectId(), candidate.getEnvironment());
            List<String> currentVerIds = precedenceResolver.activeVersionIds(currentScoped);
            List<String> recordedVerIds = parseJsonList(decision.getPolicyVersionsJson());
            if (!currentVerIds.equals(recordedVerIds)) {
                newValidity = DecisionValidityStatus.INVALIDATED;
                reason = "Active policy set or versions changed since this decision was issued.";
            }
        }

        // 4. Applied exception expired or revoked
        if (newValidity == null && appliedExceptionIds != null) {
            for (String exIdStr : appliedExceptionIds) {
                try {
                    UUID exId = UUID.fromString(exIdStr);
                    var exc = exceptionRepository.findByIdAndOrganizationId(exId, candidate.getOrganizationId()).orElse(null);
                    if (exc == null || exc.getStatus() != PolicyExceptionStatus.APPROVED || !exc.getExpiresAt().isAfter(now)) {
                        newValidity = DecisionValidityStatus.INVALIDATED;
                        reason = "Exception " + exIdStr + " is no longer valid (expired or revoked).";
                        break;
                    }
                } catch (Exception ignored) {
                }
            }
        }

        // 5. Bound approval revoked/expired
        if (newValidity == null) {
            for (var ar : approvalRepository.findAllByOrganizationIdOrderByCreatedAtDesc(candidate.getOrganizationId())) {
                if (!ar.getCandidateId().equals(candidate.getId())) continue;
                if (ar.getStatus() == ApprovalRequestStatus.REVOKED) {
                    newValidity = DecisionValidityStatus.INVALIDATED;
                    reason = "Manual approval request " + ar.getId() + " was revoked.";
                    break;
                }
            }
        }

        if (newValidity != null) {
            String prev = decision.getValidityStatus().name();
            decision.setValidityStatus(newValidity);
            decision.setEligible(false);
            decision.setInvalidationReason(reason);
            decision.setUpdatedAt(now);
            decisionRepository.save(decision);

            historyRepository.save(new DeploymentDecisionHistoryEntity(
                    decision.getId(), decision.getOrganizationId(), prev, newValidity.name(),
                    actorEmail != null ? actorEmail : "system", reason, now
            ));
            auditService.record(
                    decision.getOrganizationId(), null, actorEmail != null ? actorEmail : "system",
                    decision.getId(), "DEPLOYMENT_DECISION_INVALIDATED",
                    "/api/v1/deployment-candidates/" + candidate.getId() + "/eligibility",
                    candidate.getSourceLabel(), AuditResult.SUCCESS, null,
                    Map.of("newValidity", newValidity.name(), "reason", reason)
            );
        }

        return decision;
    }

    private List<String> parseJsonList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }
}
