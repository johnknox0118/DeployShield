package com.deployshield.policy;

import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Computes real PostgreSQL-backed policy & gate decision analytics without client-side mocks
 * or claims of runtime deployment blocking.
 */
@Service
public class PolicyAnalyticsService {

    private final ProjectRepository projectRepository;
    private final SecurityPolicyRepository policyRepository;
    private final SecurityPolicyVersionRepository versionRepository;
    private final PolicyEvaluationRunRepository evalRunRepository;
    private final PolicyRuleResultRepository ruleResultRepository;
    private final DeploymentGateDecisionRepository decisionRepository;
    private final PolicyExceptionRepository exceptionRepository;
    private final PolicyApprovalRequestRepository approvalRepository;
    private final Clock clock;

    public PolicyAnalyticsService(
            ProjectRepository projectRepository,
            SecurityPolicyRepository policyRepository,
            SecurityPolicyVersionRepository versionRepository,
            PolicyEvaluationRunRepository evalRunRepository,
            PolicyRuleResultRepository ruleResultRepository,
            DeploymentGateDecisionRepository decisionRepository,
            PolicyExceptionRepository exceptionRepository,
            PolicyApprovalRequestRepository approvalRepository,
            Clock clock
    ) {
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
        this.evalRunRepository = evalRunRepository;
        this.ruleResultRepository = ruleResultRepository;
        this.decisionRepository = decisionRepository;
        this.exceptionRepository = exceptionRepository;
        this.approvalRepository = approvalRepository;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public PolicyDtos.PolicyAnalyticsDto computeOrgAnalytics(UUID organizationId) {
        return computeInternal(organizationId, null);
    }

    @Transactional(readOnly = true)
    public PolicyDtos.PolicyAnalyticsDto computeProjectAnalytics(UUID organizationId, UUID projectId) {
        projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        return computeInternal(organizationId, projectId);
    }

    private PolicyDtos.PolicyAnalyticsDto computeInternal(UUID organizationId, UUID projectId) {
        Instant now = clock.instant();
        List<SecurityPolicyEntity> policies = policyRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        int activePolicies = (int) policies.stream().filter(p -> p.getStatus() == PolicyStatus.ACTIVE).count();
        int activeVersions = versionRepository.findAllByOrganizationIdAndStatus(organizationId, PolicyStatus.ACTIVE).size();

        List<PolicyEvaluationRunEntity> runs = projectId != null
                ? evalRunRepository.findAllByProjectIdAndOrganizationIdOrderByEvaluatedAtDesc(projectId, organizationId)
                : evalRunRepository.findAllByOrganizationId(organizationId);
        List<DeploymentGateDecisionEntity> decisions = projectId != null
                ? decisionRepository.findAllByProjectIdAndOrganizationIdOrderByDecidedAtDesc(projectId, organizationId)
                : decisionRepository.findAllByOrganizationId(organizationId);

        int pass = 0, block = 0, review = 0, stale = 0, incompleteEv = 0;
        Map<UUID, String> envByEvalId = new LinkedHashMap<>();
        for (var r : runs) {
            envByEvalId.put(r.getId(), r.getEnvironment());
            if (r.getEvidenceStatus() != EvidenceFreshnessState.CURRENT) incompleteEv++;
        }

        Map<String, Map<String, Long>> byEnv = new LinkedHashMap<>();
        for (var d : decisions) {
            switch (d.getDecision()) {
                case PASS -> pass++;
                case BLOCK -> block++;
                case REVIEW_REQUIRED -> review++;
            }
            if (d.getValidityStatus() != DecisionValidityStatus.VALID || !d.getValidUntil().isAfter(now)) {
                stale++;
            }
        }

        for (var r : runs) {
            byEnv.computeIfAbsent(r.getEnvironment(), k -> new LinkedHashMap<>())
                    .merge("EVALUATIONS", 1L, Long::sum);
        }

        Map<String, Long> violByCat = new LinkedHashMap<>();
        Map<String, Long> ruleCounts = new LinkedHashMap<>();
        Map<String, String> ruleNames = new LinkedHashMap<>();
        for (var r : runs) {
            for (var rr : ruleResultRepository.findAllByEvaluationRunIdOrderByRuleCodeAsc(r.getId())) {
                if (rr.getOutcome() == PolicyRuleOutcome.VIOLATED) {
                    violByCat.merge(rr.getCategory().name(), 1L, Long::sum);
                    ruleCounts.merge(rr.getRuleCode(), 1L, Long::sum);
                    ruleNames.putIfAbsent(rr.getRuleCode(), rr.getRuleName());
                }
            }
        }

        List<Map<String, Object>> topViolated = ruleCounts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder()))
                .limit(10)
                .map(e -> Map.<String, Object>of(
                        "ruleCode", e.getKey(),
                        "ruleName", ruleNames.getOrDefault(e.getKey(), e.getKey()),
                        "violationCount", e.getValue()
                )).toList();

        List<PolicyExceptionEntity> exs = projectId != null
                ? exceptionRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                : exceptionRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        int activeEx = 0, expiredEx = 0;
        for (var ex : exs) {
            if (ex.getStatus() == PolicyExceptionStatus.APPROVED) {
                if (ex.getExpiresAt().isAfter(now)) activeEx++;
                else expiredEx++;
            } else if (ex.getStatus() == PolicyExceptionStatus.EXPIRED) {
                expiredEx++;
            }
        }

        List<PolicyApprovalRequestEntity> approvals = projectId != null
                ? approvalRepository.findAllByProjectIdAndOrganizationIdOrderByCreatedAtDesc(projectId, organizationId)
                : approvalRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        int pendingApp = (int) approvals.stream().filter(a -> a.getStatus() == ApprovalRequestStatus.PENDING).count();

        return new PolicyDtos.PolicyAnalyticsDto(
                projectId != null ? "PROJECT" : "ORGANIZATION",
                activePolicies, activeVersions, decisions.size(), pass, block, review,
                incompleteEv, activeEx, expiredEx, pendingApp, stale,
                violByCat, topViolated, byEnv
        );
    }
}
