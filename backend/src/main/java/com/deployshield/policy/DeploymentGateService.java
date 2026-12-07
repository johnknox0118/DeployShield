package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.project.ProjectRepository;
import com.deployshield.remediation.RemediationRecommendationEntity;
import com.deployshield.remediation.RemediationRecommendationRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Implements authoritative Phase 8 deployment gate algorithm (`gate-v1.0`):
 * Computes PASS, BLOCK, or REVIEW_REQUIRED bound strictly to a specific deployment candidate.
 * Never authorizes deployment from hypothetical remediation simulations or stale decisions.
 */
@Service
public class DeploymentGateService {

    public static final String ENGINE_VERSION = PolicyEvaluationService.ENGINE_VERSION;
    public static final int DEFAULT_SCAN_AGE_HOURS = 168;
    public static final int DECISION_VALIDITY_HOURS = 24;

    private final ProjectRepository projectRepository;
    private final DeploymentCandidateRepository candidateRepository;
    private final DeploymentCandidateService candidateService;
    private final PolicyEvaluationService evaluationService;
    private final PolicyApprovalService approvalService;
    private final PolicyExceptionRepository exceptionRepository;
    private final DeploymentGateEvaluationRepository gateEvalRepository;
    private final DeploymentGateDecisionRepository gateDecisionRepository;
    private final DeploymentDecisionHistoryRepository decisionHistoryRepository;
    private final DeploymentDecisionService decisionService;
    private final RemediationRecommendationRepository remediationRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public DeploymentGateService(
            ProjectRepository projectRepository,
            DeploymentCandidateRepository candidateRepository,
            DeploymentCandidateService candidateService,
            PolicyEvaluationService evaluationService,
            PolicyApprovalService approvalService,
            PolicyExceptionRepository exceptionRepository,
            DeploymentGateEvaluationRepository gateEvalRepository,
            DeploymentGateDecisionRepository gateDecisionRepository,
            DeploymentDecisionHistoryRepository decisionHistoryRepository,
            DeploymentDecisionService decisionService,
            RemediationRecommendationRepository remediationRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.projectRepository = projectRepository;
        this.candidateRepository = candidateRepository;
        this.candidateService = candidateService;
        this.evaluationService = evaluationService;
        this.approvalService = approvalService;
        this.exceptionRepository = exceptionRepository;
        this.gateEvalRepository = gateEvalRepository;
        this.gateDecisionRepository = gateDecisionRepository;
        this.decisionHistoryRepository = decisionHistoryRepository;
        this.decisionService = decisionService;
        this.remediationRepository = remediationRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.DeploymentGateDecisionDto evaluateCandidate(
            DeployShieldPrincipal principal,
            UUID candidateId,
            PolicyDtos.EvaluateCandidateRequest req,
            String clientIp
    ) {
        DeploymentCandidateEntity cand = candidateRepository.findByIdAndOrganizationId(candidateId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Deployment candidate not found."));

        int maxAge = (req != null && req.maxScanAgeHours() != null && req.maxScanAgeHours() > 0)
                ? req.maxScanAgeHours()
                : DEFAULT_SCAN_AGE_HOURS;

        var eval = evaluationService.evaluateAndPersist(
                principal, cand.getProjectId(), cand.getId(), cand.getScanId(),
                cand.getEnvironment(), cand.getSourceChecksum(), maxAge, true, clientIp
        );

        Instant now = clock.instant();
        String verIdsJson = eval.runEntity().getPolicyVersionsJson();
        int totalRules = eval.ruleEntities().size();
        int blockViol = eval.blockingViolations();
        int reviewReq = eval.reviewRequirements();
        int advisories = eval.advisories();
        int unknownCount = eval.unknownBlockingOrReviewCount();

        boolean approvalPresent = approvalService.hasValidApproval(principal.getOrganizationId(), cand.getId(), verIdsJson, now);

        GateDecisionType decision;
        boolean eligible;
        StringBuilder explanation = new StringBuilder();

        if (totalRules == 0) {
            decision = GateDecisionType.REVIEW_REQUIRED;
            eligible = false;
            explanation.append("REVIEW_REQUIRED: No active security policies match environment ")
                    .append(cand.getEnvironment()).append("; cannot implicitly PASS without active policy coverage.");
        } else if (blockViol > 0) {
            decision = GateDecisionType.BLOCK;
            eligible = false;
            explanation.append("BLOCK: Detected ").append(blockViol).append(" unresolved mandatory blocking violation(s).");
            if (reviewReq > 0 || unknownCount > 0) {
                explanation.append(" Additionally, ").append(Math.max(reviewReq, unknownCount))
                        .append(" missing/review condition(s) remain unresolved.");
            }
        } else if (reviewReq > 0 || unknownCount > 0 || eval.runEntity().getErrorCount() > 0) {
            if (approvalPresent && eval.runEntity().getErrorCount() == 0) {
                decision = GateDecisionType.PASS;
                eligible = true;
                explanation.append("PASS (Authorized Review): Zero mandatory blocking violations; required manual review resolved by valid bound approval.");
            } else {
                decision = GateDecisionType.REVIEW_REQUIRED;
                eligible = false;
                explanation.append("REVIEW_REQUIRED: Zero mandatory blocking violations, but ")
                        .append(Math.max(reviewReq, unknownCount))
                        .append(" rule(s) require evidence verification or manual reviewer approval (evidence status=")
                        .append(eval.runEntity().getEvidenceStatus()).append(").");
            }
        } else {
            decision = GateDecisionType.PASS;
            eligible = true;
            explanation.append("PASS: All applicable mandatory rules satisfied (")
                    .append(eval.runEntity().getSatisfiedCount()).append(" satisfied, ")
                    .append(eval.appliedExceptionIds().size()).append(" active exception(s) applied, ")
                    .append(advisories).append(" advisory notice(s)).");
        }

        List<String> recommendedFixes = collectRemediationActions(principal.getOrganizationId(), cand.getProjectId(), cand.getScanId(), eval.violationEntities());

        DeploymentGateEvaluationEntity gateEval = gateEvalRepository.save(new DeploymentGateEvaluationEntity(
                principal.getOrganizationId(), cand.getProjectId(), cand.getId(), eval.runEntity().getId(),
                ENGINE_VERSION, decision, eligible, blockViol, reviewReq, advisories, unknownCount,
                toJson(eval.appliedExceptionIds()), toJson(recommendedFixes),
                SecretRedactor.redactText(explanation.toString()), now
        ));

        Instant validUntil = now.plus(DECISION_VALIDITY_HOURS, ChronoUnit.HOURS);
        Instant boundedValidUntil = computeBoundedValidUntil(principal.getOrganizationId(), validUntil, eval.appliedExceptionIds());

        // Supersede previous VALID decisions for same candidate cleanly as STALE (keeping historical outcome immutable)
        for (DeploymentGateDecisionEntity old : gateDecisionRepository
                .findAllByCandidateIdAndOrganizationIdOrderByDecidedAtDesc(cand.getId(), principal.getOrganizationId())) {
            if (old.getValidityStatus() == DecisionValidityStatus.VALID) {
                old.setValidityStatus(DecisionValidityStatus.STALE);
                old.setEligible(false);
                old.setInvalidationReason("Superseded by newer gate evaluation " + gateEval.getId());
                old.setUpdatedAt(now);
                gateDecisionRepository.save(old);
                decisionHistoryRepository.save(new DeploymentDecisionHistoryEntity(
                        old.getId(), principal.getOrganizationId(), DecisionValidityStatus.VALID.name(),
                        DecisionValidityStatus.STALE.name(), principal.getEmail(), "Superseded by reevaluation", now
                ));
            }
        }

        DeploymentGateDecisionEntity gateDecision = gateDecisionRepository.save(new DeploymentGateDecisionEntity(
                principal.getOrganizationId(), cand.getProjectId(), cand.getId(), gateEval.getId(),
                decision, eligible, DecisionValidityStatus.VALID, null, verIdsJson, boundedValidUntil, now
        ));

        decisionHistoryRepository.save(new DeploymentDecisionHistoryEntity(
                gateDecision.getId(), principal.getOrganizationId(), null, DecisionValidityStatus.VALID.name(),
                principal.getEmail(), "Gate evaluated: " + decision, now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), gateDecision.getId(),
                "DEPLOYMENT_GATE_EVALUATED", "/api/v1/deployment-candidates/" + cand.getId() + "/evaluate",
                cand.getSourceLabel(), AuditResult.SUCCESS, clientIp,
                Map.of("decision", decision.name(), "eligible", eligible, "environment", cand.getEnvironment())
        );

        var evalDto = evaluationService.toSummaryDto(eval.runEntity());
        return toDecisionDto(gateDecision, gateEval, cand, evalDto.evidenceStatus(), eval.appliedExceptionIds(), recommendedFixes, evalDto.rules());
    }

    @Transactional
    public PolicyDtos.DeploymentGateDecisionDto evaluateLatestForProject(
            DeployShieldPrincipal principal,
            UUID projectId,
            PolicyDtos.EvaluateCandidateRequest req,
            String clientIp
    ) {
        projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        DeploymentCandidateEntity cand = candidateService.createCandidate(
                principal, projectId,
                new PolicyDtos.CreateCandidateRequest(
                        req != null ? req.scanId() : null,
                        req != null ? req.environment() : null,
                        req != null ? req.gitCommitSha() : null,
                        req != null ? req.imageDigest() : null
                ));
        return evaluateCandidate(principal, cand.getId(), req, clientIp);
    }

    @Transactional
    public PolicyDtos.DeploymentGateDecisionDto getCurrentEligibility(
            DeployShieldPrincipal principal,
            UUID candidateId
    ) {
        DeploymentCandidateEntity cand = candidateRepository.findByIdAndOrganizationId(candidateId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Deployment candidate not found."));

        DeploymentGateDecisionEntity dec = gateDecisionRepository
                .findAllByCandidateIdAndOrganizationIdOrderByDecidedAtDesc(candidateId, principal.getOrganizationId())
                .stream().findFirst()
                .orElseThrow(() -> new ResourceNotFoundException("No gate decision recorded for deployment candidate."));

        final UUID targetGateEvalId = dec.getGateEvaluationId();
        DeploymentGateEvaluationEntity gateEval = gateEvalRepository
                .findAllByCandidateIdAndOrganizationIdOrderByEvaluatedAtDesc(candidateId, principal.getOrganizationId())
                .stream().filter(g -> g.getId().equals(targetGateEvalId)).findFirst()
                .orElseThrow(() -> new ResourceNotFoundException("Gate evaluation record missing."));

        List<String> appliedEx = parseList(gateEval.getAppliedExceptionsJson());
        dec = decisionService.verifyFreshnessAndInvalidateIfStale(dec, cand, appliedEx, principal.getEmail());

        var evalSummary = evaluationService.getEvaluationDetail(principal.getOrganizationId(), gateEval.getEvaluationRunId());
        return toDecisionDto(dec, gateEval, cand, evalSummary.evidenceStatus(), appliedEx,
                parseList(gateEval.getRecommendedActionsJson()), evalSummary.rules());
    }

    @Transactional
    public List<PolicyDtos.DeploymentGateDecisionDto> listProjectDecisions(
            DeployShieldPrincipal principal,
            UUID projectId
    ) {
        projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        List<DeploymentGateDecisionEntity> decisions = gateDecisionRepository
                .findAllByProjectIdAndOrganizationIdOrderByDecidedAtDesc(projectId, principal.getOrganizationId());
        List<DeploymentGateEvaluationEntity> evals = gateEvalRepository
                .findAllByProjectIdAndOrganizationIdOrderByEvaluatedAtDesc(projectId, principal.getOrganizationId());
        Map<UUID, DeploymentGateEvaluationEntity> evalById = new java.util.HashMap<>();
        evals.forEach(e -> evalById.put(e.getId(), e));

        List<PolicyDtos.DeploymentGateDecisionDto> out = new ArrayList<>();
        for (var dec : decisions) {
            var cand = candidateRepository.findByIdAndOrganizationId(dec.getCandidateId(), principal.getOrganizationId()).orElse(null);
            var ge = evalById.get(dec.getGateEvaluationId());
            if (cand == null || ge == null) continue;
            List<String> appliedEx = parseList(ge.getAppliedExceptionsJson());
            dec = decisionService.verifyFreshnessAndInvalidateIfStale(dec, cand, appliedEx, principal.getEmail());
            var evalSummary = evaluationService.getEvaluationDetail(principal.getOrganizationId(), ge.getEvaluationRunId());
            out.add(toDecisionDto(dec, ge, cand, evalSummary.evidenceStatus(), appliedEx,
                    parseList(ge.getRecommendedActionsJson()), evalSummary.rules()));
        }
        return out;
    }

    private Instant computeBoundedValidUntil(UUID orgId, Instant baseValidUntil, List<String> exceptionIds) {
        Instant min = baseValidUntil;
        for (String idStr : exceptionIds) {
            try {
                var ex = exceptionRepository.findByIdAndOrganizationId(UUID.fromString(idStr), orgId).orElse(null);
                if (ex != null && ex.getExpiresAt().isBefore(min)) {
                    min = ex.getExpiresAt();
                }
            } catch (Exception ignored) {
            }
        }
        return min;
    }

    private List<String> collectRemediationActions(
            UUID orgId, UUID projectId, UUID scanId, List<PolicyViolationEvidenceEntity> violations
    ) {
        if (scanId == null || violations.isEmpty()) return List.of();
        Set<UUID> violatedFindings = new LinkedHashSet<>();
        for (var v : violations) {
            if (v.getFindingId() != null) violatedFindings.add(v.getFindingId());
        }
        if (violatedFindings.isEmpty()) return List.of();
        List<RemediationRecommendationEntity> recs = remediationRepository
                .findAllByProjectIdAndOrganizationIdAndScanIdOrderByPriorityRankAsc(projectId, orgId, scanId);
        List<String> actions = new ArrayList<>();
        for (var r : recs) {
            if (violatedFindings.contains(r.getFindingId())) {
                actions.add(SecretRedactor.redactText("#" + r.getPriorityRank() + " [" + r.getRuleCode() + "] " + r.getTitle()));
                if (actions.size() >= 10) break;
            }
        }
        return actions;
    }

    private PolicyDtos.DeploymentGateDecisionDto toDecisionDto(
            DeploymentGateDecisionEntity dec,
            DeploymentGateEvaluationEntity ge,
            DeploymentCandidateEntity cand,
            String evidenceStatus,
            List<String> appliedEx,
            List<String> recActions,
            List<PolicyDtos.EvaluatedRuleDto> rules
    ) {
        boolean currentEligible = dec.getDecision() == GateDecisionType.PASS
                && dec.getValidityStatus() == DecisionValidityStatus.VALID
                && dec.isEligible();
        return new PolicyDtos.DeploymentGateDecisionDto(
                dec.getId().toString(), ge.getId().toString(), ge.getEvaluationRunId().toString(),
                cand.getId().toString(), cand.getProjectId().toString(),
                cand.getSourceId() != null ? cand.getSourceId().toString() : null,
                cand.getSourceLabel(), cand.getSourceChecksum(), cand.getArtifactType(),
                cand.getImageDigest(), cand.getEnvironment(), cand.getScanId().toString(),
                dec.getDecision().name(), currentEligible, dec.getValidityStatus().name(),
                dec.getInvalidationReason(), ge.getEngineVersion(), evidenceStatus,
                ge.getBlockingViolationCount(), ge.getReviewRequirementCount(),
                ge.getAdvisoryCount(), ge.getUnknownEvidenceCount(),
                parseList(dec.getPolicyVersionsJson()), appliedEx, recActions,
                ge.getExplanation(), ge.getEvaluatedAt().toString(), dec.getValidUntil().toString(),
                rules
        );
    }

    private String toJson(Object val) {
        try { return objectMapper.writeValueAsString(val); }
        catch (Exception e) { return "[]"; }
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new TypeReference<List<String>>() {}); }
        catch (Exception e) { return List.of(); }
    }
}
