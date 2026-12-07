package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.finding.SecretRedactor;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates an effective Phase 8 security policy set against canonical Phases 3-7 evidence
 * under strict execution time bounds, zero expression injection, and explicit UNKNOWN/ERROR tracking.
 */
@Service
public class PolicyEvaluationService {

    public static final String ENGINE_VERSION = "gate-v1.0";
    public static final long MAX_EVALUATION_MS = 2500L;

    public record EvaluatedRuleExecution(
            SecurityPolicyEntity policy,
            SecurityPolicyVersionEntity version,
            SecurityPolicyRuleEntity rule,
            RuleEvaluationResult rawResult,
            boolean exceptionApplied,
            UUID appliedExceptionId,
            boolean blocksDeployment,
            boolean requiresReview,
            boolean advisoryFlag
    ) {}

    public record FullEvaluationOutcome(
            PolicyEvaluationRunEntity runEntity,
            List<PolicyRuleResultEntity> ruleEntities,
            List<PolicyViolationEvidenceEntity> violationEntities,
            List<EvaluatedRuleExecution> executions,
            List<String> policyVersionIds,
            List<String> appliedExceptionIds,
            int blockingViolations,
            int reviewRequirements,
            int advisories,
            int unknownBlockingOrReviewCount
    ) {}

    private final ProjectRepository projectRepository;
    private final PolicyScopeResolver scopeResolver;
    private final PolicyPrecedenceResolver precedenceResolver;
    private final PolicyEvidenceCollector evidenceCollector;
    private final EvidenceCompletenessEvaluator freshnessEvaluator;
    private final VulnerabilityPolicyEvaluator vulnEvaluator;
    private final ConfigurationPolicyEvaluator configEvaluator;
    private final SecretPolicyEvaluator secretEvaluator;
    private final SupplyChainPolicyEvaluator supplyChainEvaluator;
    private final ContextualRiskPolicyEvaluator riskEvaluator;
    private final SecurityGraphPolicyEvaluator graphEvaluator;
    private final PolicyExceptionService exceptionService;
    private final PolicyEvaluationRunRepository evalRunRepository;
    private final PolicyRuleResultRepository ruleResultRepository;
    private final PolicyViolationEvidenceRepository violationEvidenceRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public PolicyEvaluationService(
            ProjectRepository projectRepository,
            PolicyScopeResolver scopeResolver,
            PolicyPrecedenceResolver precedenceResolver,
            PolicyEvidenceCollector evidenceCollector,
            EvidenceCompletenessEvaluator freshnessEvaluator,
            VulnerabilityPolicyEvaluator vulnEvaluator,
            ConfigurationPolicyEvaluator configEvaluator,
            SecretPolicyEvaluator secretEvaluator,
            SupplyChainPolicyEvaluator supplyChainEvaluator,
            ContextualRiskPolicyEvaluator riskEvaluator,
            SecurityGraphPolicyEvaluator graphEvaluator,
            PolicyExceptionService exceptionService,
            PolicyEvaluationRunRepository evalRunRepository,
            PolicyRuleResultRepository ruleResultRepository,
            PolicyViolationEvidenceRepository violationEvidenceRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.projectRepository = projectRepository;
        this.scopeResolver = scopeResolver;
        this.precedenceResolver = precedenceResolver;
        this.evidenceCollector = evidenceCollector;
        this.freshnessEvaluator = freshnessEvaluator;
        this.vulnEvaluator = vulnEvaluator;
        this.configEvaluator = configEvaluator;
        this.secretEvaluator = secretEvaluator;
        this.supplyChainEvaluator = supplyChainEvaluator;
        this.riskEvaluator = riskEvaluator;
        this.graphEvaluator = graphEvaluator;
        this.exceptionService = exceptionService;
        this.evalRunRepository = evalRunRepository;
        this.ruleResultRepository = ruleResultRepository;
        this.violationEvidenceRepository = violationEvidenceRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public FullEvaluationOutcome evaluateAndPersist(
            DeployShieldPrincipal principal,
            UUID projectId,
            UUID candidateId,
            UUID scanId,
            String environment,
            String expectedSourceChecksum,
            int maxScanAgeHours,
            boolean checkExceptions,
            String clientIp
    ) {
        UUID orgId = principal.getOrganizationId();
        projectRepository.findByIdAndOrganizationId(projectId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));

        var scoped = scopeResolver.resolveActivePolicies(orgId, projectId, environment);
        var plan = precedenceResolver.resolve(scoped);
        List<String> verIds = precedenceResolver.activeVersionIds(scoped);

        var collected = evidenceCollector.collect(orgId, projectId, scanId, environment, expectedSourceChecksum, maxScanAgeHours);
        Instant now = clock.instant();

        InMemoryEvaluation mem = evaluateBindingsInMemory(
                orgId, projectId, candidateId, plan.effectiveRules(), collected, checkExceptions, now);

        PolicyEvaluationRunEntity runEntity = evalRunRepository.save(new PolicyEvaluationRunEntity(
                orgId, projectId, candidateId,
                collected.scan() != null ? collected.scan().getId() : scanId,
                environment, ENGINE_VERSION, collected.freshnessState(),
                toJson(verIds), toJson(collected.toSummaryMap()),
                mem.ruleEntities.size(), mem.satisfied, mem.violated, mem.unknown,
                mem.notApplicable, mem.errors, mem.advisories, mem.truncated, mem.durationMs,
                principal.getEmail(), now
        ));

        // Update FK on rule result entities with saved run ID
        List<PolicyRuleResultEntity> boundRuleEntities = new ArrayList<>(mem.ruleEntities.size());
        for (PolicyRuleResultEntity r : mem.ruleEntities) {
            boundRuleEntities.add(new PolicyRuleResultEntity(
                    r.getId(), runEntity.getId(), orgId, r.getPolicyId(), r.getPolicyVersionId(),
                    r.getRuleId(), r.getRuleCode(), r.getRuleType(), r.getRuleName(),
                    r.getCategory(), r.getEnforcementMode(), r.getOutcome(), r.getOperator(),
                    r.getObservedValue(), r.getRequiredValue(), r.getMissingEvidence(),
                    r.isExceptionEligible(), r.isExceptionApplied(), r.getAppliedExceptionId(),
                    r.getExplanation(), r.getStandardsRefsJson()
            ));
        }
        ruleResultRepository.saveAll(boundRuleEntities);
        if (!mem.violationEntities.isEmpty()) {
            violationEvidenceRepository.saveAll(mem.violationEntities);
        }

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), runEntity.getId(),
                "POLICY_EVALUATED", "/api/v1/projects/" + projectId + "/policy-evaluations", environment,
                AuditResult.SUCCESS, clientIp,
                Map.of("totalRules", mem.ruleEntities.size(), "violated", mem.violated, "unknown", mem.unknown)
        );

        return new FullEvaluationOutcome(
                runEntity, boundRuleEntities, mem.violationEntities, mem.executions,
                verIds, mem.appliedExceptionIds, mem.blockingViolations,
                mem.reviewRequirements, mem.advisories, mem.unknownBlockingOrReview
        );
    }

    public record InMemoryEvaluation(
            List<PolicyRuleResultEntity> ruleEntities,
            List<PolicyViolationEvidenceEntity> violationEntities,
            List<EvaluatedRuleExecution> executions,
            List<String> appliedExceptionIds,
            int satisfied,
            int violated,
            int unknown,
            int notApplicable,
            int errors,
            int advisories,
            int blockingViolations,
            int reviewRequirements,
            int unknownBlockingOrReview,
            boolean truncated,
            long durationMs
    ) {}

    public InMemoryEvaluation evaluateBindingsInMemory(
            UUID orgId,
            UUID projectId,
            UUID candidateId,
            List<PolicyPrecedenceResolver.EffectiveRuleBinding> bindings,
            PolicyEvidenceCollector.CollectedEvidence ev,
            boolean checkExceptions,
            Instant now
    ) {
        long t0 = System.nanoTime();
        long deadlineNs = t0 + (MAX_EVALUATION_MS * 1_000_000L);

        List<PolicyRuleResultEntity> ruleEntities = new ArrayList<>();
        List<PolicyViolationEvidenceEntity> violEntities = new ArrayList<>();
        List<EvaluatedRuleExecution> execs = new ArrayList<>();
        List<String> appliedExIds = new ArrayList<>();

        int satisfied = 0, violated = 0, unknown = 0, notApplicable = 0, errors = 0, advisories = 0;
        int blockingViol = 0, reviewReq = 0, unknownBlockOrRev = 0;
        boolean truncated = false;

        for (PolicyPrecedenceResolver.EffectiveRuleBinding b : bindings) {
            if (System.nanoTime() > deadlineNs) {
                truncated = true;
                errors++;
                reviewReq++;
                UUID errId = UUID.randomUUID();
                ruleEntities.add(new PolicyRuleResultEntity(
                        errId, UUID.randomUUID(), orgId, b.policy().getId(), b.version().getId(),
                        b.rule().getId(), b.rule().getRuleCode(), b.rule().getRuleType(), b.rule().getName(),
                        b.rule().getCategory(), b.rule().getEnforcementMode(), PolicyRuleOutcome.EVALUATION_ERROR,
                        b.rule().getOperator(), "TIMEOUT", b.rule().getThresholdJson(), "EVALUATION_BUDGET",
                        b.rule().isExceptionEligible(), false, null,
                        "Evaluation halted after exceeding " + MAX_EVALUATION_MS + "ms resource cap.",
                        b.rule().getStandardsRefsJson()
                ));
                break;
            }

            SecurityPolicyRuleEntity r = b.rule();
            RuleEvaluationResult res;
            try {
                res = dispatchEvaluate(r, ev);
            } catch (Exception ex) {
                res = new RuleEvaluationResult(
                        PolicyRuleOutcome.EVALUATION_ERROR, "ERROR", r.getThresholdJson(),
                        "EVALUATOR_RUNTIME", "Rule evaluator raised error: " + ex.getMessage(), List.of()
                );
            }

            boolean excApplied = false;
            UUID excId = null;
            if (checkExceptions && res.outcome() == PolicyRuleOutcome.VIOLATED && r.isExceptionEligible()) {
                PolicyExceptionEntity exc = exceptionService.findValidActiveException(
                        orgId, projectId, r.getRuleCode(), r.getRuleType(), candidateId, now);
                if (exc != null) {
                    excApplied = true;
                    excId = exc.getId();
                    if (!appliedExIds.contains(excId.toString())) {
                        appliedExIds.add(excId.toString());
                    }
                }
            }

            boolean isEnforce = r.getEnforcementMode() == PolicyEnforcementMode.ENFORCE;
            boolean blocks = false;
            boolean needsReview = false;
            boolean isAdvisory = false;

            switch (res.outcome()) {
                case SATISFIED -> satisfied++;
                case NOT_APPLICABLE -> notApplicable++;
                case VIOLATED -> {
                    violated++;
                    if (isEnforce && !excApplied) {
                        blocks = true;
                        blockingViol++;
                    } else if (!isEnforce || excApplied) {
                        isAdvisory = true;
                        advisories++;
                    }
                }
                case UNKNOWN -> {
                    unknown++;
                    if (isEnforce) {
                        switch (r.getMissingEvidenceBehavior()) {
                            case BLOCK -> {
                                blocks = true;
                                blockingViol++;
                                unknownBlockOrRev++;
                            }
                            case REVIEW_REQUIRED -> {
                                needsReview = true;
                                reviewReq++;
                                unknownBlockOrRev++;
                            }
                            case ALLOW_WITH_WARNING -> {
                                isAdvisory = true;
                                advisories++;
                            }
                        }
                    } else {
                        isAdvisory = true;
                        advisories++;
                    }
                }
                case EVALUATION_ERROR -> {
                    errors++;
                    if (isEnforce) {
                        needsReview = true;
                        reviewReq++;
                    }
                }
            }

            String safeExpl = SecretRedactor.redactText(res.explanation())
                    + (excApplied ? " [Active temporary exception applied: " + excId + "]" : "");

            UUID rrId = UUID.randomUUID();
            ruleEntities.add(new PolicyRuleResultEntity(
                    rrId, UUID.randomUUID(), orgId, b.policy().getId(), b.version().getId(),
                    r.getId(), r.getRuleCode(), r.getRuleType(), r.getName(), r.getCategory(),
                    r.getEnforcementMode(), res.outcome(), r.getOperator(),
                    res.observedValue(), res.requiredValue(), res.missingEvidence(),
                    r.isExceptionEligible(), excApplied, excId, safeExpl, r.getStandardsRefsJson()
            ));

            for (var item : res.evidenceItems()) {
                violEntities.add(new PolicyViolationEvidenceEntity(
                        rrId, orgId, item.evidenceKind(), item.findingId(),
                        item.sourceFile(), item.lineStart(), item.certainty(),
                        SecretRedactor.redactText(item.summary())
                ));
            }

            execs.add(new EvaluatedRuleExecution(b.policy(), b.version(), r, res, excApplied, excId, blocks, needsReview, isAdvisory));
        }

        long durMs = Math.max(0L, (System.nanoTime() - t0) / 1_000_000L);
        return new InMemoryEvaluation(
                ruleEntities, violEntities, execs, appliedExIds,
                satisfied, violated, unknown, notApplicable, errors, advisories,
                blockingViol, reviewReq, unknownBlockOrRev, truncated, durMs
        );
    }

    private RuleEvaluationResult dispatchEvaluate(SecurityPolicyRuleEntity rule, PolicyEvidenceCollector.CollectedEvidence ev) {
        return switch (rule.getCategory()) {
            case VULNERABILITY -> vulnEvaluator.evaluate(rule, ev);
            case CONFIGURATION -> configEvaluator.evaluate(rule, ev);
            case SECRET -> secretEvaluator.evaluate(rule, ev);
            case SUPPLY_CHAIN -> supplyChainEvaluator.evaluate(rule, ev);
            case CONTEXTUAL_RISK -> riskEvaluator.evaluate(rule, ev);
            case SECURITY_GRAPH -> graphEvaluator.evaluate(rule, ev);
            case FRESHNESS -> freshnessEvaluator.evaluate(rule, ev);
        };
    }

    @Transactional(readOnly = true)
    public PolicyDtos.PolicyEvaluationSummaryDto getEvaluationDetail(UUID organizationId, UUID evaluationId) {
        PolicyEvaluationRunEntity run = evalRunRepository.findByIdAndOrganizationId(evaluationId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Policy evaluation run not found."));
        return toSummaryDto(run);
    }

    @Transactional(readOnly = true)
    public List<PolicyDtos.PolicyEvaluationSummaryDto> listProjectEvaluations(UUID organizationId, UUID projectId) {
        projectRepository.findByIdAndOrganizationId(projectId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        return evalRunRepository.findAllByProjectIdAndOrganizationIdOrderByEvaluatedAtDesc(projectId, organizationId).stream()
                .map(this::toSummaryDto)
                .toList();
    }

    public PolicyDtos.PolicyEvaluationSummaryDto toSummaryDto(PolicyEvaluationRunEntity run) {
        List<PolicyRuleResultEntity> rules = ruleResultRepository.findAllByEvaluationRunIdOrderByRuleCodeAsc(run.getId());
        List<UUID> ruleIds = rules.stream().map(PolicyRuleResultEntity::getId).toList();
        Map<UUID, List<PolicyViolationEvidenceEntity>> evByRule = new LinkedHashMap<>();
        if (!ruleIds.isEmpty()) {
            for (var v : violationEvidenceRepository.findAllByRuleResultIdIn(ruleIds)) {
                evByRule.computeIfAbsent(v.getRuleResultId(), k -> new ArrayList<>()).add(v);
            }
        }
        List<PolicyDtos.EvaluatedRuleDto> ruleDtos = rules.stream().map(r -> {
            List<PolicyDtos.ViolationEvidenceDto> vDtos = evByRule.getOrDefault(r.getId(), List.of()).stream()
                    .map(v -> new PolicyDtos.ViolationEvidenceDto(
                            v.getEvidenceKind(),
                            v.getFindingId() != null ? v.getFindingId().toString() : null,
                            v.getSourceFile(), v.getLineStart(), v.getCertainty(), v.getSummary()
                    )).toList();
            return new PolicyDtos.EvaluatedRuleDto(
                    r.getId().toString(), r.getPolicyId().toString(), r.getPolicyVersionId().toString(),
                    r.getRuleCode(), r.getRuleType(), r.getRuleName(), r.getCategory().name(),
                    r.getEnforcementMode().name(), r.getOutcome().name(), r.getOperator().name(),
                    r.getObservedValue(), r.getRequiredValue(), r.getMissingEvidence(),
                    r.isExceptionEligible(), r.isExceptionApplied(),
                    r.getAppliedExceptionId() != null ? r.getAppliedExceptionId().toString() : null,
                    r.getExplanation(), parseList(r.getStandardsRefsJson()), vDtos
            );
        }).toList();

        return new PolicyDtos.PolicyEvaluationSummaryDto(
                run.getId().toString(), run.getProjectId().toString(),
                run.getCandidateId() != null ? run.getCandidateId().toString() : null,
                run.getScanId() != null ? run.getScanId().toString() : null,
                run.getEnvironment(), run.getEngineVersion(), run.getEvidenceStatus().name(),
                run.getTotalRules(), run.getSatisfiedCount(), run.getViolatedCount(),
                run.getUnknownCount(), run.getNotApplicableCount(), run.getErrorCount(),
                run.getAdvisoryCount(), run.isTruncatedEvaluation(), run.getEvaluationMs(),
                run.getEvaluatedByEmail(), run.getEvaluatedAt().toString(),
                parseList(run.getPolicyVersionsJson()), parseMap(run.getEvidenceSnapshotJson()),
                ruleDtos
        );
    }

    private String toJson(Object val) {
        try { return objectMapper.writeValueAsString(val); }
        catch (Exception e) { return "[]"; }
    }

    private List<String> parseList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try { return objectMapper.readValue(json, new com.fasterxml.jackson.core.type.TypeReference<List<String>>() {}); }
        catch (Exception e) { return List.of(); }
    }

    private Map<String, Object> parseMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try { return objectMapper.readValue(json, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {}); }
        catch (Exception e) { return Map.of(); }
    }
}
