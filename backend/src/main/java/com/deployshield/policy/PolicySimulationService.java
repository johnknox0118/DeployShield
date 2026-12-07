package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ResourceNotFoundException;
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
 * Isolated dry-run Phase 8 policy simulation engine.
 * Never activates policies automatically, mutates historical baseline evaluations, or authorizes deployment.
 */
@Service
public class PolicySimulationService {

    private final ProjectRepository projectRepository;
    private final SecurityPolicyRepository policyRepository;
    private final SecurityPolicyVersionRepository versionRepository;
    private final SecurityPolicyRuleRepository ruleRepository;
    private final PolicyRuleRegistry ruleRegistry;
    private final PolicyValidationService validationService;
    private final PolicyEvidenceCollector evidenceCollector;
    private final PolicyEvaluationService evaluationService;
    private final PolicySimulationRunRepository simulationRepository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public PolicySimulationService(
            ProjectRepository projectRepository,
            SecurityPolicyRepository policyRepository,
            SecurityPolicyVersionRepository versionRepository,
            SecurityPolicyRuleRepository ruleRepository,
            PolicyRuleRegistry ruleRegistry,
            PolicyValidationService validationService,
            PolicyEvidenceCollector evidenceCollector,
            PolicyEvaluationService evaluationService,
            PolicySimulationRunRepository simulationRepository,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
        this.ruleRepository = ruleRepository;
        this.ruleRegistry = ruleRegistry;
        this.validationService = validationService;
        this.evidenceCollector = evidenceCollector;
        this.evaluationService = evaluationService;
        this.simulationRepository = simulationRepository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.PolicySimulationResultDto simulate(
            DeployShieldPrincipal principal,
            UUID projectId,
            PolicyDtos.PolicySimulationRequest req,
            String clientIp
    ) {
        projectRepository.findByIdAndOrganizationId(projectId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Project not found."));
        String env = SecurityPolicyService.normalizeEnvScope(req != null && req.environment() != null ? req.environment() : "PRODUCTION");
        if ("ALL".equals(env)) env = "PRODUCTION";

        var collected = evidenceCollector.collect(
                principal.getOrganizationId(), projectId, req != null ? req.scanId() : null, env, null, 168);
        if (collected.scan() == null) {
            throw new BadRequestException("NO_SCAN_FOR_SIMULATION", "A completed scan is required to simulate policies.");
        }

        List<PolicyPrecedenceResolver.EffectiveRuleBinding> simBindings = resolveDraftBindings(principal.getOrganizationId(), projectId, env, req);
        Instant now = clock.instant();
        var simMem = evaluationService.evaluateBindingsInMemory(
                principal.getOrganizationId(), projectId, null, simBindings, collected, false, now);

        GateDecisionType simDecision = computeOutcome(simBindings.size(), simMem);

        GateDecisionType baseDecision = null;
        if (req != null && req.baselineVersionId() != null) {
            SecurityPolicyVersionEntity baseVer = versionRepository.findByIdAndOrganizationId(req.baselineVersionId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Baseline policy version not found."));
            SecurityPolicyEntity pol = policyRepository.findByIdAndOrganizationId(baseVer.getPolicyId(), principal.getOrganizationId())
                    .orElseThrow(() -> new ResourceNotFoundException("Baseline policy not found."));
            List<PolicyPrecedenceResolver.EffectiveRuleBinding> baseBindings = ruleRepository
                    .findAllByPolicyVersionIdOrderByRuleOrderAsc(baseVer.getId()).stream()
                    .map(r -> new PolicyPrecedenceResolver.EffectiveRuleBinding(pol, baseVer, r)).toList();
            var baseMem = evaluationService.evaluateBindingsInMemory(
                    principal.getOrganizationId(), projectId, null, baseBindings, collected, false, now);
            baseDecision = computeOutcome(baseBindings.size(), baseMem);
        }

        List<Map<String, Object>> comparisons = new ArrayList<>();
        for (var ex : simMem.executions()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleCode", ex.rule().getRuleCode());
            row.put("ruleName", ex.rule().getName());
            row.put("outcome", ex.rawResult().outcome().name());
            row.put("observedValue", ex.rawResult().observedValue());
            row.put("requiredValue", ex.rawResult().requiredValue());
            row.put("explanation", ex.rawResult().explanation());
            comparisons.add(row);
        }

        String limitations = "Non-authoritative simulation run: does not activate policies or grant deployment eligibility.";
        PolicySimulationRunEntity saved = simulationRepository.save(new PolicySimulationRunEntity(
                principal.getOrganizationId(), projectId, collected.scan().getId(),
                req != null ? req.policyId() : null, req != null ? req.draftVersionId() : null,
                req != null ? req.baselineVersionId() : null, env, simDecision, baseDecision,
                simMem.violated(), simMem.unknown(), simMem.satisfied(), toJson(comparisons),
                limitations, principal.getEmail(), now
        ));

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), saved.getId(),
                "POLICY_SIMULATED", "/api/v1/projects/" + projectId + "/policy-simulations", env,
                AuditResult.SUCCESS, clientIp, Map.of("simulatedDecision", simDecision.name())
        );

        return new PolicyDtos.PolicySimulationResultDto(
                saved.getId().toString(), projectId.toString(), collected.scan().getId().toString(),
                env, simDecision.name(), baseDecision != null ? baseDecision.name() : null,
                false, simMem.violated(), simMem.unknown(), simMem.satisfied(),
                limitations, comparisons, principal.getEmail(), now.toString()
        );
    }

    private List<PolicyPrecedenceResolver.EffectiveRuleBinding> resolveDraftBindings(
            UUID orgId, UUID projectId, String env, PolicyDtos.PolicySimulationRequest req
    ) {
        if (req != null && req.adHocRules() != null && !req.adHocRules().isEmpty()) {
            validationService.validateAndSerializeRules(req.adHocRules());
            SecurityPolicyEntity tempPol = new SecurityPolicyEntity(
                    orgId, projectId, "adhoc-sim", "Draft Simulation", "Non-authoritative",
                    PolicyScope.PROJECT, env, PolicyEnforcementMode.ENFORCE, PolicyStatus.DRAFT,
                    true, null, "sim", clock.instant());
            SecurityPolicyVersionEntity tempVer = new SecurityPolicyVersionEntity(
                    orgId, tempPol.getId(), 1, "draft-sim", PolicyStatus.DRAFT, "Simulation", "[]", "0", null, "sim", clock.instant());
            List<PolicyPrecedenceResolver.EffectiveRuleBinding> out = new ArrayList<>();
            for (int i = 0; i < req.adHocRules().size(); i++) {
                var spec = req.adHocRules().get(i);
                var def = ruleRegistry.getRequired(spec.ruleType());
                SecurityPolicyRuleEntity rule = new SecurityPolicyRuleEntity(
                        orgId, tempVer.getId(), i + 1,
                        spec.ruleCode() != null ? spec.ruleCode() : def.defaultRuleCode(),
                        spec.ruleType(), spec.name() != null ? spec.name() : def.title(),
                        spec.category() != null ? spec.category() : def.category(),
                        spec.operator(), toJson(spec.thresholdValue()), toJson(def.requiredEvidence()),
                        def.evaluationScope(), def.defaultSeverity(),
                        spec.enforcementMode() != null ? spec.enforcementMode() : PolicyEnforcementMode.ENFORCE,
                        spec.missingEvidenceBehavior() != null ? spec.missingEvidenceBehavior() : def.defaultMissingBehavior(),
                        def.defaultExceptionEligible(), def.title(), toJson(def.standardsRefs())
                );
                out.add(new PolicyPrecedenceResolver.EffectiveRuleBinding(tempPol, tempVer, rule));
            }
            return out;
        }
        if (req != null && req.draftVersionId() != null) {
            SecurityPolicyVersionEntity ver = versionRepository.findByIdAndOrganizationId(req.draftVersionId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Draft policy version not found."));
            SecurityPolicyEntity pol = policyRepository.findByIdAndOrganizationId(ver.getPolicyId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Policy not found."));
            return ruleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(ver.getId()).stream()
                    .map(r -> new PolicyPrecedenceResolver.EffectiveRuleBinding(pol, ver, r)).toList();
        }
        throw new BadRequestException("MISSING_SIMULATION_INPUT", "Provide either draftVersionId or adHocRules to simulate.");
    }

    private static GateDecisionType computeOutcome(int totalRules, PolicyEvaluationService.InMemoryEvaluation mem) {
        if (totalRules == 0) return GateDecisionType.REVIEW_REQUIRED;
        if (mem.blockingViolations() > 0) return GateDecisionType.BLOCK;
        if (mem.reviewRequirements() > 0 || mem.unknownBlockingOrReview() > 0 || mem.errors() > 0) return GateDecisionType.REVIEW_REQUIRED;
        return GateDecisionType.PASS;
    }

    private String toJson(Object val) {
        try { return objectMapper.writeValueAsString(val); }
        catch (Exception e) { return "[]"; }
    }
}
