package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.deployshield.project.ProjectRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages Phase 8 security policy headers, organization/project assignments,
 * lifecycle transitions (DRAFT -> ACTIVE -> INACTIVE -> ARCHIVED), and audit events.
 */
@Service
public class SecurityPolicyService {

    private final SecurityPolicyRepository policyRepository;
    private final SecurityPolicyVersionRepository versionRepository;
    private final SecurityPolicyRuleRepository ruleRepository;
    private final SecurityPolicyAssignmentRepository assignmentRepository;
    private final ProjectRepository projectRepository;
    private final PolicyRuleRegistry ruleRegistry;
    private final PolicyValidationService validationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public SecurityPolicyService(
            SecurityPolicyRepository policyRepository,
            SecurityPolicyVersionRepository versionRepository,
            SecurityPolicyRuleRepository ruleRepository,
            SecurityPolicyAssignmentRepository assignmentRepository,
            ProjectRepository projectRepository,
            PolicyRuleRegistry ruleRegistry,
            PolicyValidationService validationService,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
        this.ruleRepository = ruleRepository;
        this.assignmentRepository = assignmentRepository;
        this.projectRepository = projectRepository;
        this.ruleRegistry = ruleRegistry;
        this.validationService = validationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.SecurityPolicyDto createPolicy(
            DeployShieldPrincipal principal,
            PolicyDtos.CreatePolicyRequest req,
            String clientIp
    ) {
        if (req == null) {
            throw new BadRequestException("INVALID_POLICY", "Policy creation payload is required.");
        }
        String key = req.policyKey() != null ? req.policyKey().trim().toLowerCase(Locale.ROOT) : "";
        validationService.validatePolicyHeader(key, req.name(), req.scope());

        UUID orgId = principal.getOrganizationId();
        if (policyRepository.existsByOrganizationIdAndPolicyKey(orgId, key)) {
            throw new ConflictException("POLICY_KEY_EXISTS", "A policy with key '" + key + "' already exists in this organization.");
        }

        UUID projId = null;
        if (req.scope() == PolicyScope.PROJECT) {
            if (req.projectId() == null) {
                throw new BadRequestException("MISSING_PROJECT_ID", "Project-scoped policy requires projectId.");
            }
            projectRepository.findByIdAndOrganizationId(req.projectId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found in organization."));
            projId = req.projectId();
        } else if (req.projectId() != null) {
            projectRepository.findByIdAndOrganizationId(req.projectId(), orgId)
                    .orElseThrow(() -> new ResourceNotFoundException("Project not found in organization."));
            projId = req.projectId();
        }

        String payloadJson = validationService.validateAndSerializeRules(req.rules());
        Instant now = clock.instant();
        String envScope = normalizeEnvScope(req.environmentScope());
        PolicyEnforcementMode mode = req.enforcementMode() != null ? req.enforcementMode() : PolicyEnforcementMode.ENFORCE;
        boolean mandatory = req.mandatory() == null || req.mandatory();

        SecurityPolicyEntity policy = policyRepository.save(new SecurityPolicyEntity(
                orgId, projId, key, req.name().trim(), req.description(),
                req.scope(), envScope, mode, PolicyStatus.DRAFT, mandatory,
                principal.getUserId(), principal.getEmail(), now
        ));

        SecurityPolicyVersionEntity v1 = versionRepository.save(new SecurityPolicyVersionEntity(
                orgId, policy.getId(), 1, "v1.0", PolicyStatus.DRAFT,
                req.changeDescription() != null ? req.changeDescription() : "Initial draft version",
                payloadJson, validationService.sha256Hex(payloadJson), null,
                principal.getEmail(), now
        ));

        persistNormalizedRules(orgId, v1.getId(), req.rules());

        if (projId != null) {
            assignmentRepository.save(new SecurityPolicyAssignmentEntity(
                    orgId, policy.getId(), projId, envScope, principal.getEmail(), now));
        }

        auditService.record(
                orgId, principal.getUserId(), principal.getEmail(), policy.getId(),
                "POLICY_CREATED", "/api/v1/policies", policy.getName(),
                AuditResult.SUCCESS, clientIp,
                Map.of("policyKey", policy.getPolicyKey(), "scope", policy.getScope().name())
        );

        return toDto(policy);
    }

    @Transactional(readOnly = true)
    public List<PolicyDtos.SecurityPolicyDto> listPolicies(UUID organizationId) {
        return policyRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId).stream()
                .map(this::toDto)
                .toList();
    }

    @Transactional(readOnly = true)
    public PolicyDtos.SecurityPolicyDto getPolicy(UUID organizationId, UUID policyId) {
        SecurityPolicyEntity policy = policyRepository.findByIdAndOrganizationId(policyId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        return toDto(policy);
    }

    @Transactional
    public PolicyDtos.SecurityPolicyDto deactivatePolicy(DeployShieldPrincipal principal, UUID policyId, String clientIp) {
        SecurityPolicyEntity policy = policyRepository.findByIdAndOrganizationId(policyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        if (policy.getStatus() == PolicyStatus.ARCHIVED) {
            throw new BadRequestException("POLICY_ARCHIVED", "Archived policy cannot be deactivated.");
        }
        Instant now = clock.instant();
        policy.setStatus(PolicyStatus.INACTIVE);
        policy.setUpdatedAt(now);
        policyRepository.save(policy);
        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), policyId,
                "POLICY_DEACTIVATED", "/api/v1/policies/" + policyId + "/deactivate", policy.getName(),
                AuditResult.SUCCESS, clientIp, Map.of("policyKey", policy.getPolicyKey())
        );
        return toDto(policy);
    }

    @Transactional
    public PolicyDtos.SecurityPolicyDto archivePolicy(DeployShieldPrincipal principal, UUID policyId, String clientIp) {
        SecurityPolicyEntity policy = policyRepository.findByIdAndOrganizationId(policyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        Instant now = clock.instant();
        policy.setStatus(PolicyStatus.ARCHIVED);
        policy.setUpdatedAt(now);
        policyRepository.save(policy);
        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), policyId,
                "POLICY_ARCHIVED", "/api/v1/policies/" + policyId + "/archive", policy.getName(),
                AuditResult.SUCCESS, clientIp, Map.of("policyKey", policy.getPolicyKey())
        );
        return toDto(policy);
    }

    public void persistNormalizedRules(UUID organizationId, UUID versionId, List<PolicyDtos.RuleSpec> specs) {
        List<SecurityPolicyRuleEntity> rows = new ArrayList<>(specs.size());
        for (int i = 0; i < specs.size(); i++) {
            PolicyDtos.RuleSpec r = specs.get(i);
            var def = ruleRegistry.getRequired(r.ruleType());
            String code = (r.ruleCode() != null && !r.ruleCode().isBlank()) ? r.ruleCode().trim() : def.defaultRuleCode() + "-" + (i + 1);
            String title = (r.name() != null && !r.name().isBlank()) ? r.name().trim() : def.title();
            PolicyRuleCategory cat = r.category() != null ? r.category() : def.category();
            PolicyEnforcementMode mode = r.enforcementMode() != null ? r.enforcementMode() : PolicyEnforcementMode.ENFORCE;
            MissingEvidenceBehavior missing = r.missingEvidenceBehavior() != null ? r.missingEvidenceBehavior() : def.defaultMissingBehavior();
            boolean exc = r.exceptionEligible() != null ? r.exceptionEligible() : def.defaultExceptionEligible();
            // Mandatory secrets / confirmed blocks keep registry non-exceptionable protection when registry marks false
            if (!def.defaultExceptionEligible()) {
                exc = false;
            }
            String scope = (r.evaluationScope() != null && !r.evaluationScope().isBlank()) ? r.evaluationScope() : def.evaluationScope();
            String sev = (r.severity() != null && !r.severity().isBlank()) ? r.severity() : def.defaultSeverity();
            String template = (r.explanationTemplate() != null && !r.explanationTemplate().isBlank())
                    ? r.explanationTemplate()
                    : def.title() + " observed={observed} threshold=" + r.operator() + " {required}";
            List<String> reqEv = (r.requiredEvidence() != null && !r.requiredEvidence().isEmpty()) ? r.requiredEvidence() : def.requiredEvidence();
            List<String> stdRefs = (r.standardsRefs() != null && !r.standardsRefs().isEmpty()) ? r.standardsRefs() : def.standardsRefs();

            rows.add(new SecurityPolicyRuleEntity(
                    organizationId, versionId, i + 1, code, r.ruleType(), title, cat, r.operator(),
                    toJson(r.thresholdValue()), toJson(reqEv), scope, sev, mode, missing, exc, template, toJson(stdRefs)
            ));
        }
        ruleRepository.saveAll(rows);
    }

    public PolicyDtos.SecurityPolicyDto toDto(SecurityPolicyEntity p) {
        List<SecurityPolicyVersionEntity> versions = versionRepository
                .findAllByPolicyIdAndOrganizationIdOrderByVersionNumberDesc(p.getId(), p.getOrganizationId());
        Integer activeVerNum = null;
        if (p.getActiveVersionId() != null) {
            for (var v : versions) {
                if (v.getId().equals(p.getActiveVersionId())) {
                    activeVerNum = v.getVersionNumber();
                    break;
                }
            }
        }
        List<PolicyDtos.PolicyVersionDto> verDtos = versions.stream().map(this::toVersionDto).toList();
        return new PolicyDtos.SecurityPolicyDto(
                p.getId().toString(),
                p.getOrganizationId().toString(),
                p.getProjectId() != null ? p.getProjectId().toString() : null,
                p.getPolicyKey(),
                p.getName(),
                p.getDescription(),
                p.getScope().name(),
                p.getEnvironmentScope(),
                p.getEnforcementMode().name(),
                p.getStatus().name(),
                p.isMandatory(),
                p.getActiveVersionId() != null ? p.getActiveVersionId().toString() : null,
                activeVerNum,
                p.getOwnerEmail(),
                p.getCreatedAt().toString(),
                p.getUpdatedAt().toString(),
                verDtos
        );
    }

    public PolicyDtos.PolicyVersionDto toVersionDto(SecurityPolicyVersionEntity v) {
        List<PolicyDtos.PolicyRuleDto> rules = ruleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(v.getId()).stream()
                .map(this::toRuleDto)
                .toList();
        return new PolicyDtos.PolicyVersionDto(
                v.getId().toString(),
                v.getPolicyId().toString(),
                v.getVersionNumber(),
                v.getVersionLabel(),
                v.getStatus().name(),
                v.getChangeDescription(),
                v.getImmutableChecksum(),
                v.getEffectiveFrom() != null ? v.getEffectiveFrom().toString() : null,
                v.getCreatedByEmail(),
                v.getActivatedByEmail(),
                v.getActivatedAt() != null ? v.getActivatedAt().toString() : null,
                v.getCreatedAt().toString(),
                rules
        );
    }

    public PolicyDtos.PolicyRuleDto toRuleDto(SecurityPolicyRuleEntity r) {
        return new PolicyDtos.PolicyRuleDto(
                r.getId().toString(), r.getRuleCode(), r.getRuleType(), r.getName(), r.getCategory().name(),
                r.getOperator().name(), r.getThresholdJson(), fromJsonList(r.getRequiredEvidenceJson()),
                r.getEvaluationScope(), r.getSeverity(), r.getEnforcementMode().name(),
                r.getMissingEvidenceBehavior().name(), r.isExceptionEligible(), r.getExplanationTemplate(),
                fromJsonList(r.getStandardsRefsJson())
        );
    }

    public static String normalizeEnvScope(String raw) {
        if (raw == null || raw.isBlank()) return "ALL";
        String u = raw.trim().toUpperCase(Locale.ROOT);
        return switch (u) {
            case "DEV", "DEVELOPMENT" -> "DEVELOPMENT";
            case "TEST", "TESTING" -> "TESTING";
            case "STAGE", "STAGING" -> "STAGING";
            case "PROD", "PRODUCTION" -> "PRODUCTION";
            case "ALL", "ANY" -> "ALL";
            default -> throw new BadRequestException("INVALID_ENVIRONMENT_SCOPE", "Unsupported environment scope: " + raw);
        };
    }

    private String toJson(Object val) {
        try {
            return objectMapper.writeValueAsString(val);
        } catch (Exception ex) {
            return String.valueOf(val);
        }
    }

    private List<String> fromJsonList(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }
}
