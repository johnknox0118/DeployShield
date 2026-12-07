package com.deployshield.policy;

import com.deployshield.audit.AuditResult;
import com.deployshield.audit.AuditService;
import com.deployshield.auth.DeployShieldPrincipal;
import com.deployshield.common.BadRequestException;
import com.deployshield.common.ConflictException;
import com.deployshield.common.ResourceNotFoundException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Enforces immutable activated policy versions, safe draft creation/editing,
 * deterministic SHA-256 rule payload checksums, version comparison, and draft restoration.
 */
@Service
public class PolicyVersionService {

    private final SecurityPolicyRepository policyRepository;
    private final SecurityPolicyVersionRepository versionRepository;
    private final SecurityPolicyRuleRepository ruleRepository;
    private final SecurityPolicyService policyService;
    private final PolicyValidationService validationService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public PolicyVersionService(
            SecurityPolicyRepository policyRepository,
            SecurityPolicyVersionRepository versionRepository,
            SecurityPolicyRuleRepository ruleRepository,
            SecurityPolicyService policyService,
            PolicyValidationService validationService,
            AuditService auditService,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
        this.ruleRepository = ruleRepository;
        this.policyService = policyService;
        this.validationService = validationService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.clock = clock;
    }

    @Transactional
    public PolicyDtos.PolicyVersionDto createDraftVersion(
            DeployShieldPrincipal principal,
            UUID policyId,
            PolicyDtos.CreatePolicyVersionRequest req,
            String clientIp
    ) {
        SecurityPolicyEntity policy = policyRepository.findByIdAndOrganizationId(policyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        if (policy.getStatus() == PolicyStatus.ARCHIVED) {
            throw new BadRequestException("POLICY_ARCHIVED", "Archived policy cannot add versions.");
        }
        String payloadJson = validationService.validateAndSerializeRules(req.rules());
        List<SecurityPolicyVersionEntity> existing = versionRepository
                .findAllByPolicyIdAndOrganizationIdOrderByVersionNumberDesc(policyId, principal.getOrganizationId());
        int nextNum = existing.isEmpty() ? 1 : existing.get(0).getVersionNumber() + 1;
        Instant effFrom = parseInstantOrNull(req.effectiveFrom());
        Instant now = clock.instant();

        SecurityPolicyVersionEntity ver = versionRepository.save(new SecurityPolicyVersionEntity(
                principal.getOrganizationId(), policyId, nextNum, "v" + nextNum + ".0",
                PolicyStatus.DRAFT,
                req.changeDescription() != null ? req.changeDescription() : "Draft v" + nextNum + ".0",
                payloadJson, validationService.sha256Hex(payloadJson), effFrom,
                principal.getEmail(), now
        ));
        policyService.persistNormalizedRules(principal.getOrganizationId(), ver.getId(), req.rules());

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), ver.getId(),
                "POLICY_VERSION_CREATED", "/api/v1/policies/" + policyId + "/versions", policy.getName(),
                AuditResult.SUCCESS, clientIp, Map.of("versionNumber", nextNum)
        );
        return policyService.toVersionDto(ver);
    }

    @Transactional
    public PolicyDtos.PolicyVersionDto updateDraftVersion(
            DeployShieldPrincipal principal,
            UUID policyId,
            UUID versionId,
            PolicyDtos.CreatePolicyVersionRequest req
    ) {
        policyRepository.findByIdAndOrganizationId(policyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        SecurityPolicyVersionEntity ver = versionRepository.findByIdAndOrganizationId(versionId, principal.getOrganizationId())
                .filter(v -> v.getPolicyId().equals(policyId))
                .orElseThrow(() -> new ResourceNotFoundException("Policy version not found."));

        // Immutability guard: previously activated/inactive/archived versions CANNOT be modified
        if (ver.getStatus() != PolicyStatus.DRAFT) {
            throw new ConflictException("IMMUTABLE_POLICY_VERSION",
                    "Activated or retired policy version (" + ver.getVersionLabel() + ") is immutable. Create a new version instead.");
        }

        String payloadJson = validationService.validateAndSerializeRules(req.rules());
        ver.setRulesPayloadJson(payloadJson);
        ver.setImmutableChecksum(validationService.sha256Hex(payloadJson));
        if (req.changeDescription() != null) ver.setChangeDescription(req.changeDescription());
        if (req.effectiveFrom() != null) ver.setEffectiveFrom(parseInstantOrNull(req.effectiveFrom()));
        ver.setUpdatedAt(clock.instant());
        versionRepository.save(ver);

        List<SecurityPolicyRuleEntity> oldRules = ruleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(ver.getId());
        ruleRepository.deleteAll(oldRules);
        policyService.persistNormalizedRules(principal.getOrganizationId(), ver.getId(), req.rules());

        return policyService.toVersionDto(ver);
    }

    @Transactional
    public PolicyDtos.SecurityPolicyDto activateVersion(
            DeployShieldPrincipal principal,
            UUID policyId,
            UUID requestedVersionId,
            String clientIp
    ) {
        SecurityPolicyEntity policy = policyRepository.findByIdAndOrganizationId(policyId, principal.getOrganizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        if (policy.getStatus() == PolicyStatus.ARCHIVED) {
            throw new BadRequestException("POLICY_ARCHIVED", "Archived policy cannot be activated.");
        }

        List<SecurityPolicyVersionEntity> versions = versionRepository
                .findAllByPolicyIdAndOrganizationIdOrderByVersionNumberDesc(policyId, principal.getOrganizationId());
        if (versions.isEmpty()) {
            throw new BadRequestException("NO_POLICY_VERSIONS", "Policy has no versions to activate.");
        }

        SecurityPolicyVersionEntity target = requestedVersionId != null
                ? versions.stream().filter(v -> v.getId().equals(requestedVersionId)).findFirst()
                        .orElseThrow(() -> new ResourceNotFoundException("Target policy version not found."))
                : versions.get(0);

        Instant now = clock.instant();
        for (SecurityPolicyVersionEntity v : versions) {
            if (v.getId().equals(target.getId())) {
                v.setStatus(PolicyStatus.ACTIVE);
                v.setActivatedByEmail(principal.getEmail());
                v.setActivatedAt(now);
                v.setUpdatedAt(now);
                versionRepository.save(v);
            } else if (v.getStatus() == PolicyStatus.ACTIVE) {
                v.setStatus(PolicyStatus.INACTIVE);
                v.setUpdatedAt(now);
                versionRepository.save(v);
            }
        }

        policy.setActiveVersionId(target.getId());
        policy.setStatus(PolicyStatus.ACTIVE);
        policy.setUpdatedAt(now);
        policyRepository.save(policy);

        auditService.record(
                principal.getOrganizationId(), principal.getUserId(), principal.getEmail(), policyId,
                "POLICY_ACTIVATED", "/api/v1/policies/" + policyId + "/activate", policy.getName(),
                AuditResult.SUCCESS, clientIp,
                Map.of("activatedVersionId", target.getId().toString(), "versionLabel", target.getVersionLabel())
        );

        return policyService.toDto(policy);
    }

    @Transactional
    public PolicyDtos.PolicyVersionDto restoreAsNewDraft(
            DeployShieldPrincipal principal,
            UUID policyId,
            UUID sourceVersionId,
            String clientIp
    ) {
        SecurityPolicyVersionEntity source = versionRepository
                .findByIdAndOrganizationId(sourceVersionId, principal.getOrganizationId())
                .filter(v -> v.getPolicyId().equals(policyId))
                .orElseThrow(() -> new ResourceNotFoundException("Source version not found."));
        try {
            List<PolicyDtos.RuleSpec> clonedSpecs = objectMapper.readValue(
                    source.getRulesPayloadJson(), new TypeReference<List<PolicyDtos.RuleSpec>>() {});
            return createDraftVersion(
                    principal, policyId,
                    new PolicyDtos.CreatePolicyVersionRequest(
                            "Restored configuration from " + source.getVersionLabel(), null, clonedSpecs),
                    clientIp
            );
        } catch (Exception ex) {
            throw new BadRequestException("RESTORE_FAILED", "Could not parse source version rules: " + ex.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public Map<String, Object> compareVersions(UUID orgId, UUID policyId, UUID baseVerId, UUID targetVerId) {
        policyRepository.findByIdAndOrganizationId(policyId, orgId)
                .orElseThrow(() -> new ResourceNotFoundException("Security policy not found."));
        SecurityPolicyVersionEntity baseV = versionRepository.findByIdAndOrganizationId(baseVerId, orgId)
                .filter(v -> v.getPolicyId().equals(policyId))
                .orElseThrow(() -> new ResourceNotFoundException("Baseline version not found."));
        SecurityPolicyVersionEntity targetV = versionRepository.findByIdAndOrganizationId(targetVerId, orgId)
                .filter(v -> v.getPolicyId().equals(policyId))
                .orElseThrow(() -> new ResourceNotFoundException("Target version not found."));

        List<SecurityPolicyRuleEntity> baseRules = ruleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(baseV.getId());
        List<SecurityPolicyRuleEntity> targetRules = ruleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(targetV.getId());

        Map<String, SecurityPolicyRuleEntity> baseByCode = new LinkedHashMap<>();
        baseRules.forEach(r -> baseByCode.put(r.getRuleCode(), r));
        Map<String, SecurityPolicyRuleEntity> targetByCode = new LinkedHashMap<>();
        targetRules.forEach(r -> targetByCode.put(r.getRuleCode(), r));

        List<String> added = targetByCode.keySet().stream().filter(c -> !baseByCode.containsKey(c)).toList();
        List<String> removed = baseByCode.keySet().stream().filter(c -> !targetByCode.containsKey(c)).toList();
        List<String> changed = targetByCode.keySet().stream()
                .filter(c -> baseByCode.containsKey(c) && (
                        !baseByCode.get(c).getThresholdJson().equals(targetByCode.get(c).getThresholdJson())
                        || baseByCode.get(c).getOperator() != targetByCode.get(c).getOperator()
                        || baseByCode.get(c).getEnforcementMode() != targetByCode.get(c).getEnforcementMode()))
                .toList();

        return Map.of(
                "policyId", policyId.toString(),
                "baselineVersion", baseV.getVersionLabel(),
                "targetVersion", targetV.getVersionLabel(),
                "addedRuleCodes", added,
                "removedRuleCodes", removed,
                "modifiedRuleCodes", changed
        );
    }

    private static Instant parseInstantOrNull(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            return Instant.parse(raw.trim());
        } catch (Exception ex) {
            throw new BadRequestException("INVALID_TIMESTAMP", "Expected ISO-8601 instant: " + raw);
        }
    }
}
