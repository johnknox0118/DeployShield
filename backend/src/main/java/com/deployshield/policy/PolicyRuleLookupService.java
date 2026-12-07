package com.deployshield.policy;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PolicyRuleLookupService {

    private final SecurityPolicyRepository securityPolicyRepository;
    private final SecurityPolicyRuleRepository securityPolicyRuleRepository;

    public PolicyRuleLookupService(
            SecurityPolicyRepository securityPolicyRepository,
            SecurityPolicyRuleRepository securityPolicyRuleRepository
    ) {
        this.securityPolicyRepository = securityPolicyRepository;
        this.securityPolicyRuleRepository = securityPolicyRuleRepository;
    }

    @Transactional(readOnly = true)
    public List<SecurityPolicyRuleEntity> loadActiveRules(UUID orgId, UUID projectId, String env) {
        List<SecurityPolicyEntity> all = securityPolicyRepository.findAllByOrganizationIdOrderByCreatedAtDesc(orgId);
        List<SecurityPolicyRuleEntity> out = new ArrayList<>();
        for (SecurityPolicyEntity pol : all) {
            if (pol.getStatus() != PolicyStatus.ACTIVE) {
                continue;
            }
            if (pol.getProjectId() != null && !pol.getProjectId().equals(projectId)) {
                continue;
            }
            if (!"ALL".equals(pol.getEnvironmentScope()) && !env.equals(pol.getEnvironmentScope())) {
                continue;
            }
            if (pol.getActiveVersionId() == null) {
                continue;
            }
            out.addAll(securityPolicyRuleRepository.findAllByPolicyVersionIdOrderByRuleOrderAsc(pol.getActiveVersionId()));
        }
        return out;
    }
}
