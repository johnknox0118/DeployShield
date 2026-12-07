package com.deployshield.policy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Resolves all active policies applicable to a given (organizationId, projectId, environment).
 * Orders ORGANIZATION mandatory policies before PROJECT policies deterministically.
 */
@Component
public class PolicyScopeResolver {

    private final SecurityPolicyRepository policyRepository;
    private final SecurityPolicyVersionRepository versionRepository;

    public PolicyScopeResolver(
            SecurityPolicyRepository policyRepository,
            SecurityPolicyVersionRepository versionRepository
    ) {
        this.policyRepository = policyRepository;
        this.versionRepository = versionRepository;
    }

    public record ScopedActivePolicy(
            SecurityPolicyEntity policy,
            SecurityPolicyVersionEntity activeVersion
    ) {}

    public List<ScopedActivePolicy> resolveActivePolicies(UUID organizationId, UUID projectId, String environment) {
        String normEnv = SecurityPolicyService.normalizeEnvScope(environment);
        List<SecurityPolicyEntity> allOrg = policyRepository.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId);
        List<ScopedActivePolicy> matched = new ArrayList<>();

        for (SecurityPolicyEntity p : allOrg) {
            if (p.getStatus() != PolicyStatus.ACTIVE || p.getActiveVersionId() == null) {
                continue;
            }
            boolean scopeMatches = switch (p.getScope()) {
                case ORGANIZATION, ENVIRONMENT -> p.getProjectId() == null || p.getProjectId().equals(projectId);
                case PROJECT -> p.getProjectId() != null && p.getProjectId().equals(projectId);
            };
            if (!scopeMatches) continue;

            boolean envMatches = "ALL".equalsIgnoreCase(p.getEnvironmentScope())
                    || "ALL".equalsIgnoreCase(normEnv)
                    || p.getEnvironmentScope().equalsIgnoreCase(normEnv);
            if (!envMatches) continue;

            SecurityPolicyVersionEntity ver = versionRepository.findByIdAndOrganizationId(p.getActiveVersionId(), organizationId)
                    .orElse(null);
            if (ver != null && ver.getStatus() == PolicyStatus.ACTIVE) {
                matched.add(new ScopedActivePolicy(p, ver));
            }
        }

        // Deterministic sort: ORGANIZATION first, mandatory first, then ENVIRONMENT, then PROJECT
        matched.sort(Comparator
                .comparing((ScopedActivePolicy sp) -> scopeRank(sp.policy().getScope()))
                .thenComparing((ScopedActivePolicy sp) -> sp.policy().isMandatory(), Comparator.reverseOrder())
                .thenComparing(sp -> sp.policy().getPolicyKey()));
        return matched;
    }

    private static int scopeRank(PolicyScope scope) {
        return switch (scope) {
            case ORGANIZATION -> 0;
            case ENVIRONMENT -> 1;
            case PROJECT -> 2;
        };
    }
}
