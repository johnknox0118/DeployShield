package com.deployshield.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Implements deterministic policy precedence & non-weakening guarantees:
 * 1. Mandatory ORGANIZATION policies cannot be weakened or bypassed by PROJECT-level policies.
 * 2. PROJECT policies may only tighten thresholds or add additional controls.
 * 3. Conflicting rules (e.g., project threshold looser than mandatory org rule of same ruleType)
 *    keep BOTH rules or retain the stricter org rule, visibly recording conflictsDetected.
 */
@Component
public class PolicyPrecedenceResolver {

    public record EffectiveRuleBinding(
            SecurityPolicyEntity policy,
            SecurityPolicyVersionEntity version,
            SecurityPolicyRuleEntity rule
    ) {}

    public record ResolvedPolicyPlan(
            List<PolicyScopeResolver.ScopedActivePolicy> activePolicies,
            List<EffectiveRuleBinding> effectiveRules,
            List<PolicyDtos.EffectivePolicyConflictDto> conflicts,
            List<String> precedenceNotes
    ) {}

    private final SecurityPolicyRuleRepository ruleRepository;

    public PolicyPrecedenceResolver(SecurityPolicyRuleRepository ruleRepository) {
        this.ruleRepository = ruleRepository;
    }

    public ResolvedPolicyPlan resolve(List<PolicyScopeResolver.ScopedActivePolicy> scoped) {
        List<EffectiveRuleBinding> allBindings = new ArrayList<>();
        List<PolicyDtos.EffectivePolicyConflictDto> conflicts = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        notes.add("Precedence order: ORGANIZATION (mandatory) -> ENVIRONMENT -> PROJECT.");
        notes.add("Non-weakening rule: Project policies can add stricter controls but never weaken an active mandatory organization rule.");

        Map<String, EffectiveRuleBinding> orgMandatoryByType = new LinkedHashMap<>();

        for (PolicyScopeResolver.ScopedActivePolicy sp : scoped) {
            List<SecurityPolicyRuleEntity> rules = ruleRepository
                    .findAllByPolicyVersionIdOrderByRuleOrderAsc(sp.activeVersion().getId());

            for (SecurityPolicyRuleEntity r : rules) {
                EffectiveRuleBinding binding = new EffectiveRuleBinding(sp.policy(), sp.activeVersion(), r);
                if (sp.policy().getScope() == PolicyScope.ORGANIZATION
                        && sp.policy().isMandatory()
                        && r.getEnforcementMode() == PolicyEnforcementMode.ENFORCE) {
                    orgMandatoryByType.putIfAbsent(r.getRuleType(), binding);
                    allBindings.add(binding);
                } else {
                    EffectiveRuleBinding mandatoryOrg = orgMandatoryByType.get(r.getRuleType());
                    if (mandatoryOrg != null && sp.policy().getScope() == PolicyScope.PROJECT
                            && r.getEnforcementMode() != PolicyEnforcementMode.ENFORCE) {
                        conflicts.add(new PolicyDtos.EffectivePolicyConflictDto(
                                r.getRuleType(),
                                "RETAINED_STRICTER_ORG_RULE",
                                "Project policy '" + sp.policy().getPolicyKey() + "' sets rule '" + r.getRuleCode()
                                        + "' to " + r.getEnforcementMode() + ", which cannot weaken mandatory org enforcement '"
                                        + mandatoryOrg.rule().getRuleCode() + "'. Both remain audited; mandatory ENFORCE controls."
                        ));
                    } else if (mandatoryOrg != null && sp.policy().getScope() == PolicyScope.PROJECT
                            && isLooserNumeric(mandatoryOrg.rule(), r)) {
                        conflicts.add(new PolicyDtos.EffectivePolicyConflictDto(
                                r.getRuleType(),
                                "RETAINED_STRICTER_ORG_THRESHOLD",
                                "Project rule '" + r.getRuleCode() + "' threshold (" + r.getThresholdJson()
                                        + ") is looser than mandatory org rule '" + mandatoryOrg.rule().getRuleCode()
                                        + "' (" + mandatoryOrg.rule().getThresholdJson()
                                        + "). Combined AND semantics enforce the stricter org control."
                        ));
                    }
                    allBindings.add(binding);
                }
            }
        }

        // Preserve non-duplicate deterministic policy list
        return new ResolvedPolicyPlan(scoped, allBindings, conflicts, notes);
    }

    private static boolean isLooserNumeric(SecurityPolicyRuleEntity orgRule, SecurityPolicyRuleEntity projRule) {
        try {
            double orgVal = Double.parseDouble(orgRule.getThresholdJson().trim());
            double projVal = Double.parseDouble(projRule.getThresholdJson().trim());
            if ((orgRule.getOperator() == PolicyOperator.LTE || orgRule.getOperator() == PolicyOperator.LT)
                    && (projRule.getOperator() == PolicyOperator.LTE || projRule.getOperator() == PolicyOperator.LT)) {
                return projVal > orgVal;
            }
            if ((orgRule.getOperator() == PolicyOperator.GTE || orgRule.getOperator() == PolicyOperator.GT)
                    && (projRule.getOperator() == PolicyOperator.GTE || projRule.getOperator() == PolicyOperator.GT)) {
                return projVal < orgVal;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    public List<String> activeVersionIds(List<PolicyScopeResolver.ScopedActivePolicy> active) {
        List<String> out = new ArrayList<>();
        for (var a : active) {
            UUID vid = a.activeVersion().getId();
            out.add(vid.toString());
        }
        return out;
    }
}
