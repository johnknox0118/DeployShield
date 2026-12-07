package com.deployshield.policy;

import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Provides 9 reviewed starter policy templates using strictly supported Phase 8 rule types.
 * Every template includes a configuration disclaimer; none claims universal sufficiency.
 */
@Service
public class PolicyTemplateService {

    private static final String DISCLAIMER =
            "Configurable starter baseline; review thresholds against organizational risk tolerance prior to activation.";

    private final PolicyRuleRegistry registry;

    public PolicyTemplateService(PolicyRuleRegistry registry) {
        this.registry = registry;
    }

    public List<PolicyDtos.PolicyTemplateDto> listTemplates() {
        return List.of(
                new PolicyDtos.PolicyTemplateDto(
                        "development-security-baseline", "Development Security Baseline",
                        "Monitors critical vulnerabilities and prohibits confirmed hardcoded secrets during early development.",
                        "ORGANIZATION", "DEVELOPMENT", "ENFORCE", false, DISCLAIMER,
                        List.of(
                                spec("BLOCK_CONFIRMED_SECRETS", "DEV-SEC-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("REQUIRE_COMPLETED_SCAN", "DEV-FRESH-01", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false),
                                spec("MAX_CRITICAL_VULNERABILITIES", "DEV-VULN-01", PolicyOperator.LTE, 2, PolicyEnforcementMode.MONITOR, MissingEvidenceBehavior.ALLOW_WITH_WARNING, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "staging-security-baseline", "Staging Security Baseline",
                        "Requires fresh scan, zero confirmed secrets, bounded DCRS risk, and prohibits privileged workloads in staging.",
                        "ORGANIZATION", "STAGING", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("REQUIRE_COMPLETED_SCAN", "STG-FRESH-01", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("MAX_SCAN_AGE_HOURS", "STG-FRESH-02", PolicyOperator.LTE, 48, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_CONFIRMED_SECRETS", "STG-SEC-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_PRIVILEGED_CONTAINER", "STG-CFG-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false),
                                spec("MAX_PROJECT_DCRS_SCORE", "STG-RISK-01", PolicyOperator.LTE, 75.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "production-security-baseline", "Production Security Baseline",
                        "Strict production gate enforcing scan completeness, zero KEVs, zero confirmed secrets, unprivileged containers, and bounded DCRS.",
                        "ORGANIZATION", "PRODUCTION", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("REQUIRE_COMPLETED_SCAN", "PROD-FRESH-01", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("MAX_SCAN_AGE_HOURS", "PROD-FRESH-02", PolicyOperator.LTE, 24, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("REQUIRE_SCANNER_SUCCESS", "PROD-FRESH-03", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false),
                                spec("BLOCK_CONFIRMED_SECRETS", "PROD-SEC-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_CISA_KEV_VULNERABILITIES", "PROD-KEV-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MAX_CRITICAL_VULNERABILITIES", "PROD-VULN-01", PolicyOperator.LTE, 0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, true),
                                spec("BLOCK_PRIVILEGED_CONTAINER", "PROD-CFG-01", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_DOCKER_SOCKET_MOUNT", "PROD-CFG-02", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("MAX_PROJECT_DCRS_SCORE", "PROD-RISK-01", PolicyOperator.LTE, 65.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MIN_RISK_EVIDENCE_COVERAGE", "PROD-RISK-02", PolicyOperator.GTE, 50.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "container-hardening", "Container Hardening Profile",
                        "Targets root execution, privilege escalation, Linux capabilities, host namespaces, and Docker socket exposure.",
                        "ORGANIZATION", "ALL", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("BLOCK_PRIVILEGED_CONTAINER", "HARDEN-PRIV", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_ROOT_EXECUTION", "HARDEN-ROOT", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_PRIVILEGE_ESCALATION", "HARDEN-ESC", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_EXCESSIVE_CAPABILITIES", "HARDEN-CAPS", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_HOST_NETWORKING", "HARDEN-NET", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_SENSITIVE_HOST_MOUNT", "HARDEN-MNT", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_DOCKER_SOCKET_MOUNT", "HARDEN-SOCK", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "vulnerability-management", "Vulnerability Management Profile",
                        "Gates on CISA KEV presence, high EPSS probability, fixable high/critical CVEs, and max CVSS score.",
                        "ORGANIZATION", "ALL", "ENFORCE", false, DISCLAIMER,
                        List.of(
                                spec("BLOCK_CISA_KEV_VULNERABILITIES", "VM-KEV", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_FIXABLE_HIGH_CRITICAL_VULNS", "VM-FIXABLE", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MAX_EPSS_SCORE", "VM-EPSS", PolicyOperator.LTE, 0.50, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MAX_CVSS_SCORE", "VM-CVSS", PolicyOperator.LTE, 9.5, PolicyEnforcementMode.MONITOR, MissingEvidenceBehavior.ALLOW_WITH_WARNING, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "secret-protection", "Secret Protection Profile",
                        "Zero tolerance for confirmed secret leaks plus mandatory review on uncertain secret declarations.",
                        "ORGANIZATION", "ALL", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("BLOCK_CONFIRMED_SECRETS", "SEC-CONFIRMED", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("REVIEW_UNCERTAIN_SECRETS", "SEC-UNCERTAIN", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "supply-chain-security", "Software Supply Chain Security",
                        "Verifies CycloneDX SBOM availability and complete dependency DAG coverage.",
                        "ORGANIZATION", "ALL", "ENFORCE", false, DISCLAIMER,
                        List.of(
                                spec("REQUIRE_SBOM_ARTIFACT", "SC-SBOM", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false),
                                spec("REQUIRE_COMPLETE_DEPENDENCY_GRAPH", "SC-DAG", PolicyOperator.EQ, true, PolicyEnforcementMode.MONITOR, MissingEvidenceBehavior.REVIEW_REQUIRED, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "contextual-risk-protection", "Contextual Risk Protection (DCRS)",
                        "Combines DCRS v1.0 point scores, conservative upper uncertainty bounds, and graph potential path priority.",
                        "ORGANIZATION", "PRODUCTION", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("REQUIRE_RISK_ASSESSMENT", "DCRS-REQ", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, false),
                                spec("MAX_PROJECT_DCRS_SCORE", "DCRS-PROJ", PolicyOperator.LTE, 65.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MAX_FINDING_DCRS_UPPER_BOUND", "DCRS-UPPER", PolicyOperator.LTE, 88.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("MAX_POTENTIAL_PATH_PRIORITY", "GRAPH-PRIO", PolicyOperator.LTE, 85.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true)
                        )),
                new PolicyDtos.PolicyTemplateDto(
                        "conservative-high-security-profile", "Conservative High-Security Profile",
                        "High-assurance gate blocking missing graph/SBOM evidence, exposed workload paths, and all fixable high+ vulnerabilities.",
                        "ORGANIZATION", "PRODUCTION", "ENFORCE", true, DISCLAIMER,
                        List.of(
                                spec("REQUIRE_COMPLETED_SCAN", "CHS-SCAN", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("REQUIRE_SCANNER_SUCCESS", "CHS-FULL", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("REQUIRE_SBOM_ARTIFACT", "CHS-SBOM", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("REQUIRE_COMPLETE_SECURITY_GRAPH", "CHS-GRAPH", PolicyOperator.EQ, true, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.REVIEW_REQUIRED, true),
                                spec("BLOCK_EXPOSED_VULN_WORKLOAD_PATH", "CHS-PATH", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_CONFIRMED_SECRETS", "CHS-SECRET", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("BLOCK_PRIVILEGED_CONTAINER", "CHS-PRIV", PolicyOperator.EQ, false, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("MAX_CRITICAL_VULNERABILITIES", "CHS-CRIT", PolicyOperator.LTE, 0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false),
                                spec("MAX_PROJECT_DCRS_SCORE", "CHS-DCRS", PolicyOperator.LTE, 50.0, PolicyEnforcementMode.ENFORCE, MissingEvidenceBehavior.BLOCK, false)
                        ))
        );
    }

    private PolicyDtos.RuleSpec spec(
            String ruleType, String ruleCode, PolicyOperator op, Object val,
            PolicyEnforcementMode mode, MissingEvidenceBehavior missing, boolean exceptionEligible
    ) {
        var def = registry.getRequired(ruleType);
        return new PolicyDtos.RuleSpec(
                ruleCode, ruleType, def.title(), def.category(), op, val, def.requiredEvidence(),
                def.evaluationScope(), def.defaultSeverity(), mode, missing, exceptionEligible,
                "Rule " + def.title() + " evaluated against {observed} (required: {operator} {required}).",
                def.standardsRefs()
        );
    }
}
