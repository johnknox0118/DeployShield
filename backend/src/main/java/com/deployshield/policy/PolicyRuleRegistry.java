package com.deployshield.policy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Deterministic versioned catalog of all Phase 8 supported policy rule types (`pr-v1.0`).
 * Never allows arbitrary expressions or ungrounded checks beyond collected security evidence.
 */
@Component
public class PolicyRuleRegistry {

    public static final String REGISTRY_VERSION = "pr-v1.0";

    public enum ValueType {
        INTEGER,
        DECIMAL,
        BOOLEAN,
        STRING_LIST
    }

    public record RuleDefinition(
            String ruleType,
            String defaultRuleCode,
            String title,
            PolicyRuleCategory category,
            ValueType valueType,
            List<PolicyOperator> allowedOperators,
            List<String> requiredEvidence,
            String defaultSeverity,
            MissingEvidenceBehavior defaultMissingBehavior,
            boolean defaultExceptionEligible,
            String evaluationScope,
            String complianceNote,
            List<String> standardsRefs
    ) {}

    private static final List<PolicyOperator> NUM_OPS = List.of(
            PolicyOperator.EQ, PolicyOperator.NEQ, PolicyOperator.LT, PolicyOperator.LTE, PolicyOperator.GT, PolicyOperator.GTE);
    private static final List<PolicyOperator> BOOL_OPS = List.of(PolicyOperator.EQ, PolicyOperator.NEQ);
    private static final List<PolicyOperator> LIST_OPS = List.of(PolicyOperator.CONTAINS, PolicyOperator.NOT_CONTAINS);

    private static final Map<String, RuleDefinition> CATALOG = new LinkedHashMap<>();

    static {
        register("MAX_CRITICAL_VULNERABILITIES", "POL-VULN-CRIT", "Maximum Critical Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_SCAN", "TRIVY_VULNERABILITIES"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                true, "PROJECT", "MAPPED_CONTROL: Technical count limit on normalized critical vulnerabilities.",
                List.of("NIST SP 800-218 RV.1", "OWASP Container Verification"));

        register("MAX_HIGH_VULNERABILITIES", "POL-VULN-HIGH", "Maximum High Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_SCAN", "TRIVY_VULNERABILITIES"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "PROJECT", "MAPPED_CONTROL: Count limit on high-severity vulnerabilities.",
                List.of("NIST SP 800-218 RV.1"));

        register("MAX_CVSS_SCORE", "POL-VULN-CVSS", "Maximum Observed CVSS Base Score",
                PolicyRuleCategory.VULNERABILITY, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "TRIVY_VULNERABILITIES"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Caps highest active CVSS score across open findings.",
                List.of("NIST SP 800-190 4.1"));

        register("MAX_EPSS_SCORE", "POL-VULN-EPSS", "Maximum EPSS Exploitation Probability",
                PolicyRuleCategory.VULNERABILITY, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "EPSS_INTELLIGENCE"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "PARTIALLY_SUPPORTED: Evaluates known cached EPSS scores; missing EPSS produces UNKNOWN rather than 0.",
                List.of("FIRST EPSS Triage Guidance"));

        register("BLOCK_CISA_KEV_VULNERABILITIES", "POL-VULN-KEV", "Prohibit Active CISA KEV Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "KEV_INTELLIGENCE"), "CRITICAL", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "PARTIALLY_SUPPORTED: Evaluates cached CISA KEV feed; missing feed yields UNKNOWN.",
                List.of("CISA KEV Binding Operational Directive", "NIST SP 800-218 RV.2"));

        register("BLOCK_FIXABLE_HIGH_CRITICAL_VULNS", "POL-VULN-FIXABLE", "Prohibit Fixable Critical/High Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "TRIVY_VULNERABILITIES"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Targets findings where upstream fixed versions are confirmed available.",
                List.of("NIST SP 800-218 RV.1"));

        register("DISALLOW_VULNERABLE_PACKAGE", "POL-VULN-PKG", "Disallow Vulnerable Package Versions",
                PolicyRuleCategory.VULNERABILITY, ValueType.STRING_LIST, LIST_OPS,
                List.of("COMPLETED_SCAN", "TRIVY_VULNERABILITIES"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Blocks listed vulnerable package names.",
                List.of("SLSA Build L1 Provenance"));

        register("MAX_UNRESOLVED_MANDATORY_FINDINGS", "POL-REM-UNRESOLVED", "Maximum Unresolved Mandatory Findings",
                PolicyRuleCategory.VULNERABILITY, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_SCAN"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "PROJECT", "MAPPED_CONTROL: Tracks unresolved findings not cleared by actual verified rescan.",
                List.of("NIST SP 800-218 PW.8"));

        register("BLOCK_PRIVILEGED_CONTAINER", "POL-CFG-PRIV", "Prohibit Privileged Container Declaration",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "CRITICAL", MissingEvidenceBehavior.REVIEW_REQUIRED,
                false, "FINDING", "MAPPED_CONTROL: Static inspection of Dockerfile/Compose/K8s privileged mode.",
                List.of("Kubernetes Pod Security Standards: Restricted", "NIST SP 800-190 4.4"));

        register("BLOCK_ROOT_EXECUTION", "POL-CFG-ROOT", "Prohibit Implicit or Explicit Root Execution",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Enforces non-root USER / runAsNonRoot declarations.",
                List.of("OWASP Docker Security Cheat Sheet #2", "Kubernetes PSS Restricted"));

        register("BLOCK_PRIVILEGE_ESCALATION", "POL-CFG-PRIVESC", "Prohibit Privilege Escalation",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Static check for allowPrivilegeEscalation or setuid risks.",
                List.of("Kubernetes PSS Restricted"));

        register("BLOCK_EXCESSIVE_CAPABILITIES", "POL-CFG-CAPS", "Prohibit Excessive Linux Capabilities",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Static check for privileged kernel capabilities.",
                List.of("OWASP Docker Security Cheat Sheet #4", "NIST SP 800-190"));

        register("BLOCK_HOST_NETWORKING", "POL-CFG-HOSTNET", "Prohibit Host Networking / Host Namespaces",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Prohibits hostNetwork/hostPID/hostIPC.",
                List.of("Kubernetes PSS Baseline"));

        register("BLOCK_SENSITIVE_HOST_MOUNT", "POL-CFG-HOSTMNT", "Prohibit Sensitive Host Mounts",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "FINDING", "MAPPED_CONTROL: Static detection of host filesystem bind mounts.",
                List.of("Kubernetes PSS Baseline", "OWASP Docker Security #6"));

        register("BLOCK_DOCKER_SOCKET_MOUNT", "POL-CFG-SOCK", "Prohibit Docker Socket Mount (/var/run/docker.sock)",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "FINDING", "MAPPED_CONTROL: Strictly prohibits exposing Docker daemon socket to workloads.",
                List.of("OWASP Docker Security #1"));

        register("DISALLOW_UNNECESSARY_EXPOSURE", "POL-CFG-EXPOSE", "Disallow Unnecessary Public Exposure",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "MISCONFIGURATION_ANALYSIS"), "MEDIUM", MissingEvidenceBehavior.ALLOW_WITH_WARNING,
                true, "FINDING", "PARTIALLY_SUPPORTED: Evaluates declared HostPorts/LoadBalancer/Ingress exposure; runtime firewall unassessed.",
                List.of("NIST SP 800-190 4.3"));

        register("BLOCK_CONFIRMED_SECRETS", "POL-SEC-CONFIRMED", "Prohibit Confirmed Hardcoded Secrets",
                PolicyRuleCategory.SECRET, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SECRET_SCAN"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "FINDING", "MAPPED_CONTROL: Non-exceptionable block on confirmed exposed credentials (strictly redacted).",
                List.of("NIST SP 800-218 PW.1", "OWASP Secrets Management"));

        register("REVIEW_UNCERTAIN_SECRETS", "POL-SEC-REVIEW", "Require Review for Suspected Secrets",
                PolicyRuleCategory.SECRET, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SECRET_SCAN"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                false, "FINDING", "PARTIALLY_SUPPORTED: Flags suspected secrets cleanly; requires external revocation confirmation.",
                List.of("OWASP Secrets Management"));

        register("REQUIRE_SBOM_ARTIFACT", "POL-SC-SBOM", "Require CycloneDX SBOM Artifact",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SBOM_ARTIFACT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                false, "PROJECT", "MAPPED_CONTROL: Ensures machine-readable CycloneDX SBOM inventory was generated.",
                List.of("NIST SP 800-218 PS.3", "SLSA Supply Chain"));

        register("REQUIRE_COMPLETE_DEPENDENCY_GRAPH", "POL-SC-DEPDAG", "Require Complete Dependency Relationship Graph",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SBOM_DEPENDENCY_GRAPH"), "MEDIUM", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "COMPONENT", "PARTIALLY_SUPPORTED: Evaluates CycloneDX dependency graph completeness.",
                List.of("NTIA SBOM Minimum Elements"));

        register("DISALLOW_COMPONENT_NAME", "POL-SC-PKG", "Disallow Prohibited Software Components",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.STRING_LIST, LIST_OPS,
                List.of("COMPLETED_SCAN", "SBOM_ARTIFACT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "COMPONENT", "MAPPED_CONTROL: Blocks explicitly prohibited software component names.",
                List.of("NIST SP 800-218 PW.4"));

        register("MAX_PROJECT_DCRS_SCORE", "POL-RISK-PROJECT", "Maximum Project DCRS Risk Index",
                PolicyRuleCategory.CONTEXTUAL_RISK, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "DCRS_RISK_ASSESSMENT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "PROJECT", "MAPPED_CONTROL: Evaluates Phase 5 DCRS v1.0 project risk index on [0,100].",
                List.of("DeployShield DCRS v1.0 Specification"));

        register("MAX_FINDING_DCRS_UPPER_BOUND", "POL-RISK-UPPER", "Maximum Conservative DCRS Upper Bound",
                PolicyRuleCategory.CONTEXTUAL_RISK, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "DCRS_RISK_ASSESSMENT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "FINDING", "MAPPED_CONTROL: Enforces conservative uncertainty upper bound across active findings.",
                List.of("DeployShield DCRS v1.0 Uncertainty Model"));

        register("MIN_RISK_EVIDENCE_COVERAGE", "POL-RISK-COVERAGE", "Minimum Contextual Evidence Coverage (%)",
                PolicyRuleCategory.CONTEXTUAL_RISK, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "DCRS_RISK_ASSESSMENT"), "MEDIUM", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "PROJECT", "PARTIALLY_SUPPORTED: Requires minimum DCRS context evidence completeness before authorization.",
                List.of("DeployShield DCRS v1.0 Abstention Policy"));

        register("MAX_POTENTIAL_PATH_PRIORITY", "POL-GRAPH-PATHPRIO", "Maximum Graph Potential Path Priority",
                PolicyRuleCategory.SECURITY_GRAPH, ValueType.DECIMAL, NUM_OPS,
                List.of("COMPLETED_SCAN", "SECURITY_GRAPH"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "GRAPH", "PARTIALLY_SUPPORTED: Bounded static potential path priority (pp-v1.0), not proven runtime exploitability.",
                List.of("DeployShield SRG srg-v1.0 Specification"));

        register("BLOCK_EXPOSED_VULN_WORKLOAD_PATH", "POL-GRAPH-EXPVULN", "Prohibit Exposed Vulnerable Workload Potential Paths",
                PolicyRuleCategory.SECURITY_GRAPH, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SECURITY_GRAPH"), "CRITICAL", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "GRAPH", "PARTIALLY_SUPPORTED: Flags potential ingress/exposure-to-vulnerability-or-privilege topology paths.",
                List.of("NIST SP 800-190 4.3"));

        register("REQUIRE_COMPLETE_SECURITY_GRAPH", "POL-GRAPH-COMPLETE", "Require Non-Truncated Complete Security Graph",
                PolicyRuleCategory.SECURITY_GRAPH, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SECURITY_GRAPH"), "MEDIUM", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "GRAPH", "MAPPED_CONTROL: Fails/reviews if Phase 6 snapshot completeness is PARTIAL/FAILED or traversal truncated.",
                List.of("DeployShield SRG Completeness Model"));

        register("REQUIRE_COMPLETED_SCAN", "POL-FRESH-COMPLETED", "Require Successfully Completed Security Scan",
                PolicyRuleCategory.FRESHNESS, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "SCAN", "MAPPED_CONTROL: Failed or canceled scans can never pass.",
                List.of("NIST SP 800-218 RV.1"));

        register("MAX_SCAN_AGE_HOURS", "POL-FRESH-SCANAGE", "Maximum Scan Evidence Age (Hours)",
                PolicyRuleCategory.FRESHNESS, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_SCAN"), "MEDIUM", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "SCAN", "MAPPED_CONTROL: Ensures scan freshness relative to injectable UTC evaluation clock.",
                List.of("NIST SP 800-190 Continuous Monitoring"));

        register("REQUIRE_SCANNER_SUCCESS", "POL-FRESH-SCANNERS", "Require Full Scanner Coverage (Vuln + Misconfig + Secrets + SBOM)",
                PolicyRuleCategory.FRESHNESS, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                false, "SCAN", "MAPPED_CONTROL: Rejects partial scans that disabled required core scanners.",
                List.of("NIST SP 800-218 PW.7"));

        register("REQUIRE_RISK_ASSESSMENT", "POL-FRESH-RISK", "Require Compatible DCRS Risk Assessment Run",
                PolicyRuleCategory.FRESHNESS, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "DCRS_RISK_ASSESSMENT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                false, "PROJECT", "MAPPED_CONTROL: Requires Phase 5 risk run bound to current scan.",
                List.of("DeployShield DCRS v1.0"));

        register("REQUIRE_GRAPH_SNAPSHOT", "POL-FRESH-GRAPH", "Require Phase 6 Security Graph Snapshot",
                PolicyRuleCategory.FRESHNESS, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_SCAN", "SECURITY_GRAPH"), "MEDIUM", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "GRAPH", "MAPPED_CONTROL: Requires Phase 6 graph snapshot bound to current scan.",
                List.of("DeployShield SRG srg-v1.0"));

        // Phase 10 Container Artifact, Supply Chain Attestation & Workload Policy Rules (pr-v2.0)
        register("REQUIRE_VERIFIED_IMAGE_DIGEST", "POL-ART-DIGEST", "Require SHA-256 Verified Immutable Image Digest",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_DIGEST_VERIFICATION"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "ARTIFACT", "MAPPED_CONTROL: Prohibits mutable tags or unverified OCI manifest digests.",
                List.of("NIST SP 800-190 4.1", "SLSA Build L2"));

        register("REQUIRE_COMPLETED_IMAGE_SCAN", "POL-ART-SCAN", "Require Completed Container Image Vulnerability Scan",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("COMPLETED_ARTIFACT_SCAN"), "HIGH", MissingEvidenceBehavior.BLOCK,
                false, "ARTIFACT", "MAPPED_CONTROL: Requires completed offline Trivy OCI image scan.",
                List.of("NIST SP 800-190 4.1"));

        register("REQUIRE_IMAGE_SBOM", "POL-ART-SBOM", "Require Container Image CycloneDX SBOM",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_SBOM"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "ARTIFACT", "MAPPED_CONTROL: Ensures full OS + language package CycloneDX SBOM exists for built image.",
                List.of("NTIA SBOM Minimum Elements", "EO 14028"));

        register("REQUIRE_TRUSTED_SIGNATURE", "POL-ART-SIG", "Require Verified Cosign Container Signature",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_SIGNATURE_VERIFICATION"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "ARTIFACT", "MAPPED_CONTROL: Cryptographically verifies OCI signature against active org/project trust policy.",
                List.of("NIST SP 800-218 PS.1", "Sigstore Cosign"));

        register("REQUIRE_VERIFIED_PROVENANCE", "POL-ART-PROV", "Require Verified Signed SLSA/in-toto Provenance",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_PROVENANCE_VERIFICATION"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "ARTIFACT", "MAPPED_CONTROL: Verifies signed attestation subject digest, builder identity, and source commit binding.",
                List.of("SLSA v1.0", "NIST SP 800-218 PS.2"));

        register("REQUIRE_APPROVED_REGISTRY", "POL-ART-REG", "Require Registered Approved Container Registry",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_REGISTRY"), "HIGH", MissingEvidenceBehavior.BLOCK,
                false, "ARTIFACT", "MAPPED_CONTROL: Requires image host to match an active organization-approved registry.",
                List.of("NIST SP 800-190 4.2"));

        register("REQUIRE_SOURCE_ARTIFACT_BINDING", "POL-ART-SRCBIND", "Require Source-to-Artifact Commit & Gate Binding",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("ARTIFACT_PROVENANCE_VERIFICATION", "SOURCE_STAGE_GATE"), "HIGH", MissingEvidenceBehavior.BLOCK,
                false, "ARTIFACT", "MAPPED_CONTROL: Requires provenance commit SHA to match an authorized PASS source-stage pipeline.",
                List.of("DeployShield End-to-End Provenance Chain"));

        register("REQUIRE_FRESH_IMAGE_SCAN", "POL-ART-FRESH", "Require Fresh Container Image Scan Within Max Age",
                PolicyRuleCategory.FRESHNESS, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_ARTIFACT_SCAN"), "HIGH", MissingEvidenceBehavior.BLOCK,
                true, "ARTIFACT", "MAPPED_CONTROL: Rejects stale image scan authorizations older than configured hours.",
                List.of("NIST SP 800-190 4.1"));

        register("MAX_IMAGE_CRITICAL_VULNERABILITIES", "POL-ART-CRIT", "Maximum Critical Image Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_ARTIFACT_SCAN"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                true, "ARTIFACT", "MAPPED_CONTROL: Caps critical CVEs detected across container image layers.",
                List.of("NIST SP 800-190 4.1"));

        register("MAX_IMAGE_HIGH_VULNERABILITIES", "POL-ART-HIGH", "Maximum High Image Vulnerabilities",
                PolicyRuleCategory.VULNERABILITY, ValueType.INTEGER, NUM_OPS,
                List.of("COMPLETED_ARTIFACT_SCAN"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "ARTIFACT", "MAPPED_CONTROL: Caps high-severity CVEs across container image layers.",
                List.of("NIST SP 800-190 4.1"));

        register("MAX_ARTIFACT_CONTEXTUAL_RISK", "POL-ART-DCRS", "Maximum Artifact DCRS Contextual Risk Index",
                PolicyRuleCategory.CONTEXTUAL_RISK, ValueType.DECIMAL, NUM_OPS,
                List.of("ARTIFACT_RISK_ASSESSMENT"), "HIGH", MissingEvidenceBehavior.REVIEW_REQUIRED,
                true, "ARTIFACT", "MAPPED_CONTROL: Enforces bounded artifact DCRS contextual risk threshold.",
                List.of("DeployShield DCRS Artifact Extension"));

        register("BLOCK_PRIVILEGED_WORKLOAD", "POL-K8S-PRIV", "Block Privileged Kubernetes Containers & Escalation",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("KUBERNETES_ADMISSION_SPEC"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "WORKLOAD", "MAPPED_CONTROL: Rejects privileged containers, allowPrivilegeEscalation, or dangerous host namespaces.",
                List.of("Kubernetes PSS Restricted"));

        register("BLOCK_UNAPPROVED_HOST_PATH", "POL-K8S-HOSTPATH", "Block Sensitive Kubernetes hostPath & Docker Socket Mounts",
                PolicyRuleCategory.CONFIGURATION, ValueType.BOOLEAN, BOOL_OPS,
                List.of("KUBERNETES_ADMISSION_SPEC"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "WORKLOAD", "MAPPED_CONTROL: Rejects docker.sock and sensitive host filesystem mounts at admission time.",
                List.of("Kubernetes PSS Baseline", "CIS Kubernetes Benchmark"));

        register("REQUIRE_DIGEST_PINNED_IMAGES", "POL-K8S-DIGEST", "Require Immutable @sha256 Container Images in Workloads",
                PolicyRuleCategory.SUPPLY_CHAIN, ValueType.BOOLEAN, BOOL_OPS,
                List.of("KUBERNETES_ADMISSION_SPEC"), "CRITICAL", MissingEvidenceBehavior.BLOCK,
                false, "WORKLOAD", "MAPPED_CONTROL: Requires every Pod container, initContainer, and ephemeralContainer to specify @sha256 digest.",
                List.of("NSA/CISA Kubernetes Hardening Guide"));
    }

    private static void register(
            String ruleType, String code, String title, PolicyRuleCategory cat, ValueType valType,
            List<PolicyOperator> ops, List<String> reqEv, String severity, MissingEvidenceBehavior missing,
            boolean excEligible, String evalScope, String note, List<String> refs
    ) {
        CATALOG.put(ruleType, new RuleDefinition(
                ruleType, code, title, cat, valType, ops, reqEv, severity, missing, excEligible, evalScope, note, refs));
    }

    public RuleDefinition getRequired(String ruleType) {
        RuleDefinition def = CATALOG.get(ruleType);
        if (def == null) {
            throw new IllegalArgumentException("Unsupported policy ruleType: " + ruleType);
        }
        return def;
    }

    public boolean supports(String ruleType) {
        return ruleType != null && CATALOG.containsKey(ruleType);
    }

    public List<RuleDefinition> allDefinitions() {
        return List.copyOf(CATALOG.values());
    }

    public List<PolicyDtos.PolicyRuleRegistryEntryDto> toDtoList() {
        return CATALOG.values().stream()
                .map(d -> new PolicyDtos.PolicyRuleRegistryEntryDto(
                        d.ruleType(), d.defaultRuleCode(), d.title(), d.category().name(), d.valueType().name(),
                        d.allowedOperators().stream().map(Enum::name).toList(), d.requiredEvidence(),
                        d.defaultSeverity(), d.defaultMissingBehavior().name(), d.defaultExceptionEligible(),
                        d.evaluationScope(), d.complianceNote(), d.standardsRefs()
                ))
                .toList();
    }
}
