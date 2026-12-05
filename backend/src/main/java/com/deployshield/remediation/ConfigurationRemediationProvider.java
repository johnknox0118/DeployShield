package com.deployshield.remediation;

import com.deployshield.finding.Finding;
import com.deployshield.risk.FindingRiskAssessmentEntity;
import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Generates context-aware static remediation recommendations for Dockerfile, Docker Compose,
 * Kubernetes, and general policy/configuration findings without modifying source files.
 */
@Component
public class ConfigurationRemediationProvider {

    private final RemediationKnowledgeBaseService kbService;

    public ConfigurationRemediationProvider(RemediationKnowledgeBaseService kbService) {
        this.kbService = kbService;
    }

    public CandidateRecommendation buildCandidate(
            Finding f,
            FindingRiskAssessmentEntity risk,
            String fileContent
    ) {
        String ruleCode = mapRuleCode(f);
        var rule = kbService.findRule(ruleCode);

        boolean hasFile = f.getFilePath() != null && !f.getFilePath().isBlank();
        boolean isManualFallback = "REM-CFG-MANUAL".equals(ruleCode);

        SafeConfigDiffGenerator.ConfigDiffPreview diff = isManualFallback
                ? SafeConfigDiffGenerator.ConfigDiffPreview.unavailable()
                : SafeConfigDiffGenerator.generateForAction(
                        rule.actionType(), f.getFilePath(), fileContent, f.getLineStart(), null, null, null);

        RemediationApplicability applicability;
        if (!hasFile) {
            applicability = RemediationApplicability.INSUFFICIENT_CONTEXT;
        } else if (isManualFallback) {
            applicability = RemediationApplicability.MANUAL_REVIEW_REQUIRED;
        } else if (rule.actionType() == RemediationActionType.REMOVE_UNNECESSARY_EXPOSURE
                || rule.actionType() == RemediationActionType.RESTRICT_HOST_MOUNT
                || rule.actionType() == RemediationActionType.CONFIGURE_NON_ROOT_USER) {
            applicability = RemediationApplicability.CONDITIONALLY_APPLICABLE;
        } else {
            applicability = RemediationApplicability.APPLICABLE;
        }

        boolean simSupported = !isManualFallback && hasFile;
        boolean manualReview = isManualFallback || applicability == RemediationApplicability.MANUAL_REVIEW_REQUIRED;

        BigDecimal dcrs = risk != null ? risk.getContextualRiskScore() : null;
        BigDecimal cov = risk != null ? risk.getEvidenceCoveragePercent() : BigDecimal.ZERO;

        String title = rule.title() + (hasFile ? " (" + shortFile(f.getFilePath()) + ")" : "");
        String corrective = rule.correctiveAction() + " Check affected resource '"
                + (hasFile ? f.getFilePath() : "unspecified manifest")
                + (f.getLineStart() != null ? ":" + f.getLineStart() : "") + "'.";

        String sideEffects = switch (rule.actionType()) {
            case CONFIGURE_NON_ROOT_USER -> "Application ports <1024 or writable root-owned volumes may fail without explicit UID permissions.";
            case REMOVE_UNNECESSARY_EXPOSURE -> "Restricting host ports/LoadBalancer ingress breaks external callers if traffic is intentionally public.";
            case RESTRICT_HOST_MOUNT -> "Agents reading host Docker socket or host filesystem paths will stop functioning without a scoped proxy.";
            case DISABLE_PRIVILEGED_MODE -> "Containers using raw kernel modules or DinD cannot run unprivileged.";
            default -> "Validate workload behavior in staging before applying manifest changes.";
        };

        return new CandidateRecommendation(
                f,
                ruleCode,
                rule.actionType(),
                applicability,
                title,
                f.getDescription() != null && !f.getDescription().isBlank() ? f.getDescription() : rule.description(),
                corrective,
                null,
                f.getResource(),
                inferTech(f.getFilePath()),
                null,
                null,
                "STATIC_CONFIG_RULE",
                false,
                null,
                null,
                null,
                false,
                dcrs,
                cov,
                simSupported,
                manualReview,
                rule.defaultEffort(),
                f.getFilePath(),
                f.getLineStart(),
                diff,
                rule.prerequisites(),
                rule.compatibilityConsiderations(),
                rule.operationalImpact(),
                sideEffects,
                rule.verificationMethod(),
                rule.limitations(),
                rule.documentationRefs(),
                "STATIC_MANIFEST_FINDING",
                hasFile ? "CONFIRMED" : "UNKNOWN",
                "Rule '" + safe(f.getRuleId()) + "' flagged '" + f.getTitle() + "' in " + safe(f.getFilePath())
        );
    }

    private static String mapRuleCode(Finding f) {
        String id = safe(f.getRuleId()).toUpperCase(Locale.ROOT);
        String text = (safe(f.getTitle()) + " " + safe(f.getDescription())).toLowerCase(Locale.ROOT);
        String path = safe(f.getFilePath()).toLowerCase(Locale.ROOT);

        if (id.contains("DOCKER") || path.contains("dockerfile")) {
            if (text.contains("latest") || id.contains("LATEST") || id.contains("DS001")) {
                return "REM-DOCKER-PIN-IMAGE";
            }
            if (text.contains("root") || text.contains("user") || id.contains("ROOT") || id.contains("DS002")) {
                return "REM-DOCKER-NONROOT";
            }
        }
        if (text.contains("docker.sock") || text.contains("hostpath") || text.contains("host mount") || id.contains("MOUNT") || id.contains("SOCK")) {
            return "REM-COMPOSE-SOCKET-MOUNT";
        }
        if (text.contains("hostnetwork") || text.contains("hostpid") || text.contains("hostipc") || id.contains("HOSTNET") || id.contains("HOSTPID")) {
            return "REM-K8S-HOSTNS";
        }
        if (text.contains("privileged") || id.contains("PRIV")) {
            return path.contains("k8s") || id.contains("K8S") || id.contains("KSV") ? "REM-K8S-PRIVILEGE-CTX" : "REM-COMPOSE-PRIVILEGED";
        }
        if (text.contains("port") || text.contains("loadbalancer") || text.contains("nodeport") || text.contains("expose") || id.contains("PORT")) {
            return "REM-COMPOSE-EXPOSURE";
        }
        if (text.contains("read-only") || text.contains("readonlyrootfilesystem")
                || text.contains("networkpolicy") || text.contains("network policy")
                || id.contains("NET-POLICY") || id.contains("NETPOL")
                || text.contains("resource")) {
            return "REM-K8S-NET-CONTROL";
        }
        if (text.contains("capability") || text.contains("capabilities") || text.contains("escalation") || text.contains("runasnonroot") || id.contains("CAP") || id.contains("KSV")) {
            return "REM-K8S-PRIVILEGE-CTX";
        }
        return "REM-CFG-MANUAL";
    }

    private static String inferTech(String path) {
        if (path == null) return "Manifest";
        String l = path.toLowerCase(Locale.ROOT);
        if (l.contains("dockerfile")) return "Docker";
        if (l.contains("compose")) return "Docker Compose";
        if (l.endsWith(".yaml") || l.endsWith(".yml")) return "Kubernetes";
        return "Config";
    }

    private static String shortFile(String path) {
        String p = path.replace('\\', '/');
        int idx = p.lastIndexOf('/');
        return idx >= 0 ? p.substring(idx + 1) : p;
    }

    private static String safe(String v) {
        return v == null ? "" : v;
    }
}
