package com.deployshield.policy;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.finding.SecretRedactor;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Evaluates static Dockerfile, Docker Compose, and Kubernetes configuration findings.
 * Clearly distinguishes static manifest violations from unproven runtime state.
 */
@Component
public class ConfigurationPolicyEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        if (ev.scan() == null || ev.freshnessState() == EvidenceFreshnessState.FAILED
                || ev.freshnessState() == EvidenceFreshnessState.UNAVAILABLE) {
            return RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required for static configuration evaluation.");
        }
        String csv = ev.scan().getScannersCsv() != null ? ev.scan().getScannersCsv() : "";
        if (!csv.contains("Misconfigurations")) {
            return RuleEvaluationResult.unknown("MISCONFIGURATION_ANALYSIS", "Misconfigurations analyzer was not enabled in this scan.");
        }

        List<Finding> misconfigs = ev.activeFindings().stream()
                .filter(f -> f.getType() == FindingType.MISCONFIGURATION)
                .toList();

        boolean expectedAllow = PolicyEvalMath.parseBool(rule.getThresholdJson());

        List<Finding> hits = switch (rule.getRuleType()) {
            case "BLOCK_PRIVILEGED_CONTAINER" -> misconfigs.stream().filter(f -> matchesAny(f, "privileged", "priv-0", "ksv001", "ds001")).toList();
            case "BLOCK_ROOT_EXECUTION" -> misconfigs.stream().filter(f -> matchesAny(f, "root", "user", "runasnonroot", "ds002", "ksv012")).toList();
            case "BLOCK_PRIVILEGE_ESCALATION" -> misconfigs.stream().filter(f -> matchesAny(f, "allowprivilegeescalation", "privilege escalation", "ksv001")).toList();
            case "BLOCK_EXCESSIVE_CAPABILITIES" -> misconfigs.stream().filter(f -> matchesAny(f, "capabilit", "cap_add", "sys_admin", "net_raw", "ksv003")).toList();
            case "BLOCK_HOST_NETWORKING" -> misconfigs.stream().filter(f -> matchesAny(f, "hostnetwork", "hostpid", "hostipc", "ksv008", "ksv009", "ksv010")).toList();
            case "BLOCK_SENSITIVE_HOST_MOUNT" -> misconfigs.stream().filter(f -> matchesAny(f, "hostpath", "host mount", "sensitive host", "/var/run", "volumes")).toList();
            case "BLOCK_DOCKER_SOCKET_MOUNT" -> misconfigs.stream().filter(f -> matchesAny(f, "docker.sock", "docker socket")).toList();
            case "DISALLOW_UNNECESSARY_EXPOSURE" -> misconfigs.stream().filter(f -> matchesAny(f, "hostport", "loadbalancer", "nodeport", "expose", "0.0.0.0", "8080:8080")).toList();
            default -> List.of();
        };

        boolean found = !hits.isEmpty();
        boolean ok = PolicyEvalMath.evalBool(found, rule.getOperator(), expectedAllow);
        if (ok) {
            return RuleEvaluationResult.satisfied("0 findings", String.valueOf(expectedAllow),
                    "No static configuration violations detected for " + rule.getName() + ".");
        }
        List<RuleEvaluationResult.ViolationItem> items = hits.stream().limit(25).map(f ->
                new RuleEvaluationResult.ViolationItem(
                        "STATIC_CONFIG_FINDING", f.getId(), f.getFilePath(), f.getLineStart(), "CONFIRMED",
                        SecretRedactor.redactText(f.getTitle())
                )
        ).toList();
        return RuleEvaluationResult.violated(hits.size() + " finding(s)", String.valueOf(expectedAllow),
                "Detected " + hits.size() + " static configuration violation(s) matching " + rule.getName() + ".", items);
    }

    private static boolean matchesAny(Finding f, String... terms) {
        String text = (safe(f.getRuleId()) + " " + safe(f.getTitle()) + " " + safe(f.getDescription()) + " " + safe(f.getEvidence()))
                .toLowerCase(Locale.ROOT);
        for (String t : terms) {
            if (text.contains(t)) return true;
        }
        return false;
    }

    private static String safe(String v) {
        return v == null ? "" : v;
    }
}
