package com.deployshield.scanner.rules;

import com.deployshield.finding.FindingType;
import com.deployshield.finding.NormalizedFindingCandidate;
import com.deployshield.finding.Severity;
import java.util.List;

final class StaticRuleHelper {

    private StaticRuleHelper() {
    }

    static NormalizedFindingCandidate candidate(
            String ruleId,
            String resource,
            String filePath,
            Integer line,
            String evidence
    ) {
        StaticRuleDefinition def = StaticRuleCatalog.get(ruleId);
        return new NormalizedFindingCandidate(
                def.name(),
                def.description(),
                def.findingType(),
                def.defaultSeverity(),
                def.defaultSeverity().name(),
                StaticRuleCatalog.ENGINE_NAME + " v" + StaticRuleCatalog.ENGINE_VERSION,
                StaticRuleCatalog.ENGINE_NAME,
                StaticRuleCatalog.ENGINE_VERSION,
                def.ruleId(),
                resource,
                filePath,
                line,
                line,
                null,
                def.ruleId(),
                null,
                null,
                null,
                false,
                evidence,
                def.remediation(),
                List.of(),
                def.limitations()
        );
    }

    static NormalizedFindingCandidate malformedYamlObservation(String filePath, String errorMessage) {
        return new NormalizedFindingCandidate(
                "Malformed YAML configuration skipped during static rule evaluation",
                "The manifest failed strict safe YAML parsing and could not be inspected by structural configuration rules.",
                FindingType.MISCONFIGURATION,
                Severity.INFO,
                "INFO",
                StaticRuleCatalog.ENGINE_NAME + " v" + StaticRuleCatalog.ENGINE_VERSION,
                StaticRuleCatalog.ENGINE_NAME,
                StaticRuleCatalog.ENGINE_VERSION,
                "DS-YAML-PARSE",
                filePath,
                filePath,
                null,
                null,
                null,
                "DS-YAML-PARSE",
                null,
                null,
                null,
                false,
                errorMessage,
                "Validate YAML indentation, duplicate keys, and structural syntax before deployment.",
                List.of(),
                "Malformed YAML manifests cannot be evaluated accurately by static rules."
        );
    }

    static String stringValue(Object val) {
        return val != null ? String.valueOf(val).trim() : null;
    }
}
