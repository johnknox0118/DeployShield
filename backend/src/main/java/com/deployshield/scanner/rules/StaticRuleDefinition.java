package com.deployshield.scanner.rules;

import com.deployshield.finding.FindingType;
import com.deployshield.finding.Severity;

public record StaticRuleDefinition(
        String ruleId,
        String name,
        String description,
        FindingType findingType,
        String applicableFileTypes,
        Severity defaultSeverity,
        String evidenceRequirement,
        String remediation,
        String version,
        String reference,
        String limitations
) {
}
