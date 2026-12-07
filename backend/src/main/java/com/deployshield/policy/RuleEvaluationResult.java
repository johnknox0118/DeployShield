package com.deployshield.policy;

import java.util.List;
import java.util.UUID;

public record RuleEvaluationResult(
        PolicyRuleOutcome outcome,
        String observedValue,
        String requiredValue,
        String missingEvidence,
        String explanation,
        List<ViolationItem> evidenceItems
) {
    public record ViolationItem(
            String evidenceKind,
            UUID findingId,
            String sourceFile,
            Integer lineStart,
            String certainty,
            String summary
    ) {}

    public static RuleEvaluationResult satisfied(String observed, String required, String explanation) {
        return new RuleEvaluationResult(PolicyRuleOutcome.SATISFIED, observed, required, null, explanation, List.of());
    }

    public static RuleEvaluationResult violated(String observed, String required, String explanation, List<ViolationItem> items) {
        return new RuleEvaluationResult(PolicyRuleOutcome.VIOLATED, observed, required, null, explanation, items);
    }

    public static RuleEvaluationResult unknown(String missingEvidence, String explanation) {
        return new RuleEvaluationResult(PolicyRuleOutcome.UNKNOWN, "UNKNOWN", null, missingEvidence, explanation, List.of());
    }

    public static RuleEvaluationResult notApplicable(String explanation) {
        return new RuleEvaluationResult(PolicyRuleOutcome.NOT_APPLICABLE, "N/A", null, null, explanation, List.of());
    }
}
