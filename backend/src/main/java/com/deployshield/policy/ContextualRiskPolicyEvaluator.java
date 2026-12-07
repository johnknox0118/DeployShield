package com.deployshield.policy;

import com.deployshield.risk.FindingRiskAssessmentEntity;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Component;

/**
 * Evaluates Phase 5 DCRS v1.0 contextual risk thresholds and evidence completeness.
 * Preserves UNKNOWN when risk assessment or coverage data is missing rather than substituting 0.
 */
@Component
public class ContextualRiskPolicyEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        if (ev.scan() == null || ev.freshnessState() == EvidenceFreshnessState.FAILED
                || ev.freshnessState() == EvidenceFreshnessState.UNAVAILABLE) {
            return RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required before DCRS policy check.");
        }
        if (ev.riskRun() == null || ev.riskSummary() == null) {
            return RuleEvaluationResult.unknown("DCRS_RISK_ASSESSMENT",
                    "DCRS v1.0 risk assessment unavailable for scan; missing risk is preserved as UNKNOWN.");
        }

        return switch (rule.getRuleType()) {
            case "MAX_PROJECT_DCRS_SCORE" -> {
                BigDecimal idx = ev.riskSummary().getProjectRiskIndex();
                if (idx == null) {
                    yield RuleEvaluationResult.unknown("DCRS_PROJECT_INDEX", "Project DCRS index unavailable (insufficient context).");
                }
                double limit = PolicyEvalMath.parseDouble(rule.getThresholdJson());
                double obs = idx.doubleValue();
                boolean ok = PolicyEvalMath.evalNumber(obs, rule.getOperator(), limit);
                yield ok
                        ? RuleEvaluationResult.satisfied(String.format(Locale.US, "%.2f", obs), rule.getOperator() + " " + limit,
                                "DCRS Project Risk Index (" + obs + ") satisfies limit (" + limit + ").")
                        : RuleEvaluationResult.violated(String.format(Locale.US, "%.2f", obs), rule.getOperator() + " " + limit,
                                "DCRS Project Risk Index " + obs + " breaches policy limit " + limit + " (profile " + ev.riskRun().getAlgorithmVersion() + ").",
                                List.of(new RuleEvaluationResult.ViolationItem(
                                        "DCRS_PROJECT_INDEX", null, null, null, "KNOWN",
                                        "Project Risk Index=" + obs + ", threshold=" + rule.getOperator() + " " + limit)));
            }
            case "MAX_FINDING_DCRS_UPPER_BOUND" -> {
                double limit = PolicyEvalMath.parseDouble(rule.getThresholdJson());
                if (ev.activeFindings().isEmpty()) {
                    yield RuleEvaluationResult.satisfied("0.00", rule.getOperator() + " " + limit,
                            "No active findings present for DCRS upper bound evaluation.");
                }
                double maxUpper = 0.0;
                boolean anyMissing = false;
                List<RuleEvaluationResult.ViolationItem> breaches = new ArrayList<>();
                for (var f : ev.activeFindings()) {
                    FindingRiskAssessmentEntity ra = ev.riskByFindingId().get(f.getId());
                    if (ra == null || ra.getUpperBoundScore() == null) {
                        anyMissing = true;
                        continue;
                    }
                    double ub = ra.getUpperBoundScore().doubleValue();
                    maxUpper = Math.max(maxUpper, ub);
                    if (!PolicyEvalMath.evalNumber(ub, rule.getOperator(), limit)) {
                        breaches.add(new RuleEvaluationResult.ViolationItem(
                                "DCRS_UPPER_BOUND_BREACH", f.getId(), f.getFilePath(), f.getLineStart(),
                                ra.isInsufficientContext() ? "UNKNOWN" : "KNOWN",
                                f.getTitle() + " (upperBound=" + ub + ", point=" + ra.getContextualRiskScore() + ")"
                        ));
                    }
                }
                if (!breaches.isEmpty()) {
                    yield RuleEvaluationResult.violated(String.format(Locale.US, "%.2f", maxUpper), rule.getOperator() + " " + limit,
                            "Conservative DCRS upper bound " + maxUpper + " exceeds threshold " + limit + ".", breaches);
                }
                if (anyMissing && maxUpper == 0.0) {
                    yield RuleEvaluationResult.unknown("DCRS_FINDING_BOUNDS", "Finding-level DCRS uncertainty bounds unavailable.");
                }
                yield RuleEvaluationResult.satisfied(String.format(Locale.US, "%.2f", maxUpper), rule.getOperator() + " " + limit,
                        "Max DCRS conservative upper bound (" + maxUpper + ") satisfies policy.");
            }
            case "MIN_RISK_EVIDENCE_COVERAGE" -> {
                BigDecimal cov = ev.riskSummary().getAverageEvidenceCoverage();
                if (cov == null) {
                    yield RuleEvaluationResult.unknown("DCRS_COVERAGE", "Average evidence coverage % unavailable.");
                }
                double minRequired = PolicyEvalMath.parseDouble(rule.getThresholdJson());
                double obs = cov.doubleValue();
                boolean ok = PolicyEvalMath.evalNumber(obs, rule.getOperator(), minRequired);
                yield ok
                        ? RuleEvaluationResult.satisfied(obs + "%", rule.getOperator() + " " + minRequired + "%",
                                "DCRS evidence coverage (" + obs + "%) meets minimum threshold.")
                        : RuleEvaluationResult.violated(obs + "%", rule.getOperator() + " " + minRequired + "%",
                                "Insufficient contextual evidence coverage (" + obs + "% < " + minRequired + "%).",
                                List.of(new RuleEvaluationResult.ViolationItem(
                                        "LOW_EVIDENCE_COVERAGE", null, null, null, "PARTIAL",
                                        "Average DCRS evidence coverage is " + obs + "% (required " + minRequired + "%).")));
            }
            default -> RuleEvaluationResult.notApplicable("Unhandled contextual risk rule: " + rule.getRuleType());
        };
    }
}
