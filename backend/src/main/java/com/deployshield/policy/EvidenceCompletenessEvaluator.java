package com.deployshield.policy;

import com.deployshield.scanner.ScanLifecycleState;
import org.springframework.stereotype.Component;

/**
 * Evaluates FRESHNESS policy rules using the injectable server-side UTC clock.
 * Failed, incomplete, canceled, or stale scans are never silently converted to passing decisions.
 */
@Component
public class EvidenceCompletenessEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        return switch (rule.getRuleType()) {
            case "REQUIRE_COMPLETED_SCAN" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                if (ev.scan() == null) {
                    yield RuleEvaluationResult.unknown("COMPLETED_SCAN", "No security scan exists for project.");
                }
                boolean completed = ev.scan().getLifecycleState() == ScanLifecycleState.COMPLETED;
                boolean ok = PolicyEvalMath.evalBool(completed, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("COMPLETED", String.valueOf(expected), "Latest scan completed successfully.")
                        : RuleEvaluationResult.violated(ev.scan().getLifecycleState().name(), "COMPLETED",
                                "Scan is in state " + ev.scan().getLifecycleState() + " rather than COMPLETED.", java.util.List.of());
            }
            case "MAX_SCAN_AGE_HOURS" -> {
                if (ev.scan() == null || ev.scanAgeHours() == null) {
                    yield RuleEvaluationResult.unknown("COMPLETED_SCAN", "Scan completion timestamp unavailable.");
                }
                long maxHours = PolicyEvalMath.parseLong(rule.getThresholdJson());
                boolean ok = PolicyEvalMath.evalNumber(ev.scanAgeHours(), rule.getOperator(), maxHours);
                yield ok
                        ? RuleEvaluationResult.satisfied(ev.scanAgeHours() + "h", maxHours + "h", "Scan age is within freshness window.")
                        : RuleEvaluationResult.violated(ev.scanAgeHours() + "h", rule.getOperator() + " " + maxHours + "h",
                                "Scan evidence age (" + ev.scanAgeHours() + "h) violates allowed freshness window (" + maxHours + "h).", java.util.List.of());
            }
            case "REQUIRE_SCANNER_SUCCESS" -> {
                if (ev.scan() == null) {
                    yield RuleEvaluationResult.unknown("COMPLETED_SCAN", "No scan record available.");
                }
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                boolean ok = PolicyEvalMath.evalBool(ev.coreScannersComplete(), rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("ALL_CORE_SCANNERS", "true", "Vulnerabilities, Misconfigurations, Secrets, and SBOM scanners executed.")
                        : RuleEvaluationResult.violated(ev.scan().getScannersCsv(), "Vulnerabilities,Misconfigurations,Secrets,SBOM",
                                "Scan did not complete all core analyzers: " + ev.scan().getScannersCsv(), java.util.List.of());
            }
            case "REQUIRE_RISK_ASSESSMENT" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                if (ev.scan() == null || ev.scan().getLifecycleState() != ScanLifecycleState.COMPLETED) {
                    yield RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required to verify risk run.");
                }
                boolean present = ev.riskRun() != null && ev.riskSummary() != null;
                boolean ok = PolicyEvalMath.evalBool(present, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("DCRS_PRESENT", "true", "Compatible DCRS v1.0 run verified for scan.")
                        : RuleEvaluationResult.unknown("DCRS_RISK_ASSESSMENT", "No DCRS contextual risk assessment found for scan.");
            }
            case "REQUIRE_GRAPH_SNAPSHOT" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                if (ev.scan() == null || ev.scan().getLifecycleState() != ScanLifecycleState.COMPLETED) {
                    yield RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required to verify graph snapshot.");
                }
                boolean present = ev.graphSnapshot() != null;
                boolean ok = PolicyEvalMath.evalBool(present, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("GRAPH_PRESENT", "true", "Compatible Phase 6 security graph snapshot verified.")
                        : RuleEvaluationResult.unknown("SECURITY_GRAPH", "No security graph snapshot linked to scan.");
            }
            default -> RuleEvaluationResult.notApplicable("Unhandled freshness rule type: " + rule.getRuleType());
        };
    }
}
