package com.deployshield.policy;

import com.deployshield.graph.GraphCompletenessStatus;
import com.deployshield.graph.PathRiskAssessmentEntity;
import com.deployshield.graph.PotentialSecurityPathEntity;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Evaluates Phase 6 security relationship graph rules over immutable snapshots.
 * Never treats static potential paths as proven exploits or truncated graphs as proof of safety.
 */
@Component
public class SecurityGraphPolicyEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        if (ev.scan() == null || ev.freshnessState() == EvidenceFreshnessState.FAILED
                || ev.freshnessState() == EvidenceFreshnessState.UNAVAILABLE) {
            return RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required before graph policy evaluation.");
        }
        var snap = ev.graphSnapshot();
        if (snap == null) {
            return RuleEvaluationResult.unknown("SECURITY_GRAPH", "Security relationship graph snapshot unavailable for scan.");
        }

        Map<UUID, PotentialSecurityPathEntity> pathById = new HashMap<>();
        for (var p : ev.graphPaths()) pathById.put(p.getId(), p);

        return switch (rule.getRuleType()) {
            case "REQUIRE_COMPLETE_SECURITY_GRAPH" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                boolean complete = snap.getCompletenessStatus() == GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE
                        && !snap.isTruncatedTraversal();
                boolean ok = PolicyEvalMath.evalBool(complete, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("COMPLETE_WITHIN_SUPPORTED_SCOPE", "true",
                                "Security relationship graph completed cleanly without truncation.")
                        : RuleEvaluationResult.violated(
                                snap.getCompletenessStatus().name() + (snap.isTruncatedTraversal() ? "+TRUNCATED" : ""),
                                "COMPLETE_WITHIN_SUPPORTED_SCOPE",
                                "Security graph completeness is " + snap.getCompletenessStatus()
                                        + " (truncated=" + snap.isTruncatedTraversal()
                                        + "); incomplete traversal cannot prove absence of potential paths.",
                                List.of(new RuleEvaluationResult.ViolationItem(
                                        "INCOMPLETE_GRAPH_SNAPSHOT", null, null, null, "UNKNOWN",
                                        snap.getMissingContextSummaryJson())));
            }
            case "MAX_POTENTIAL_PATH_PRIORITY" -> {
                double limit = PolicyEvalMath.parseDouble(rule.getThresholdJson());
                if (ev.pathAssessments().isEmpty()) {
                    if (snap.isTruncatedTraversal() || snap.getCompletenessStatus() == GraphCompletenessStatus.FAILED) {
                        yield RuleEvaluationResult.unknown("COMPLETE_SECURITY_GRAPH",
                                "Graph traversal was incomplete/truncated; 0 recorded paths cannot prove safety.");
                    }
                    yield RuleEvaluationResult.satisfied("0.00", rule.getOperator() + " " + limit,
                            "No potential exposure paths recorded in complete snapshot.");
                }
                double maxPrio = 0.0;
                List<RuleEvaluationResult.ViolationItem> hits = new ArrayList<>();
                for (PathRiskAssessmentEntity pa : ev.pathAssessments()) {
                    double score = pa.getPriorityScore().doubleValue();
                    maxPrio = Math.max(maxPrio, score);
                    if (!PolicyEvalMath.evalNumber(score, rule.getOperator(), limit)) {
                        var p = pathById.get(pa.getPathId());
                        hits.add(new RuleEvaluationResult.ViolationItem(
                                "HIGH_PRIORITY_POTENTIAL_PATH", null, null, null, "POTENTIAL",
                                (p != null ? p.getTitle() : pa.getPathId()) + " (priority=" + score + ", tier=" + pa.getPriorityTier() + ")"
                        ));
                    }
                }
                if (!hits.isEmpty()) {
                    yield RuleEvaluationResult.violated(String.format(Locale.US, "%.2f", maxPrio), rule.getOperator() + " " + limit,
                            "Potential path priority " + maxPrio + " exceeds threshold " + limit + ".", hits);
                }
                yield RuleEvaluationResult.satisfied(String.format(Locale.US, "%.2f", maxPrio), rule.getOperator() + " " + limit,
                        "Max potential path priority (" + maxPrio + ") satisfies threshold.");
            }
            case "BLOCK_EXPOSED_VULN_WORKLOAD_PATH" -> {
                boolean expectedAllow = PolicyEvalMath.parseBool(rule.getThresholdJson());
                List<RuleEvaluationResult.ViolationItem> exposedHits = new ArrayList<>();
                for (PathRiskAssessmentEntity pa : ev.pathAssessments()) {
                    if (pa.isHasExposureEvidence() && (pa.isHasPrivilegeEvidence() || pa.getUniqueFindingCount() > 0)) {
                        var p = pathById.get(pa.getPathId());
                        exposedHits.add(new RuleEvaluationResult.ViolationItem(
                                "EXPOSED_POTENTIAL_PATH", null, null, null, "POTENTIAL",
                                (p != null ? p.getTitle() : pa.getPathId()) + " [findings=" + pa.getUniqueFindingCount()
                                        + ", priv=" + pa.isHasPrivilegeEvidence() + "]"
                        ));
                    }
                }
                boolean found = !exposedHits.isEmpty();
                boolean ok = PolicyEvalMath.evalBool(found, rule.getOperator(), expectedAllow);
                if (ok && (snap.isTruncatedTraversal() || snap.getCompletenessStatus() == GraphCompletenessStatus.FAILED)) {
                    yield RuleEvaluationResult.unknown("COMPLETE_SECURITY_GRAPH",
                            "Graph snapshot incomplete/truncated; cannot confirm absence of exposed vulnerable workload paths.");
                }
                yield ok
                        ? RuleEvaluationResult.satisfied("0 exposed paths", String.valueOf(expectedAllow),
                                "No exposed vulnerable/privileged potential topology paths found.")
                        : RuleEvaluationResult.violated(exposedHits.size() + " exposed path(s)", "false",
                                "Detected " + exposedHits.size() + " exposed potential security path(s) in topology.", exposedHits);
            }
            default -> RuleEvaluationResult.notApplicable("Unhandled graph rule: " + rule.getRuleType());
        };
    }
}
