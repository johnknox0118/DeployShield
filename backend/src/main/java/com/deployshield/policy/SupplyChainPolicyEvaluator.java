package com.deployshield.policy;

import com.deployshield.sbom.SbomComponent;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Evaluates CycloneDX SBOM presence, dependency DAG completeness, and prohibited package rules.
 * Explicitly flags incomplete dependency graphs rather than assuming full transitive visibility.
 */
@Component
public class SupplyChainPolicyEvaluator {

    public RuleEvaluationResult evaluate(
            SecurityPolicyRuleEntity rule,
            PolicyEvidenceCollector.CollectedEvidence ev
    ) {
        if (ev.scan() == null || ev.freshnessState() == EvidenceFreshnessState.FAILED
                || ev.freshnessState() == EvidenceFreshnessState.UNAVAILABLE) {
            return RuleEvaluationResult.unknown("COMPLETED_SCAN", "Completed scan required for supply chain policy evaluation.");
        }

        return switch (rule.getRuleType()) {
            case "REQUIRE_SBOM_ARTIFACT" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                boolean present = ev.sbomArtifact() != null;
                boolean ok = PolicyEvalMath.evalBool(present, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("SBOM_PRESENT (" + ev.sbomComponents().size() + " components)", "true",
                                "Verified CycloneDX " + ev.sbomArtifact().getSpecVersion() + " SBOM artifact.")
                        : RuleEvaluationResult.unknown("SBOM_ARTIFACT", "No CycloneDX SBOM artifact found for this scan.");
            }
            case "REQUIRE_COMPLETE_DEPENDENCY_GRAPH" -> {
                boolean expected = PolicyEvalMath.parseBool(rule.getThresholdJson());
                if (ev.sbomArtifact() == null || ev.dependencyGraph() == null) {
                    yield RuleEvaluationResult.unknown("SBOM_DEPENDENCY_GRAPH", "CycloneDX dependency graph unavailable.");
                }
                boolean complete = !ev.dependencyGraph().incompleteGraph();
                boolean ok = PolicyEvalMath.evalBool(complete, rule.getOperator(), expected);
                yield ok
                        ? RuleEvaluationResult.satisfied("COMPLETE_DAG", "true", "CycloneDX dependency relationships are complete.")
                        : RuleEvaluationResult.violated("INCOMPLETE_DAG", "COMPLETE_DAG",
                                "CycloneDX dependency graph is incomplete; hidden transitive dependencies may exist.",
                                List.of(new RuleEvaluationResult.ViolationItem(
                                        "INCOMPLETE_DEPENDENCY_GRAPH", null, null, null, "PARTIAL",
                                        ev.dependencyGraph().limitationsNote() != null
                                                ? ev.dependencyGraph().limitationsNote()
                                                : "Partial SBOM dependency graph.")));
            }
            case "DISALLOW_COMPONENT_NAME" -> {
                if (ev.sbomArtifact() == null) {
                    yield RuleEvaluationResult.unknown("SBOM_ARTIFACT", "SBOM artifact missing; cannot verify component allow/block list.");
                }
                List<String> disallowed = PolicyEvalMath.parseStringList(rule.getThresholdJson());
                List<SbomComponent> hits = ev.sbomComponents().stream()
                        .filter(c -> PolicyEvalMath.listContainsIgnoreCase(disallowed, c.getName()))
                        .toList();
                if (hits.isEmpty()) {
                    yield RuleEvaluationResult.satisfied("0 matches", rule.getOperator() + " " + disallowed,
                            "No prohibited components identified across " + ev.sbomComponents().size() + " SBOM entries.");
                }
                List<RuleEvaluationResult.ViolationItem> items = hits.stream().limit(25).map(c ->
                        new RuleEvaluationResult.ViolationItem(
                                "PROHIBITED_SBOM_COMPONENT", null, c.getSourceLocation(), null, "CONFIRMED",
                                "Component '" + c.getName() + "@" + c.getVersion() + "' (" + c.getEcosystem() + ") prohibited by policy."
                        )).toList();
                yield RuleEvaluationResult.violated(hits.size() + " prohibited", "0",
                        "Prohibited SBOM component(s) present: " + hits.get(0).getName(), items);
            }
            default -> RuleEvaluationResult.notApplicable("Unhandled supply chain rule: " + rule.getRuleType());
        };
    }
}
