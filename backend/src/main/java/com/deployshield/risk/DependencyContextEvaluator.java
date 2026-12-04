package com.deployshield.risk;

import com.deployshield.finding.Finding;
import com.deployshield.finding.FindingType;
import com.deployshield.sbom.DependencyGraphDto;
import java.math.BigDecimal;
import java.math.RoundingMode;
import org.springframework.stereotype.Component;

/**
 * Evaluates DEPENDENCY_CONTEXT (direct/root = higher exposure, deep transitive = lower,
 * shared dependency = moderate amplification). Explicitly degrades to UNKNOWN on incomplete SBOM graphs.
 */
@Component
public class DependencyContextEvaluator {

    public RiskDtos.FactorEvaluation evaluate(
            Finding finding,
            DependencyGraphDto graph,
            BigDecimal weight
    ) {
        if (finding.getType() != FindingType.VULNERABILITY
                && (finding.getPackageName() == null || finding.getPackageName().isBlank())) {
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.DEPENDENCY_CONTEXT,
                    RiskFactorKey.DEPENDENCY_CONTEXT.getLabel(),
                    RiskEvidenceState.NOT_APPLICABLE,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "Finding Type",
                    finding.getRuleId(),
                    finding.getLastSeenAt(),
                    "Dependency graph depth does not apply to non-package findings"
            );
        }

        if (graph == null || graph.nodes() == null || graph.nodes().isEmpty()) {
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.DEPENDENCY_CONTEXT,
                    RiskFactorKey.DEPENDENCY_CONTEXT.getLabel(),
                    RiskEvidenceState.UNKNOWN,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "CycloneDX Dependency Graph",
                    finding.getPackageName(),
                    null,
                    "No CycloneDX dependency graph is available for this scan"
            );
        }

        DependencyGraphDto.DependencyNodeDto matched = null;
        if (finding.getPackageName() != null) {
            String pkg = finding.getPackageName().trim();
            for (DependencyGraphDto.DependencyNodeDto node : graph.nodes()) {
                if (node.name() != null && node.name().equalsIgnoreCase(pkg)) {
                    matched = node;
                    if (finding.getInstalledVersion() != null && finding.getInstalledVersion().equalsIgnoreCase(node.version())) {
                        break;
                    }
                }
            }
        }

        if (matched == null || matched.depth() == null) {
            return new RiskDtos.FactorEvaluation(
                    RiskFactorKey.DEPENDENCY_CONTEXT,
                    RiskFactorKey.DEPENDENCY_CONTEXT.getLabel(),
                    RiskEvidenceState.UNKNOWN,
                    null,
                    weight,
                    BigDecimal.ZERO,
                    "CycloneDX Dependency Graph",
                    finding.getPackageName(),
                    null,
                    graph.incompleteGraph()
                            ? "CycloneDX graph lacks complete dependency edges to verify root-to-package path"
                            : "Component '" + finding.getPackageName() + "' has no verified root path in the dependency graph"
            );
        }

        int depth = matched.depth();
        double score = switch (depth) {
            case 0, 1 -> 0.90;
            case 2 -> 0.65;
            case 3 -> 0.45;
            default -> 0.30;
        };
        if (matched.sharedDependency()) {
            score = Math.min(1.0, score + 0.10);
        }

        BigDecimal norm = BigDecimal.valueOf(score).setScale(4, RoundingMode.HALF_UP);
        return new RiskDtos.FactorEvaluation(
                RiskFactorKey.DEPENDENCY_CONTEXT,
                RiskFactorKey.DEPENDENCY_CONTEXT.getLabel(),
                RiskEvidenceState.KNOWN,
                norm,
                weight,
                BigDecimal.ZERO,
                "CycloneDX Dependency Graph",
                matched.bomRef() != null ? matched.bomRef() : matched.name(),
                finding.getLastSeenAt(),
                (depth <= 1 ? "Direct dependency" : "Transitive dependency at depth " + depth)
                        + (matched.sharedDependency() ? " (shared across multiple parents)" : "")
        );
    }
}
