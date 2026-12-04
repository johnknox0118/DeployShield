package com.deployshield.graph;

import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Generates deterministic, strictly defensive path explanations without offensive payloads or overclaiming runtime exploitability.
 */
@Service
public class PathExplanationService {

    public static final String STATIC_LIMITATIONS_NOTE =
            "Static analysis only; runtime reachability, active exploitation, and actual compromise have not been verified.";

    public String buildExplanation(
            List<SecurityGraphNodeEntity> nodes,
            List<SecurityGraphEdgeEntity> edges,
            PathPriorityService.PathPriorityOutcome priority
    ) {
        SecurityGraphNodeEntity start = nodes.get(0);
        SecurityGraphNodeEntity target = nodes.get(nodes.size() - 1);

        List<String> clauses = new ArrayList<>();
        if (start.getNodeType() == GraphNodeType.INGRESS || start.getNodeType() == GraphNodeType.POTENTIAL_EXPOSURE
                || start.getNodeType() == GraphNodeType.SERVICE) {
            clauses.add("The scanned deployment declares exposure/service entry '" + start.getDisplayLabel() + "'");
        } else {
            clauses.add("Starting from workload/container '" + start.getDisplayLabel() + "'");
        }

        if (priority.hasPrivilegeEvidence()) {
            clauses.add("with elevated privilege or host-resource configuration along the path");
        }
        if (priority.maxUniqueFindingDcrs() != null) {
            clauses.add("reaching target risk '" + target.getDisplayLabel() + "' (DCRS "
                    + priority.maxUniqueFindingDcrs() + "/100)");
        } else {
            clauses.add("reaching target security concern '" + target.getDisplayLabel() + "'");
        }

        StringBuilder sb = new StringBuilder(String.join(" ", clauses)).append(". ");
        sb.append("Relationship path spans ").append(edges.size()).append(" static link(s) (")
          .append(priority.overallCertainty()).append(" certainty, ")
          .append(priority.relationshipCoveragePercent()).append("% evidence coverage). ");
        sb.append(STATIC_LIMITATIONS_NOTE);
        return sb.toString();
    }
}
