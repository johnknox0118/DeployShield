package com.deployshield.graph;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Evaluates graph structural validity, missing manifest/asset/SBOM evidence, ambiguous associations,
 * and computes GraphCompletenessStatus and evidenceCoveragePercent without fabricating missing links.
 */
@Component
public class GraphValidationService {

    public record ValidationSummary(
            GraphCompletenessStatus completenessStatus,
            BigDecimal evidenceCoveragePercent,
            int ambiguousEdgeCount,
            List<String> missingContextReasons
    ) {}

    public ValidationSummary validate(
            GraphTopologyExtractor.ExtractedTopology topology,
            Collection<SecurityGraphNodeEntity> nodes,
            Collection<SecurityGraphEdgeEntity> edges,
            boolean hasAssetContext,
            boolean incompleteSbomGraph,
            boolean truncatedTraversal,
            int unresolvedSelectorCount,
            boolean missingRiskAssessments
    ) {
        Set<String> missing = new LinkedHashSet<>();

        if (topology.manifestFilesScanned() == 0) {
            missing.add("No Dockerfile, Docker Compose, or Kubernetes manifests present in scanned source.");
        }
        if (!hasAssetContext) {
            missing.add("Authorized project asset context (environment, criticality, sensitivity) is unconfigured.");
        }
        if (incompleteSbomGraph) {
            missing.add("CycloneDX SBOM dependency edges are incomplete or absent; package reachability cannot be verified.");
        }
        if (!topology.unresolvedTemplates().isEmpty()) {
            missing.add("Manifests contain " + topology.unresolvedTemplates().size() + " unresolved template/env substitution(s).");
        }
        if (!topology.parseErrors().isEmpty()) {
            missing.add("Encountered " + topology.parseErrors().size() + " non-fatal manifest YAML parse warning(s).");
        }
        if (unresolvedSelectorCount > 0) {
            missing.add(unresolvedSelectorCount + " Kubernetes Service/NetworkPolicy selector(s) matched zero workloads.");
        }
        if (missingRiskAssessments) {
            missing.add("One or more findings lack a finalized Phase 5 DCRS contextual risk assessment.");
        }
        if (truncatedTraversal) {
            missing.add("Potential path traversal reached deterministic depth/path cap; additional paths may exist.");
        }

        int ambiguousEdges = 0;
        int confirmedOrKnownEdges = 0;
        for (SecurityGraphEdgeEntity e : edges) {
            if ("AMBIGUOUS".equalsIgnoreCase(e.getEvidenceCertainty()) || e.getRelationshipType() == GraphEdgeType.AMBIGUOUS_ASSOCIATION) {
                ambiguousEdges++;
            } else if ("CONFIRMED".equalsIgnoreCase(e.getEvidenceCertainty())) {
                confirmedOrKnownEdges++;
            }
        }
        if (ambiguousEdges > 0) {
            missing.add(ambiguousEdges + " relationship(s) carry AMBIGUOUS component/workload attribution across multiple services.");
        }

        long knownNodes = nodes.stream()
                .filter(n -> n.getEvidenceState().name().equals("KNOWN"))
                .count();
        double nodeCov = nodes.isEmpty() ? 0.0 : (double) knownNodes / nodes.size();
        double edgeCov = edges.isEmpty() ? 0.0 : (double) confirmedOrKnownEdges / edges.size();
        double combinedCov = edges.isEmpty() ? nodeCov * 100.0 : (0.55 * nodeCov + 0.45 * edgeCov) * 100.0;
        BigDecimal covPct = BigDecimal.valueOf(Math.max(0.0, Math.min(100.0, combinedCov)))
                .setScale(2, RoundingMode.HALF_UP);

        GraphCompletenessStatus status;
        if (nodes.isEmpty()) {
            status = GraphCompletenessStatus.INSUFFICIENT_CONTEXT;
        } else if (topology.manifestFilesScanned() == 0 && !hasAssetContext) {
            status = GraphCompletenessStatus.INSUFFICIENT_CONTEXT;
        } else if (!missing.isEmpty()) {
            status = GraphCompletenessStatus.PARTIAL;
        } else {
            status = GraphCompletenessStatus.COMPLETE_WITHIN_SUPPORTED_SCOPE;
        }

        return new ValidationSummary(status, covPct, ambiguousEdges, new ArrayList<>(missing));
    }
}
