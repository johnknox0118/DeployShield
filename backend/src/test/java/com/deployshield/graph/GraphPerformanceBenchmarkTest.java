package com.deployshield.graph;

import static org.assertj.core.api.Assertions.assertThat;

import com.deployshield.risk.FindingRiskAssessmentEntity;
import com.deployshield.risk.RiskClassification;
import com.deployshield.risk.RiskEvidenceState;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * Repeatable synthetic scalability benchmark measuring Phase 6 graph factory construction
 * and bounded JGraphT potential-path traversal across 100, 500, 1,000, and 5,000 nodes.
 */
class GraphPerformanceBenchmarkTest {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Test
    void benchmarksGraphConstructionAndBoundedTraversalAcrossScaleTiers() throws Exception {
        int[] scales = {100, 500, 1000, 5000};
        PotentialPathAnalysisService pathService = new PotentialPathAnalysisService(
                new PathPriorityService(), new PathExplanationService(), mapper);

        List<Map<String, Object>> scaleRows = new ArrayList<>();
        Instant ts = Instant.now();

        for (int scale : scales) {
            List<Double> buildTimesMs = new ArrayList<>();
            List<Double> traversalTimesMs = new ArrayList<>();
            int lastEdges = 0;
            int lastPaths = 0;
            boolean lastTruncated = false;

            for (int run = 0; run < 3; run++) {
                UUID snapId = UUID.randomUUID();
                UUID orgId = UUID.randomUUID();
                UUID projId = UUID.randomUUID();
                UUID scanId = UUID.randomUUID();

                GraphNodeFactory nf = new GraphNodeFactory(snapId, orgId, projId, mapper);
                GraphEdgeFactory ef = new GraphEdgeFactory(snapId, orgId, projId);

                long t0 = System.nanoTime();
                SecurityGraphNodeEntity entry = nf.getOrCreate(
                        "ingress:scale", GraphNodeType.INGRESS, "scale-ingress",
                        "k8s.yaml", RiskEvidenceState.KNOWN, "HIGH", Map.of());

                List<SecurityGraphNodeEntity> ring = new ArrayList<>();
                for (int i = 1; i < scale; i++) {
                    GraphNodeType type = (i % 10 == 0)
                            ? GraphNodeType.VULNERABILITY
                            : (i % 7 == 0 ? GraphNodeType.PRIVILEGE_CONTEXT : GraphNodeType.SOFTWARE_COMPONENT);
                    String risk = type == GraphNodeType.VULNERABILITY ? "HIGH" : "MEDIUM";
                    SecurityGraphNodeEntity n;
                    if (type == GraphNodeType.VULNERABILITY) {
                        FindingRiskAssessmentEntity ra = new FindingRiskAssessmentEntity(
                                UUID.randomUUID(), orgId, projId, scanId, UUID.randomUUID(),
                                "dcrs-v1.0", "balanced-v1.0", ts, ts, ts,
                                "HIGH", "VULNERABILITY", new BigDecimal("78.00"), new BigDecimal("72.00"),
                                new BigDecimal("84.00"), RiskClassification.HIGH, "72.00-84.00",
                                new BigDecimal("85.00"), false, false, null, null,
                                "[]", "[]", "[]", "[]", "[]", "Benchmark");
                        n = nf.getOrCreateFindingNode("scale-node:" + i, type, "Node-" + i, "manifest.yaml",
                                ra.getFindingId(), "HIGH", ra, Map.of());
                    } else {
                        n = nf.getOrCreate("scale-node:" + i, type, "Node-" + i,
                                "manifest.yaml", RiskEvidenceState.KNOWN, risk, Map.of());
                    }
                    ring.add(n);
                }

                // Chain and controlled cross-links keeping bounded path exploration active
                int fanout = Math.min(8, ring.size());
                for (int f = 0; f < fanout; f++) {
                    ef.addEdge(entry, ring.get(f), GraphEdgeType.ROUTES_TO, true,
                            "k8s.yaml", "CONFIRMED", ts, "BENCH_INGRESS", "Bench ingress");
                }
                for (int i = 0; i < ring.size() - 1; i++) {
                    ef.addEdge(ring.get(i), ring.get(i + 1), GraphEdgeType.DEPENDS_ON, true,
                            "sbom.json", "CONFIRMED", ts, "BENCH_DEP", "Bench dep");
                    if (i + 5 < ring.size() && i % 5 == 0) {
                        ef.addEdge(ring.get(i), ring.get(i + 5), GraphEdgeType.AFFECTED_BY, true,
                                "sbom.json", "CONFIRMED", ts, "BENCH_SKIP", "Bench vuln link");
                    }
                }
                List<SecurityGraphNodeEntity> builtNodes = new ArrayList<>(nf.getNodesByStableKey().values());
                List<SecurityGraphEdgeEntity> builtEdges = new ArrayList<>(ef.getEdgesByCanonical().values());
                long t1 = System.nanoTime();

                PotentialPathAnalysisService.AnalyzedPaths analyzed = pathService.analyze(
                        snapId, orgId, projId, scanId, builtNodes, builtEdges, "HIGH");
                long t2 = System.nanoTime();

                buildTimesMs.add(round2((t1 - t0) / 1_000_000.0));
                traversalTimesMs.add(round2((t2 - t1) / 1_000_000.0));
                lastEdges = builtEdges.size();
                lastPaths = analyzed.paths().size();
                lastTruncated = analyzed.truncated();
            }

            buildTimesMs.sort(Double::compareTo);
            traversalTimesMs.sort(Double::compareTo);

            assertThat(traversalTimesMs.get(1)).isLessThan(2500.0);
            assertThat(lastPaths).isLessThanOrEqualTo(PotentialPathAnalysisService.MAX_PATHS);

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("nodeCount", scale);
            row.put("edgeCount", lastEdges);
            row.put("medianBuildMs", buildTimesMs.get(1));
            row.put("medianTraversalMs", traversalTimesMs.get(1));
            row.put("pathsIdentified", lastPaths);
            row.put("traversalBounded", lastTruncated || lastPaths <= PotentialPathAnalysisService.MAX_PATHS);
            scaleRows.add(row);
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("benchmarkType", "SYNTHETIC_GRAPH_SCALE");
        report.put("runsPerTier", 3);
        report.put("maxDepthBound", PotentialPathAnalysisService.MAX_DEPTH);
        report.put("maxPathsBound", PotentialPathAnalysisService.MAX_PATHS);
        report.put("maxTimeMsBound", PotentialPathAnalysisService.MAX_TIME_MS);
        report.put("tiers", scaleRows);

        Path resultsDir = Path.of("research-dataset/results");
        if (!Files.exists(Path.of("research-dataset"))) {
            resultsDir = Path.of("..").resolve("research-dataset/results").normalize();
        }
        Files.createDirectories(resultsDir);
        mapper.writeValue(resultsDir.resolve("phase6_performance_results.json").toFile(), report);
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
